"""Rolling-restart analysis. Usage: rr_analyse.py WORK OUT T0_MS T1_MS OPEN_BEFORE OPEN_AFTER"""

import collections
import datetime
import glob
import json
import math
import os
import re
import sys

work, out = sys.argv[1], sys.argv[2]
t0, t1 = int(sys.argv[3]), int(sys.argv[4])
before, after = int(float(sys.argv[5])), int(float(sys.argv[6]))
WINDOW_S = 30

old = dict(line.split() for line in open(os.path.join(out, "old-pods.txt")) if line.strip())
ip_pod = {ip: pod for pod, ip in old.items()}

drains = {}
for pod in old:
    ts = []
    seen = set()
    path = os.path.join(work, f"rr-{pod}.log")
    for line in open(path) if os.path.exists(path) else []:
        stamp, _, rest = line.partition(" ")
        if stamp[:1].isdigit() and rest.startswith("{"):
            if line in seen:
                continue
            seen.add(line)
            line = rest
        if '"kind":"drain_close"' in line:
            try:
                ts.append(int(json.loads(line)["tsMs"]))
            except ValueError:
                pass
    drains[pod] = sorted(ts)

rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


per_second = []
for pod, ts in drains.items():
    n = len(ts)
    if n == 0:
        row(f"{pod}: drain_close events", 0, "> 0", False)
        continue
    bins = collections.Counter(t // 1000 for t in ts)
    mx = max(bins.values())
    for sec, c in sorted(bins.items()):
        per_second.append(("drain", pod, sec, c))
    row(f"pod {pod[-5:]}: sessions closed by the staged drain", n, "recorded", True)
    row(f"pod {pod[-5:]}: most sessions closed in one second", f"{mx} ({100.0 * mx / n:.1f} % of {n})", "<= 10 % of the pod's sessions", mx <= 0.10 * n)
    row(f"pod {pod[-5:]}: drain spread (first to last close)", f"{(ts[-1] - ts[0]) / 1000:.1f} s", f"<= {WINDOW_S} s window", (ts[-1] - ts[0]) / 1000 <= WINDOW_S + 1)

spans = sorted((ts[0], ts[-1], pod) for pod, ts in drains.items() if ts)
if len(spans) == 2:
    (a0, a1, pa), (b0, b1, pb) = spans
    overlap = max(0, min(a1, b1) - max(a0, b0)) / 1000
    row("old pods' drains: overlap of the two drain spans", f"{overlap:.1f} s", "recorded (amendment A11: serialised)", True)
    row("old pods' drains: second drain start minus first drain end", f"{(b0 - a1) / 1000:+.1f} s", "recorded (amendment A11: >= 0 when serialised)", True)

LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d): (.*)$")
NEW = re.compile(r"New client connected from ([0-9a-f.:]+):\d+ as (\S+) ")
CLOSE = re.compile(r"Client (\S+) (closed its connection|disconnected)|Socket error on client (\S+), disconnecting|Client (\S+) already connected, closing old connection")
events = collections.defaultdict(list)
connects_per_s = collections.Counter()
for line in open(os.path.join(work, "rr-broker.log")):
    mt = LINE.match(line.strip())
    if not mt:
        continue
    ts = int(datetime.datetime.fromisoformat(mt.group(1)).replace(tzinfo=datetime.timezone.utc).timestamp())
    msg = mt.group(2)
    mn = NEW.search(msg)
    if mn:
        events[mn.group(2)].append(("up", ts, mn.group(1)))
        if ts * 1000 >= t0 - 1000:
            connects_per_s[ts] += 1
        continue
    mc = CLOSE.search(msg)
    if mc:
        cid = mc.group(1) or mc.group(3) or mc.group(4)
        events[cid].append(("down", ts, None))

mx = max(connects_per_s.values()) if connects_per_s else 0
for sec, c in sorted(connects_per_s.items()):
    per_second.append(("broker_connect", "broker", sec, c))
row("broker CONNECTs in the busiest second during the restart", f"{mx} ({100.0 * mx / max(before, 1):.1f} % of {before})", "<= 15 % of all sessions", mx <= 0.15 * before)

drain_start = {ip: (drains[p][0] if drains.get(p) else None) for ip, p in ip_pod.items()}
gaps, missing, own_gaps = [], 0, []
for cid, evs in events.items():
    ip = None
    for i, (kind, ts, eip) in enumerate(evs):
        if kind == "up":
            ip = eip
            continue
        if ts * 1000 < t0 - 1000 or ip not in drain_start or drain_start[ip] is None:
            continue
        nxt = [e for e in evs[i + 1:] if e[0] == "up"]
        if not nxt:
            missing += 1
            continue
        gaps.append(nxt[0][1] + 1 - drain_start[ip] / 1000.0)
        own_gaps.append(nxt[0][1] - ts)
        ip = None
gmax = max(gaps) if gaps else math.nan
row("clients of the restarted pods that reconnected", f"{len(gaps)} of {len(gaps) + missing}", "all", missing == 0 and len(gaps) > 0)
row("latest reconnect after the start of its pod's drain (1 s resolution, rounded up)", f"{gmax:.1f} s", f"<= {WINDOW_S + 10} s (window + 10 s)", gmax <= WINDOW_S + 10)
row("longest gap between a client's close and its reconnect at the broker", f"{max(own_gaps) if own_gaps else 'n/a'} s", "recorded (emqtt-bench reconnects after about 5 s, the probe after 1 s)", True)

probe = [json.loads(line) for line in open(os.path.join(out, "probe.jsonl")) if line.startswith("{")]
downs = [e for e in probe if e["ev"] == "down" and t0 - 1000 <= e["ts"]]
bad = [e for e in downs if e.get("disconnect") != 0x8B]
row("MQTT 5 probe sessions closed during the restart", len(downs), "recorded", True)
row("MQTT 5 probe closes without DISCONNECT 0x8B first", len(bad), "0", len(bad) == 0 and len(downs) > 0)
refused = [e for e in probe if e["ev"] == "refused" and e["ts"] >= t0 - 1000]
unavailable = [e for e in refused if e.get("rc") == 0x88 or (e.get("rc") is None and e.get("detail") == "0088")]
row("MQTT 5 probe reconnect attempts refused with CONNACK 0x88 Server unavailable (failed attempts, not drained sessions; amendment A14)", len(unavailable), "recorded, not on the 0x8B row", True)
row("MQTT 5 probe reconnect attempts that failed otherwise (other CONNACK, or a reset, EOF or timeout before CONNACK)", len(refused) - len(unavailable), "recorded, not on the 0x8B row", True)
summary = [e for e in probe if e["ev"] == "summary"]
row("sessions open on the proxies: before / 60 s after the rollout", f"{before} / {after}", "after >= before", after >= before)

bench = {}
for f in sorted(glob.glob(os.path.join(work, "rr-bench-*.log"))):
    last = {}
    for line in open(f):
        m = re.search(r"(\w+) total=(\d+)", line)
        if m:
            last[m.group(1)] = int(m.group(2))
    bench[os.path.basename(f)[:-4]] = last
json.dump({"drains": {p: len(t) for p, t in drains.items()}, "broker_connects_max": mx, "reconnect_gaps": sorted(gaps)[-20:],
           "missing": missing, "probe_downs": len(downs), "probe_bad": bad[:20],
           "probe_refused_unavailable": len(unavailable), "probe_refused_other": len(refused) - len(unavailable),
           "probe_refused_examples": refused[:20], "probe_summary": summary, "bench": bench},
          open(os.path.join(out, "analysis.json"), "w"), indent=1)
with open(os.path.join(out, "per-second.tsv"), "w") as f:
    f.write("series\tsource\tunix_second\tcount\n")
    for s, src, sec, c in sorted(per_second, key=lambda x: (x[0], x[2])):
        f.write(f"{s}\t{src[-5:]}\t{sec}\t{c}\n")
for r in rows:
    print("\t".join(r))
