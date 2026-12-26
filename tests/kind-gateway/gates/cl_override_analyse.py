"""Override expiry during the controller outage (amendment A20). Usage: cl_override_analyse.py OUT"""

import glob
import json
import os
import sys

out = sys.argv[1]
tl = {}
for line in open(os.path.join(out, "timeline.txt")):
    k, v = line.split()
    tl[k] = int(v)
T, down, back = tl["override_until"], tl["controller_down"], tl["controller_ready"]
before = open(os.path.join(out, "pods-before.txt")).read().split()
victim = open(os.path.join(out, "restarted-pod.txt")).read().strip()
survivor = [p for p in before if p != victim][0]
rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


def read(name):
    p = os.path.join(out, name)
    return open(p).read().strip() if os.path.exists(p) else ""


st0 = read("override-status-before.txt")
row("override cl-observe status before the outage", st0 or "none", "True/Accepted", st0 == "True/Accepted")
g0 = [l for l in read("override-gauge-before.txt").splitlines() if "OBSERVE" in l]
on = sum(1 for l in g0 if l.endswith(" 1"))
row("proxy pods with fastwaf_gw_override_active{mode=OBSERVE} 1 before the outage", f"{on} of {len(before)}", f"{len(before)}", on == len(before))
row("expiresAt inside the outage", f"{(T - down) / 1000:.0f} s after the controller went down, {(back - T) / 1000:.0f} s before it was Ready", "after down and before Ready", down < T < back)

pub = [json.loads(l) for l in open(os.path.join(out, "override-publisher.jsonl")) if l.startswith("{")]
sent = {e["mid"]: e["sent"] for e in pub if e["ev"] == "pub"}
acks = sorted((sent[e["mid"]], e["rc"]) for e in pub if e["ev"] == "puback" and e["mid"] in sent)
pre = [rc for t, rc in acks if t < T - 500]
row("ov/x PUBLISHes sent while the Observe override was in force: denied (0x87)", f"{sum(1 for rc in pre if rc == 0x87)} of {len(pre)}", "0 (Observe logs the denial and forwards)", len(pre) > 0 and all(rc != 0x87 for rc in pre))
post = [rc for t, rc in acks if T + 1000 <= t < back]
row("ov/x PUBLISHes sent from expiresAt + 1 s until the controller was back: denied (0x87)", f"{sum(1 for rc in post if rc == 0x87)} of {len(post)}", "all (the proxy enforces on its own clock)", len(post) > 0 and all(rc == 0x87 for rc in post))
first = min((t for t, rc in acks if rc == 0x87 and t >= T - 1000), default=None)
row("first denied ov/x PUBLISH relative to expiresAt", f"{(first - T) / 1000:+.2f} s" if first is not None else "never", "within 1 s after expiresAt", first is not None and 0 <= first - T <= 1000)
cons = sum(1 for e in pub if e["ev"] == "connect")
row("ov/x publisher connects over the gate", cons, "recorded (the proxy pod deletion drains it once)", True)

for pod in before:
    evs = []
    for line in open(os.path.join(out, f"proxy-{pod}.log"), errors="replace"):
        line = line.strip()
        if '"override_expired"' not in line:
            continue
        try:
            evs.append(json.loads(line[line.index("{"):]))
        except ValueError:
            continue
    evs = [e for e in evs if e.get("kind") == "override_expired"]
    who = "surviving" if pod == survivor else "restarted (log before its deletion)"
    ts = [e.get("tsMs", 0) for e in evs]
    row(f"{who} proxy pod: override_expired audit events (listener mqtt, OBSERVE)", f"{len(evs)}" + (f", at {(ts[0] - T) / 1000:+.2f} s from expiresAt, mode {evs[0].get('mode')}, reason {evs[0].get('reason')}" if evs else ""), "exactly 1, within 1 s after expiresAt", len(evs) == 1 and 0 <= ts[0] - T <= 1000 and evs[0].get("mode") == "OBSERVE")

samples = [json.loads(l) for l in open(os.path.join(out, "samples.jsonl")) if l.strip()]


def gauge(p):
    return sum(v for k, v in p["metrics"].items() if k.startswith("fastwaf_gw_override_active") and "OBSERVE" in k)


sv = [(s["ts"], gauge(s["pods"][survivor])) for s in samples if survivor in s["pods"] and "fastwaf_gw_override_active" in " ".join(s["pods"][survivor]["metrics"])]
b = [v for t, v in sv if down <= t < T]
a = [v for t, v in sv if T + 1000 <= t <= back]
row("surviving pod: override gauge in samples during the outage before / after expiresAt", f"{sum(1 for v in b if v == 1)} of {len(b)} at 1 / {sum(1 for v in a if v == 0)} of {len(a)} at 0", "1 before, 0 after", len(b) > 0 and len(a) > 0 and all(v == 1 for v in b) and all(v == 0 for v in a))
st1 = read("override-status-after.txt")
row("override cl-observe status after the controller returned", st1 or "none", "False/Expired", st1 == "False/Expired")
ev = read("override-events.txt")
row("Warning events on the override after the controller returned", ev.replace("\n", "; ") or "none", "recorded (OverrideExpired expected)", True)
for r in rows:
    print("\t".join(r))
