"""Soak analysis. Usage: soak_analyse.py OUT WORK OPEN TOGGLES ROTATIONS"""

import glob
import json
import math
import os
import re
import sys

out, work = sys.argv[1], sys.argv[2]
open_at_start, toggles, rotations = int(float(sys.argv[3])), int(sys.argv[4]), int(sys.argv[5])
tl = dict(l.split()[:2] for l in open(os.path.join(out, "timeline.txt")) if l.startswith("soak_"))
t0, t1 = int(tl["soak_start"]), int(tl["soak_end"])
samples = [json.loads(l) for l in open(os.path.join(out, "samples.jsonl")) if l.strip()]
rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


pods = sorted({p for s in samples for p in s["pods"]})
want = int(os.environ.get("SOAK_MIN_SESSIONS", "2000"))
row("sessions open on the proxies at the start", open_at_start, f">= {want}", open_at_start >= want)


def m(p, prefix, contains=""):
    return sum(v for k, v in p["metrics"].items() if k.startswith(prefix) and contains in k)


RSS = "fastwaf_gw_process_resident_memory_bytes"
ANON = "fastwaf_gw_process_anon_rss_bytes"
HUGE = "fastwaf_gw_process_anon_huge_bytes"
HEAP = "fastwaf_gw_heap_live_bytes"


def rss_metric(pod_samples):
    if any(ANON in p["metrics"] for _, p in pod_samples):
        return ANON, "anonymous RSS"
    return RSS, "RSS"


for pod in pods:
    every = [(s["ts"], s["pods"][pod]) for s in samples if pod in s["pods"]]
    key, name = rss_metric(every)
    ps = [(t, p) for t, p in every if key in p["metrics"]]
    warm = [(t, p["metrics"][key]) for t, p in ps if t >= t0 + 900_000]
    if len(warm) < 3:
        row(f"pod {pod[-5:]}: {name} samples after warm-up", len(warm), ">= 3", False)
        continue
    if key == ANON:
        total = [p["metrics"][RSS] for t, p in ps if t >= t0 + 900_000 and RSS in p["metrics"]]
        if total:
            row(f"pod {pod[-5:]}: total RSS from minute 15 (min / max)", f"{min(total) / 1048576:.1f} / {max(total) / 1048576:.1f} MiB", "recorded", True)
    for metric, label in ((HUGE, "anonymous memory in transparent huge pages"), (HEAP, "live heap bytes")):
        vals_m = [p["metrics"][metric] for t, p in ps if t >= t0 + 900_000 and metric in p["metrics"]]
        if vals_m:
            row(f"pod {pod[-5:]}: {label} from minute 15 (min / max)", f"{min(vals_m) / 1048576:.1f} / {max(vals_m) / 1048576:.1f} MiB", "recorded", True)
    vals = [v for _, v in warm]
    mean = sum(vals) / len(vals)
    dev = max(abs(v - mean) for v in vals) / mean * 100
    xs = [(t - warm[0][0]) / 3_600_000 for t, _ in warm]
    xm = sum(xs) / len(xs)
    slope = sum((x - xm) * (v - mean) for x, v in zip(xs, vals)) / sum((x - xm) ** 2 for x in xs)
    rel = slope / mean * 100
    row(f"pod {pod[-5:]}: {name} from minute 15 (min / mean / max)", f"{min(vals) / 1048576:.1f} / {mean / 1048576:.1f} / {max(vals) / 1048576:.1f} MiB", "recorded", True)
    row(f"pod {pod[-5:]}: largest {name} deviation from the mean after warm-up", f"{dev:.2f} %", "<= 5 %", dev <= 5)
    row(f"pod {pod[-5:]}: {name} least-squares slope after warm-up", f"{rel:+.2f} % per hour", "< 1 % per hour", rel < 1)
    first, last = ps[0][1], ps[-1][1]
    closed = m(last, "fastwaf_gw_sessions_closed_total") - m(last, "fastwaf_gw_sessions_closed_total", 'reason="client"') - (
        m(first, "fastwaf_gw_sessions_closed_total") - m(first, "fastwaf_gw_sessions_closed_total", 'reason="client"'))
    reasons = {k: v for k, v in last["metrics"].items() if k.startswith("fastwaf_gw_sessions_closed_total")}
    row(f"pod {pod[-5:]}: sessions closed with a reason other than client during the soak", int(closed), "0", closed == 0)
    errs = m(last, "fastwaf_gw_snapshot_apply_total", 'result="error"') - m(first, "fastwaf_gw_snapshot_apply_total", 'result="error"')
    oks = m(last, "fastwaf_gw_snapshot_apply_total", 'result="ok"') - m(first, "fastwaf_gw_snapshot_apply_total", 'result="ok"')
    row(f"pod {pod[-5:]}: snapshot applies ok / errors during the soak", f"{int(oks)} / {int(errs)}", "errors 0", errs == 0 and oks > 0)
    row(f"pod {pod[-5:]}: close reasons at the end (cumulative)", json.dumps({k.split('reason=')[1].rstrip('}').strip('"'): int(v) for k, v in reasons.items()}) if reasons else "{}", "recorded", True)

CLOSE = re.compile(r"Client (soak-\S+) (closed its connection|disconnected)|Socket error on client (soak-\S+), disconnecting|Client (soak-\S+) already connected")
closes = 0
for line in open(os.path.join(work, "soak-broker.log")):
    if CLOSE.search(line):
        closes += 1
row("broker-side disconnects of bench sessions during the soak", closes, "0", closes == 0)
fleet = sorted(glob.glob(os.path.join(out, "fleet-*.jsonl")))
if fleet:
    def at(lines, t):
        before = [x for x in lines if x["ts"] <= t]
        return before[-1] if before else None
    tot = {"closes": 0, "reconnects": 0, "connect_fail": 0, "refused": 0, "nacked": 0, "sent": 0, "acked": 0, "recv": 0}
    up_end, count, kinds, missing = 0, 0, {}, []
    for f in fleet:
        lines = [json.loads(x) for x in open(f) if x.startswith("{")]
        a, b = at(lines, t0), at(lines, t1)
        if not a or not b:
            missing.append(os.path.basename(f))
            continue
        for k in tot:
            if k == "closes":
                tot[k] += sum(b["closes"].values()) - sum(a["closes"].values())
                for kk, v in b["closes"].items():
                    kinds[kk] = kinds.get(kk, 0) + v - a["closes"].get(kk, 0)
            else:
                tot[k] += b[k] - a[k]
        up_end += b["up"]
        count += b["count"]
    row("load processes with counters at the start and the end of the soak", f"{len(fleet) - len(missing)} of {len(fleet)}", "all", not missing)
    row("client-side closes, reconnects, connect failures, refused CONNACKs during the soak (soak_fleet counters)", f"{tot['closes']}, {tot['reconnects']}, {tot['connect_fail']}, {tot['refused']}", "0, 0, 0, 0", tot["closes"] + tot["reconnects"] + tot["connect_fail"] + tot["refused"] == 0)
    row("sessions up in the load processes at the end of the soak", f"{up_end} of {count}", "all", up_end == count)
    row("QoS 1 PUBLISH during the soak: sent / acknowledged / refused / received by subscribers", f"{tot['sent']} / {tot['acked']} / {tot['nacked']} / {tot['recv']}", "refused 0", tot["nacked"] == 0)
    if kinds:
        row("client-side close kinds during the soak", json.dumps(kinds), "recorded", True)
lost = 0
for f in glob.glob(os.path.join(work, "soak-soak-*.log")):
    last = {}
    for line in open(f):
        mm = re.search(r"(\w+) total=(\d+)", line)
        if mm:
            last[mm.group(1)] = int(mm.group(2))
    lost += last.get("reconnect_succ", 0) + last.get("connect_fail", 0)
if not fleet:
    row("bench reconnects and connect failures (emqtt-bench counters)", lost, "0", lost == 0)
    restarts = [l.split() for l in open(os.path.join(out, "bench-pods.txt")) if l.strip()]
    row("bench pods running at the end without restarts", f"{sum(1 for r in restarts if r[1] == 'Running' and r[2] == '0')} of {len(restarts)}", "all", all(r[1] == "Running" and r[2] == "0" for r in restarts))
row("policy patches by the toggler (a patch, then 5 s; mean period)", f"{toggles} ({(t1 - t0) / 1000 / max(toggles, 1):.1f} s)", "recorded (contract: every 5 s)", toggles > 0)
rot_ms = int(os.environ.get("SOAK_ROTATE_MS", "900000"))
expected = max(0, (t1 - t0 - 6_000) // rot_ms)
every = "every 15 min, the first at minute 15" if rot_ms == 900_000 else f"every {rot_ms / 1000:.0f} s, the first after one period"
row(f"certificate rotations ({every})", rotations, f">= {expected} in {(t1 - t0) / 60_000:.0f} min", rotations >= expected)
rot_times = [int(l.split()[1]) for l in open(os.path.join(out, "timeline.txt")) if l.startswith("cert_rotation")]
MIB = 1048576
CAP = "fastwaf_gw_conn_buffer_capacity_bytes"
STATE = "fastwaf_gw_mqtt_session_state_bytes"
OBJ = "fastwaf_gw_object_cache_objects"
OPEN = "fastwaf_gw_connections_open"


def series(pod, metric, lo=t0, hi=t1):
    return [(s["ts"], s["pods"][pod]["metrics"][metric]) for s in samples
            if pod in s["pods"] and metric in s["pods"][pod]["metrics"] and lo <= s["ts"] <= hi]


def flat(vals):
    mean = sum(vals) / len(vals)
    return mean, (max(abs(v - mean) for v in vals) / mean * 100) if mean else 0.0


for pod in pods:
    tag = pod[-5:]
    hp = series(pod, HUGE)
    if hp:
        row(f"pod {tag}: anonymous memory in transparent huge pages, largest sample over the whole soak", f"{max(v for _, v in hp) / MIB:.2f} MiB in {len(hp)} samples", "0 throughout (18-rss section 5, item 1)", max(v for _, v in hp) == 0)
    else:
        row(f"pod {tag}: anonymous memory in transparent huge pages", "not exported", "0 throughout", False)
    an = series(pod, ANON)
    if len(an) > 1:
        steps = [(b[1] - a[1], b[0]) for a, b in zip(an, an[1:])]
        up = max(steps)
        down = min(steps)
        big = max(abs(d) for d, _ in steps)
        row(f"pod {tag}: largest anonymous RSS change between two consecutive {int(os.environ.get('SOAK_SAMPLE_S', '30'))} s samples (up / down)", f"+{up[0] / 1024:.0f} KiB at minute {(up[1] - t0) / 60000:.1f} / {down[0] / 1024:.0f} KiB", "<= 1 MiB either way (18-rss section 5, item 2)", big <= MIB)
    ob = series(pod, OBJ)
    if ob and len(rot_times) >= 2:
        w1 = [v for t, v in ob if rot_times[0] <= t < rot_times[1]]
        wl = [v for t, v in ob if t >= rot_times[-1]]
        row(f"pod {tag}: snapshot object cache objects over the soak (min / max)", f"{int(min(v for _, v in ob))} / {int(max(v for _, v in ob))}", "recorded", True)
        if w1 and wl:
            row(f"pod {tag}: object cache objects after the last rotation vs between the first and second rotation (max)", f"{int(max(wl))} vs {int(max(w1))} ({len(rot_times)} rotations)", "no growth with rotations (18-rss section 5, item 3)", max(wl) <= max(w1))
    for metric, label in ((CAP, "read-buffer capacity"), (STATE, "MQTT session state")):
        v = [x for t, x in series(pod, metric) if t >= t0 + 900_000]
        if v:
            mean, dev = flat(v)
            row(f"pod {tag}: {label} from minute 15 (min / max, largest deviation from the mean)", f"{min(v) / 1024:.0f} / {max(v) / 1024:.0f} KiB, {dev:.2f} %", "flat while the session count is flat (18-rss section 5, item 4; read as <= 5 %)", dev <= 5)
    op = [x for t, x in series(pod, OPEN) if t >= t0 + 900_000]
    if op:
        row(f"pod {tag}: open connections from minute 15 (min / max)", f"{int(min(op))} / {int(max(op))}", "recorded", True)
    ps_all = [(s["ts"], s["pods"][pod]["metrics"]) for s in samples if pod in s["pods"]]
    if ps_all:
        cc = m({"metrics": ps_all[-1][1]}, "fastwaf_gw_sessions_closed_total", 'reason="client_cert"') - m({"metrics": ps_all[0][1]}, "fastwaf_gw_sessions_closed_total", 'reason="client_cert"')
        row(f"pod {tag}: sessions closed with reason client_cert during the soak", int(cc), "0 (A15-P; no client CA change)", cc == 0)
    res = []
    for i, r in enumerate(rot_times):
        before = [v for t, v in an if t < r]
        nxt = rot_times[i + 1] if i + 1 < len(rot_times) else t1
        after = [v for t, v in an if r + 300_000 <= t < nxt]
        if before and after:
            res.append(after[0] - before[-1])
    if res:
        row(f"pod {tag}: anonymous RSS change across each rotation (last sample before it to 5 min after; mean / min / max)", f"{sum(res) / len(res) / 1024:+.0f} / {min(res) / 1024:+.0f} / {max(res) / 1024:+.0f} KiB over {len(res)} rotations", "recorded (18-rss section 5, item 5)", True)


def probe(name):
    p = os.path.join(out, name)
    if not os.path.exists(p):
        return None
    by = {}
    for line in open(p):
        parts = line.split(" ", 1)
        if len(parts) != 2 or parts[1].startswith("#"):
            continue
        ip, rest = parts
        key, val = rest.rsplit(" ", 1)
        by.setdefault(ip, {})[key] = float(val)
    return by


tb, ta = probe("tls-before.txt"), probe("tls-after.txt")
if tb and ta:
    LIMIT = 72 * 1024
    tot_c = tot_a = tot_r = 0.0
    for ip in sorted(set(tb) & set(ta)):
        def g(d, prefix, contains=""):
            return sum(v for k, v in d.items() if k.startswith(prefix) and contains in k)
        dc = g(ta[ip], OPEN, 'mqtts"') - g(tb[ip], OPEN, 'mqtts"')
        da = g(ta[ip], ANON) - g(tb[ip], ANON)
        dr = g(ta[ip], "fastwaf_gw_budget_bytes", 'kind="reserved"') - g(tb[ip], "fastwaf_gw_budget_bytes", 'kind="reserved"')
        tot_c, tot_a, tot_r = tot_c + dc, tot_a + da, tot_r + dr
        if dc > 0:
            row(f"proxy {ip.split('.')[-1]}: anonymous RSS per added TLS Terminate connection ({int(dc)} added, one full-size record each way)", f"{da / dc / 1024:.1f} KiB", "<= 72 KiB (A21)", da / dc <= LIMIT)
            row(f"proxy {ip.split('.')[-1]}: budget reservation per added TLS Terminate connection", f"{dr / dc / 1024:.1f} KiB", "recorded (reserve 32 KiB + TLS 40 KiB + live buffers)", True)
    if tot_c > 0:
        row("both pods: anonymous RSS per added TLS Terminate connection", f"{tot_a / tot_c / 1024:.1f} KiB ({int(tot_c)} connections)", "<= 72 KiB (A21; above reopens A21)", tot_a / tot_c <= LIMIT)
    else:
        row("TLS Terminate connections added in the per-connection probe", "0", "> 0", False)
thp = os.path.join(out, "node-thp.txt")
if os.path.exists(thp):
    row("kind node THP settings (enabled, defrag, khugepaged/max_ptes_none)", "; ".join(l.strip() for l in open(thp) if l.strip()), "recorded (18-rss section 5, item 6)", True)
for r in rows:
    print("\t".join(r))
