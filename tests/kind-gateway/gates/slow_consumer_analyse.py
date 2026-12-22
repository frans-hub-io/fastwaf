"""Rows for one slow-consumer run (see slow_consumer.py).

Usage: slow_consumer_analyse.py RUN.json [BROKER_MEMORY.txt [PROXY_CGROUP.txt]]
"""

import json
import sys

BOUND = 32 * 1024 + 268_288 + 2 * 262_144 + 2 * 262_144
run = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
if len(sys.argv) > 2:
    mem = [int(parts[1]) for parts in (l.split() for l in open(sys.argv[2])) if len(parts) == 2]
    if mem:
        run["broker_memory"] = f"{mem[0] / 1048576:.0f} / {max(mem) / 1048576:.0f} MiB"
n = run["stalled"]
marks = run["marks"]
samples = run["samples"]
ips = [k for k in samples[0] if k != "t"]


def val(sample, ip, prefix, contains=""):
    tot = 0.0
    for k, v in sample.get(ip, {}).items():
        if k.startswith(prefix) and contains in k:
            tot += v
    return tot


def stalled_closed(sample):
    return sum(val(sample, ip, "fastwaf_gw_sessions_closed_total", 'reason="stalled"') for ip in ips)


base = [s for s in samples if s["t"] <= marks["baseline_end"]]
during = [s for s in samples if s["t"] >= marks["load_start"]]
b_last = base[-1]
rss_growth = 0.0
for ip in ips:
    r0 = val(b_last, ip, "fastwaf_gw_process_resident_memory_bytes")
    r1 = max(val(s, ip, "fastwaf_gw_process_resident_memory_bytes") for s in during)
    rss_growth += max(0.0, r1 - r0)
peak = max(val(s, ip, "fastwaf_gw_conn_buffered_bytes_peak") for s in samples for ip in ips)
live_max = max(val(s, ip, "fastwaf_gw_conn_buffered_bytes_max") for s in samples for ip in ips)
closed0 = stalled_closed(b_last)
first_close = None
all_closed = None
for s in during:
    d = stalled_closed(s) - closed0
    if d > 0 and first_close is None:
        first_close = s["t"] - marks["load_start"]
    if d >= n and all_closed is None:
        all_closed = s["t"] - marks["load_start"]
closed = stalled_closed(samples[-1]) - closed0
lat = run["latency_ms"]
limit = n * BOUND * 1.1

rows = [
    (f"N={n}: largest per-connection buffered bytes (peak since pod start)", f"{int(peak)} B", f"<= {BOUND} B (GW-9 bound)", peak <= BOUND),
    (f"N={n}: largest live per-connection buffered bytes seen in a sample", f"{int(live_max)} B", f"<= {BOUND} B", live_max <= BOUND),
    (f"N={n}: pod RSS growth (sum of both pods)", f"{rss_growth / 1048576:.1f} MiB", f"<= {limit / 1048576:.1f} MiB (N x bound + 10 %)", rss_growth <= limit),
    (f"N={n}: stalled connections closed with reason stalled", f"{int(closed)} of {n}", f"{n} of {n}", closed == n),
    (f"N={n}: first stalled close after the publisher started", f"{first_close:.1f} s" if first_close is not None else "none", ">= 30 s (write_stall_timeout)", first_close is not None and first_close >= 30),
    (f"N={n}: all stalled connections closed after the publisher started", f"{all_closed:.1f} s" if all_closed is not None else "not all", "recorded", all_closed is not None),
    (f"N={n}: 64 KiB messages published", run["published"], "recorded", True),
]
d = run.get("latency_direct_ms")
if d and d.get("load_p99") is not None and lat.get("load_p99") is not None:
    rows.append((f"N={n}: probe p99 through the proxy vs the same probe directly to the broker, both while the publisher runs (A22)", f"{lat['load_p99']:.2f} ms vs {d['load_p99']:.2f} ms ({lat['load_n']} and {d['load_n']} samples)", f"<= {2 * d['load_p99']:.2f} ms (2 x direct p99, same window)", lat["load_p99"] <= 2 * d["load_p99"]))
    rows.append((f"N={n}: proxy-added p99 (through minus direct, same window)", f"{lat['load_p99'] - d['load_p99']:.2f} ms (p50 {lat['load_p50'] - d['load_p50']:.2f} ms)", "recorded", True))
    rows.append((f"N={n}: probe through the proxy, p99 while the publisher runs vs its idle baseline", f"{lat['load_p99']:.2f} ms vs {lat['baseline_p99']:.2f} ms (p50 {lat['load_p50']:.2f} vs {lat['baseline_p50']:.2f})", "recorded (row before A22)", True))
    rows.append((f"N={n}: probe directly to the broker, p99 while the publisher runs vs its idle baseline", f"{d['load_p99']:.2f} ms vs {d['baseline_p99']:.2f} ms (p50 {d['load_p50']:.2f} vs {d['baseline_p50']:.2f})", "recorded", True))
else:
    rows.append((f"N={n}: probe p99 through the proxy vs directly to the broker, same window (A22)", "no direct probe samples", "2 x direct p99", False))
anon0 = sum(val(b_last, ip, "fastwaf_gw_process_anon_rss_bytes") for ip in ips)
if anon0:
    ag = sum(max(0.0, max(val(s, ip, "fastwaf_gw_process_anon_rss_bytes") for s in during) - val(b_last, ip, "fastwaf_gw_process_anon_rss_bytes")) for ip in ips)
    rows.append((f"N={n}: pod anonymous RSS growth (sum of both pods)", f"{ag / 1048576:.1f} MiB", "recorded", True))
if len(sys.argv) > 3 and run.get("t0_ms"):
    t0 = run["t0_ms"]
    load0 = t0 + marks["load_start"] * 1000
    base_end = t0 + marks["baseline_end"] * 1000
    pods = {}
    for line in open(sys.argv[3]):
        parts = line.split()
        if len(parts) < 4:
            continue
        ts, pod, kv = int(parts[0]), parts[1], parts[2:]
        vals = dict(zip(kv[0::2], (int(x) for x in kv[1::2])))
        pods.setdefault(pod, []).append((ts, vals))
    grow = sock_peak = 0
    for pod, series in pods.items():
        b = [v for t, v in series if t <= base_end]
        d = [v for t, v in series if t >= load0]
        if b and d:
            grow += max(0, max(v.get("current", 0) for v in d) - b[-1].get("current", 0))
            sock_peak += max(v.get("sock", 0) for v in d)
    if pods:
        rows.append((f"N={n}: proxy pod cgroup memory.current growth, kernel socket buffers included (sum of both pods)", f"{grow / 1048576:.1f} MiB", "recorded (A29-P: kernel buffers bounded, not reserved)", True))
        rows.append((f"N={n}: proxy pod cgroup socket memory (memory.stat sock), peak during the load (sum of both pods)", f"{sock_peak / 1048576:.1f} MiB", "recorded", True))
br = run.get("broker_memory")
if br:
    rows.append((f"N={n}: broker container memory, before / peak", br, "recorded (diagnostic)", True))
for name, got, thr, ok in rows:
    print(f"{name}\t{got}\t{thr}\t{'PASS' if ok else 'FAIL'}")
