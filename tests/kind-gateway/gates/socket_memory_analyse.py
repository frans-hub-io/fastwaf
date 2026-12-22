"""Socket-memory analysis: prints result rows. Usage: socket_memory_analyse.py OUT LIMIT_BYTES COUNT RESTARTS_BEFORE RESTARTS_AFTER LAST_STATE"""

import json
import os
import sys

out, limit, count, before, after = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
last = sys.argv[6] if len(sys.argv) > 6 else ""
load = [json.loads(l) for l in open(os.path.join(out, "readers.jsonl")) if l.startswith("{")]
mem = []
for line in open(os.path.join(out, "cgroup.txt")):
    p = line.split()
    if len(p) >= 9:
        mem.append((int(p[0]), {k: int(v) for k, v in zip(p[1::2], p[2::2])}))


def row(name, got, thr, ok):
    print(f"{name}\t{got}\t{thr}\t{'PASS' if ok else 'FAIL'}")


def mib(v):
    return f"{v / 1048576:.0f} MiB"


peak_open = max((e["open"] for e in load), default=0)
end = load[-1] if load else {"open": 0, "closed": 0, "refused": 0, "connects": 0}
row("slow readers open at once (peak) / wanted", f"{peak_open} / {count}", "> 0; the proxy may refuse above its budget", peak_open > 0)
row("slow readers open at the end", end["open"], "recorded", True)
row("connections closed or refused over the gate", f"{end['closed']} / {end['refused']}", "recorded", True)
cur = max((m["current"] for _, m in mem), default=0)
row("proxy pod memory.current, peak", f"{mib(cur)} of {mib(limit)}", "<= 90 % of the memory limit", bool(mem) and cur <= 0.9 * limit)
for k in ("anon", "sock", "kernel"):
    row(f"proxy pod memory.stat {k}, peak", mib(max((m.get(k, 0) for _, m in mem), default=0)), "recorded", True)
top = max(mem, key=lambda x: x[1]["current"], default=None)
if top and load:
    n = min(load, key=lambda e: abs(e["ts"] - top[0]))["open"]
    if n:
        row("memory.current per open connection at the peak", f"{(top[1]['current'] - mem[0][1]['current']) / n / 1024:.0f} KiB ({n} open)", "recorded", True)
after_path = os.path.join(out, "after.jsonl")
new = [json.loads(l) for l in open(after_path) if l.startswith("{")] if os.path.exists(after_path) else []
if mem:
    row("proxy pod memory.current / anon 60 s after the load", f"{mib(mem[-1][1]['current'])} / {mib(mem[-1][1].get('anon', 0))}", "recorded", True)
served = new[-1]["open"] if new else 0
row("new connections served 60 s after the load / opened", f"{served} / 20", "20", served == 20 and new[-1]["bytes"] > 0)
row("proxy container restarts during the gate", f"{after - before}{' (' + last + ')' if last else ''}", "0", after == before)
