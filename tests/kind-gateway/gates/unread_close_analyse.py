"""Unread-close analysis: prints result rows. Usage: unread_close_analyse.py OUT LIMIT_BYTES COUNT RESTARTS_BEFORE RESTARTS_AFTER"""

import json
import os
import sys

out, limit, count, before, after = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])


def load(name):
    return [json.loads(l) for l in open(os.path.join(out, name)) if l.startswith("{")]


def row(name, got, thr, ok):
    print(f"{name}\t{got}\t{thr}\t{'PASS' if ok else 'FAIL'}")


def mib(v):
    return f"{v / 1048576:.0f} MiB"


mem = []
for line in open(os.path.join(out, "cgroup.txt")):
    p = line.split()
    if len(p) >= 9:
        mem.append((int(p[0]), {k: int(v) for k, v in zip(p[1::2], p[2::2])}))
left, near = load("leave.jsonl"), load("ordinary.jsonl")
end = left[-1] if left else {"connects": 0, "refused": 0, "ended": 0, "open": 0}
row("connections of the client that does not read: made / refused", f"{end['connects']} / {end['refused']}", "> 0 made", end["connects"] > 0)
row("of them ended by the proxy before the end", end["ended"], "recorded", True)
n = near[-1] if near else {"open": 0, "closed": -1, "refused": -1, "downloads": 0, "complete": 0, "slowest_ms": 0}
row("ordinary connections open at the end / wanted", f"{n['open']} / {count}", str(count), n["open"] == count)
row("ordinary connections closed or refused", f"{n['closed']} / {n['refused']}", "0 / 0", n["closed"] == 0 and n["refused"] == 0)
row("downloads on new connections: complete / started", f"{n['complete']} / {n['downloads']}", "all", 0 < n["downloads"] == n["complete"])
row("slowest download, ms", n["slowest_ms"], "recorded", True)
cur = max((m["current"] for _, m in mem), default=0)
row("proxy pod memory.current, peak", f"{mib(cur)} of {mib(limit)}", "<= 90 % of the memory limit", bool(mem) and cur <= 0.9 * limit)
for k in ("anon", "sock", "kernel"):
    row(f"proxy pod memory.stat {k}, peak", mib(max((m.get(k, 0) for _, m in mem), default=0)), "recorded", True)
if mem and left:
    span = [m.get("sock", 0) for t, m in mem if left[0]["ts"] <= t <= left[-1]["ts"]]
    step = max(1, len(span) // 6)
    row("memory.stat sock during the load, MiB", " ".join(f"{v / 1048576:.0f}" for v in span[::step]), "recorded", True)
for line in open(os.path.join(out, "metrics-load.txt")):
    if "memory_guard_state" in line:
        row("memory guard state during the load (0 normal, 1 hold, 2 shed)", line.split()[-1], "recorded", True)
row("sockets without a process on the node, peak", max((m.get("orphan", 0) for _, m in mem), default=0), "recorded", True)
row("proxy container restarts during the gate", after - before, "0", after == before)
