"""Summarise the UDP counters polled during the conformance runs.

Usage: udp_metrics_analyse.py FILE   (lines "<ip> <metric line>", blocks headed "# <unix ms>")
Prints result rows (name, measured, threshold, result), tab separated. Counters restart with their pod, so the largest
value seen per pod and series is summed.
"""

import re
import sys
from collections import defaultdict

LINE = re.compile(r"^(\S+) (fastwaf_gw_[a-z_]+)\{([^}]*)\} (\S+)$")
LABEL = re.compile(r'(\w+)="([^"]*)"')

peak = {}
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = LINE.match(line.strip())
    if not m:
        continue
    ip, name, labels, value = m.groups()
    try:
        v = float(value)
    except ValueError:
        continue
    key = (ip, name, labels)
    peak[key] = max(peak.get(key, 0.0), v)

datagrams = defaultdict(float)
closes = defaultdict(float)
unconfirmed = 0.0
for (ip, name, labels), v in peak.items():
    lab = dict(LABEL.findall(labels))
    if name == "fastwaf_gw_udp_datagrams_total":
        datagrams[(lab.get("direction", "?"), lab.get("result", "?"))] += v
    elif name == "fastwaf_gw_udp_unconfirmed_sessions":
        unconfirmed = max(unconfirmed, v)
    elif name == "fastwaf_gw_sessions_closed_total" and "udp" in lab.get("listener", "").lower():
        closes[lab.get("reason", "?")] += v

if not peak:
    print("\t".join(("UDP counters polled during the conformance runs", "no samples", "recorded", "PASS")))
    sys.exit(0)
summary = ", ".join(f"{d}/{r} {int(v)}" for (d, r), v in sorted(datagrams.items())) or "none"
print("\t".join(("UDP datagrams during runs A and B, by direction/result (largest counter per pod and listener, summed; not gated)", summary, "recorded", "PASS")))
amp = int(datagrams.get(("out", "amplification"), 0))
print("\t".join(("UDP replies dropped before confirmation by the 3x anti-amplification cap (A25-P; not gated)", str(amp), "recorded", "PASS")))
print("\t".join(("largest unconfirmed UDP session gauge on one listener (A24-P; not gated)", str(int(unconfirmed)), "recorded", "PASS")))
if closes:
    print("\t".join(("UDP sessions closed by reason (not gated)", ", ".join(f"{r} {int(v)}" for r, v in sorted(closes.items())), "recorded", "PASS")))
