"""Replace cluster addresses in gate results with documentation addresses (RFC 5737).

Usage: redact.py DIR...   (rewrites text files in place; the same address maps to the same
documentation address across all files of one call)
Pod and node addresses (10.0.0.0/8 outside the Service range) map to 198.51.100.0/24, Service
addresses (10.96.0.0/12) and kind Docker network addresses (172.16.0.0/12) to 203.0.113.0/24.
"""

import ipaddress
import os
import re
import sys

IP = re.compile(r"(?<![\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])")
SERVICES = ipaddress.ip_network("10.96.0.0/12")
pods, others = {}, {}


def repl(m):
    ip = ipaddress.ip_address(m.group(1))
    if ip.is_private and ip in ipaddress.ip_network("10.0.0.0/8") and ip not in SERVICES:
        table, prefix = pods, "198.51.100."
    else:
        table, prefix = others, "203.0.113."
    if m.group(1) not in table:
        table[m.group(1)] = f"{prefix}{len(table) + 20}"
        if len(table) > 230:
            raise SystemExit("more than 230 distinct addresses")
    return table[m.group(1)]


for d in sys.argv[1:]:
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            try:
                text = open(p, encoding="utf-8").read()
            except UnicodeDecodeError:
                continue
            new = IP.sub(repl, text)
            if new != text:
                open(p, "w", encoding="utf-8").write(new)
print(f"redacted {len(pods)} pod/node and {len(others)} service/network addresses")
