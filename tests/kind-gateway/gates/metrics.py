"""Print Prometheus metrics of gateway proxy pods.

Usage: metrics.py IP[,IP...] [PREFIX...]
Each output line is "<ip> <metric line>". Lines are filtered by the given prefixes.
"""

import sys
import urllib.request


def fetch(ip: str) -> str:
    with urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=5) as r:
        return r.read().decode()


def main() -> None:
    ips = sys.argv[1].split(",")
    prefixes = sys.argv[2:]
    for ip in ips:
        try:
            text = fetch(ip)
        except OSError as e:
            print(f"{ip} #error {e}")
            continue
        for line in text.splitlines():
            if line.startswith("#"):
                continue
            if not prefixes or any(line.startswith(p) for p in prefixes):
                print(f"{ip} {line}")


if __name__ == "__main__":
    main()
