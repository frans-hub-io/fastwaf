"""Filter JSON log lines from stdin by their timestamp.

Usage: logtime.py --after UNIX_MS   prints "<unix_ms> <line>" for lines at or after UNIX_MS.
Understands the tracing JSON "timestamp" field (RFC 3339) and the audit "tsMs" field.
"""

import datetime
import json
import sys


def ts_of(line: str):
    try:
        o = json.loads(line)
    except ValueError:
        return None
    if "tsMs" in o:
        return int(o["tsMs"])
    t = o.get("timestamp")
    if not t:
        return None
    t = t.replace("Z", "+00:00")
    if "." in t:
        head, rest = t.split(".", 1)
        frac = "".join(ch for ch in rest if ch.isdigit())
        tz = rest[len(frac):]
        t = f"{head}.{frac[:6]}{tz}"
    return int(datetime.datetime.fromisoformat(t).timestamp() * 1000)


def main() -> None:
    after = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[1] == "--after" else 0
    for line in sys.stdin:
        line = line.rstrip("\n")
        t = ts_of(line)
        if t is not None and t >= after:
            print(t, line)


if __name__ == "__main__":
    main()
