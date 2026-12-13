#!/usr/bin/env python3
"""Print the CHANGELOG.md section of one version (the text between its heading and the next one)."""

import re
import sys
from pathlib import Path


def section(text, version):
    heading = re.compile(r"^## \[(?P<name>[^\]]+)\](?P<rest>.*)$")
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        match = heading.match(line)
        if match and match.group("name") == version:
            start = index + 1
            break
    if start is None:
        return None
    body = []
    for line in lines[start:]:
        if line.startswith("## ["):
            break
        body.append(line)
    return "\n".join(body).strip("\n")


def main(argv):
    if len(argv) not in (2, 3):
        print("usage: changelog-section.py VERSION [CHANGELOG.md]", file=sys.stderr)
        return 2
    version = argv[1].removeprefix("v")
    path = Path(argv[2]) if len(argv) == 3 else Path(__file__).resolve().parents[2] / "CHANGELOG.md"
    body = section(path.read_text(encoding="utf-8"), version)
    if not body:
        print(f"{path} has no non-empty section for {version}", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
