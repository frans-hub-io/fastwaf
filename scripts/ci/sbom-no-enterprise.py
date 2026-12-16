"""FW-L2: the image SBOM of the Community image lists no Enterprise crate.

usage: python3 -I sbom-no-enterprise.py SBOM.spdx.json [...]

Reads SPDX JSON written by syft from an image built with cargo-auditable and fails when a
package is an Enterprise crate (`fastwaf-enterprise`, `fastwaf-ee-*`, `fastwaf-console*`,
`fastwaf-license`, `franshub-*`) or when the SBOM names no Rust crate at all (a binary
without its embedded dependency list would pass any name check).
"""

import json
import re
import sys

ENTERPRISE = re.compile(r"^(fastwaf-enterprise|fastwaf-ee(-.*)?|fastwaf-console(-.*)?|fastwaf-license|franshub-.*)$")


def cargo_packages(doc):
    for p in doc.get("packages", []):
        for ref in p.get("externalRefs", []):
            if ref.get("referenceType") == "purl" and ref.get("referenceLocator", "").startswith("pkg:cargo/"):
                yield p.get("name", ""), p.get("versionInfo", "")
                break


def main(paths):
    if not paths:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    status = 0
    for path in paths:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        crates = list(cargo_packages(doc))
        bad = sorted({f"{n} {v}" for n, v in crates if ENTERPRISE.match(n)})
        if not crates:
            print(f"{path}: no Rust crate in the SBOM (was the binary built with cargo-auditable?)", file=sys.stderr)
            status = 1
        elif bad:
            for b in bad:
                print(f"{path}: Enterprise crate in the Community image: {b}", file=sys.stderr)
            status = 1
        else:
            print(f"{path}: {len(crates)} Rust crates, no Enterprise crate")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
