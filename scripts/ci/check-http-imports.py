#!/usr/bin/env python3
"""Only fastwaf-http-core may use the HTTP library directly (hyper, hyper-util, h2, h3, quinn,
httparse).

Checks the dependency tables of every Cargo.toml, renamed dependencies included, and every
path to these crates in Rust code. The versions in [workspace.dependencies] are allowed.
"""

import pathlib
import re
import sys
import tomllib

CRATES = ("hyper", "hyper-util", "h2", "h3", "h3-quinn", "quinn", "httparse")
OWNER = "crates/fastwaf-http-core/"
SKIP = {"target", ".git", "node_modules"}
KINDS = ("dependencies", "dev-dependencies", "build-dependencies")

NAMES = "|".join(sorted((c.replace("-", "_") for c in CRATES), key=len, reverse=True))
NOT_CODE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\.|[^'\\])'""", re.S
)
PATH = re.compile(
    rf"(?<![\w.])(?:(?:{NAMES})\s*::|(?:use|extern\s+crate)\s+(?:::\s*)?(?:r#)?(?:{NAMES})\b)"
)


def manifest_errors(text):
    data = tomllib.loads(text)
    tables = [data, *data.get("target", {}).values()]
    for table in tables:
        for kind in KINDS:
            for name, spec in table.get(kind, {}).items():
                package = spec.get("package", name) if isinstance(spec, dict) else name
                if package in CRATES:
                    yield f"[{kind}] {package}"


def source_errors(text):
    code = NOT_CODE.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)
    for found in PATH.finditer(code):
        line = code.count("\n", 0, found.start()) + 1
        yield f"line {line}: {' '.join(found.group().split())}"


def check(root):
    errors = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if SKIP & set(relative.parts) or relative.as_posix().startswith(OWNER):
            continue
        if path.name == "Cargo.toml":
            found = manifest_errors(path.read_text(encoding="utf-8"))
        elif path.suffix == ".rs":
            found = source_errors(path.read_text(encoding="utf-8"))
        else:
            continue
        errors.extend(f"{relative}: {e}" for e in found)
    return errors


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else __file__).resolve()
    if len(sys.argv) <= 1:
        root = root.parents[2]
    errors = check(root)
    for error in errors:
        print(f"{error}: only {OWNER} may use the HTTP library directly", file=sys.stderr)
    if not errors:
        print(f"the HTTP library is used directly only in {OWNER}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
