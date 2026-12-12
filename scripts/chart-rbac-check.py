#!/usr/bin/env python3
"""Compare the controller RBAC rendered by the chart with the generated deploy/rbac example.

Usage: chart-rbac-check.py RENDERED.yaml GENERATED.yaml

Both files are multi-document YAML streams. Only ServiceAccount fastwaf-controller, Role,
RoleBinding, ClusterRole and ClusterRoleBinding documents are compared. Rules are flattened to
(apiGroup, resource, resourceName, verb) tuples per object, so the order and the grouping of
rules do not matter, but every granted permission must match exactly; metadata other than the
kind, namespace and name is ignored. Python 3 standard library only; the YAML reader handles
the block and flow subset that Helm and the generator emit.
"""

import json
import re
import sys

KINDS = {"ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}


def scalar(text):
    text = text.strip()
    if text.startswith("["):
        return flow_list(text)
    if text.startswith('"'):
        return json.loads(text)
    if text.startswith("'"):
        return text[1:-1].replace("''", "'")
    if text in ("null", "~", ""):
        return None
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def flow_list(text):
    inner = text.strip()[1:-1].strip()
    if not inner:
        return []
    items, cur, quote = [], "", None
    for ch in inner:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch == ",":
            items.append(cur)
            cur = ""
        else:
            cur += ch
    items.append(cur)
    return [scalar(i) for i in items]


def split_key(text):
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] == " "):
            return scalar(text[:i]), text[i + 1 :].strip()
    return None, text


def parse(lines):
    rows = [(len(l) - len(l.lstrip(" ")), l.strip()) for l in lines if l.strip()]
    value, _ = block(rows, 0, rows[0][0])
    return value


def block(rows, i, indent):
    if rows[i][1].startswith("- ") or rows[i][1] == "-":
        return sequence(rows, i, indent)
    return mapping(rows, i, indent)


def sequence(rows, i, indent):
    out = []
    while i < len(rows) and rows[i][0] == indent and (rows[i][1].startswith("- ") or rows[i][1] == "-"):
        rest = rows[i][1][1:].strip()
        if not rest:
            val, i = block(rows, i + 1, rows[i + 1][0])
        else:
            key, _ = split_key(rest)
            if key is not None and not rest.startswith(("[", '"', "'")):
                rows[i] = (indent + 2, rest)
                val, i = mapping(rows, i, indent + 2)
            else:
                val = scalar(rest)
                i += 1
        out.append(val)
    return out, i


def mapping(rows, i, indent):
    out = {}
    while i < len(rows) and rows[i][0] == indent and not rows[i][1].startswith("- "):
        key, rest = split_key(rows[i][1])
        i += 1
        if rest:
            out[key] = scalar(rest)
        elif i < len(rows) and (
            rows[i][0] > indent or (rows[i][0] == indent and rows[i][1].startswith("- "))
        ):
            out[key], i = block(rows, i, rows[i][0])
        else:
            out[key] = None
    return out, i


def documents(path):
    text = open(path, encoding="utf-8").read()
    for chunk in re.split(r"(?m)^---\s*$", text):
        m = re.search(r"(?m)^kind:\s*(\S+)\s*$", chunk)
        if m and m.group(1) in KINDS:
            doc = parse(chunk.splitlines())
            if doc["kind"] == "ServiceAccount" and doc["metadata"]["name"] != "fastwaf-controller":
                continue
            yield doc


def normalize(doc):
    meta = doc["metadata"]
    key = (doc["kind"], meta.get("namespace", "-"), meta["name"])
    body = {}
    if "rules" in doc:
        perms = set()
        for r in doc["rules"] or []:
            for g in r.get("apiGroups") or []:
                for res in r.get("resources") or []:
                    for name in r.get("resourceNames") or [None]:
                        for verb in r.get("verbs") or []:
                            perms.add((g, res, name or "", verb))
        body["rules"] = sorted(perms)
    if "roleRef" in doc:
        body["roleRef"] = doc["roleRef"]
        body["subjects"] = sorted(json.dumps(s, sort_keys=True) for s in doc["subjects"])
    return key, body


def load(path):
    out = {}
    for doc in documents(path):
        key, body = normalize(doc)
        if key in out:
            sys.exit(f"{path}: duplicate {key}")
        out[key] = body
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    rendered, generated = load(sys.argv[1]), load(sys.argv[2])
    errors = []
    for key in sorted(set(rendered) | set(generated)):
        label = "/".join(key)
        if key not in generated:
            errors.append(f"{label}: rendered by the chart, not generated")
        elif key not in rendered:
            errors.append(f"{label}: generated, missing in the chart")
        elif rendered[key] != generated[key]:
            for part in ("rules", "roleRef", "subjects"):
                a, b = rendered[key].get(part), generated[key].get(part)
                if a == b:
                    continue
                if part == "rules":
                    for p in sorted(set(a) - set(b)):
                        errors.append(f"{label}: chart grants extra {p}")
                    for p in sorted(set(b) - set(a)):
                        errors.append(f"{label}: chart lacks {p}")
                else:
                    errors.append(f"{label}: {part} differ: chart {a} generated {b}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print(f"rbac match: {len(rendered)} objects")


if __name__ == "__main__":
    main()
