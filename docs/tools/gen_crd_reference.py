#!/usr/bin/env python3
"""Generate docs/reference/fastwafpolicy.md from deploy/crds/fastwafpolicies.yaml.

Standard library only. The CRD file is written by `fastwaf crd` in block style, so a small
YAML subset reader is enough: block mappings and sequences, plain, single-quoted and
double-quoted scalars, block scalars (| and >) and empty flow collections.

Usage: python3 docs/tools/gen_crd_reference.py [--crd PATH] [--out PATH] [--check]
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class YamlError(Exception):
    pass


def _strip_comment(text):
    # The generated CRD has no comments; only a leading document marker is skipped.
    return text


def _scalar(token):
    token = token.strip()
    if token == "":
        return None
    if token[0] == '"':
        try:
            return json.loads(_dq_to_json(token))
        except ValueError as exc:
            raise YamlError("bad double-quoted scalar: %s" % token) from exc
    if token[0] == "'":
        if token[-1] != "'" or len(token) < 2:
            raise YamlError("bad single-quoted scalar: %s" % token)
        return token[1:-1].replace("''", "'")
    if token == "[]":
        return []
    if token == "{}":
        return {}
    if token in ("true", "false"):
        return token == "true"
    if token in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if re.fullmatch(r"-?\d+\.\d*([eE][-+]?\d+)?", token):
        return float(token)
    return token


def _dq_to_json(token):
    # YAML double-quoted escapes used by the generator are JSON compatible, except \e-style
    # escapes which do not occur in the CRD.
    return token


class Lines:
    def __init__(self, text):
        self.rows = []
        for raw in text.splitlines():
            if raw.strip() == "" or raw.strip() == "---":
                self.rows.append((None, raw))
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            self.rows.append((indent, raw))
        self.pos = 0

    def peek(self):
        while self.pos < len(self.rows) and self.rows[self.pos][0] is None:
            if self.rows[self.pos][1].strip() == "":
                pass
            self.pos += 1
        if self.pos >= len(self.rows):
            return None
        return self.rows[self.pos]


def _split_key(content):
    """Split `key: value` honouring quoted keys. Returns (key, rest) or None."""
    if content.startswith('"') or content.startswith("'"):
        quote = content[0]
        end = content.find(quote, 1)
        if end > 0 and content[end + 1 : end + 2] == ":":
            return content[1:end], content[end + 2 :].strip()
        return None
    match = re.match(r"^([^\s:][^:]*?|[^\s:]):(?:\s+(.*))?$", content)
    if match and not content.startswith("- "):
        key = match.group(1)
        if re.search(r"[\[\]{}]", key):
            return None
        return key, (match.group(2) or "").strip()
    return None


def _block_scalar(lines, parent_indent, header):
    style = header[0]
    chomp = "-" if header.endswith("-") else ("+" if header.endswith("+") else "")
    collected = []
    block_indent = None
    while lines.pos < len(lines.rows):
        indent, raw = lines.rows[lines.pos]
        if indent is None:
            collected.append("")
            lines.pos += 1
            continue
        if indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = indent
        collected.append(raw[block_indent:])
        lines.pos += 1
    while collected and collected[-1] == "" and chomp != "+":
        collected.pop()
    if style == "|":
        text = "\n".join(collected)
    else:
        text = ""
        for i, line in enumerate(collected):
            if i == 0:
                text = line
            elif line == "":
                text += "\n"
            elif collected[i - 1] == "":
                text += line
            else:
                text += " " + line
    if chomp == "" and collected:
        text += "\n"
    return text


def _plain_continuation(lines, indent, first):
    parts = [first]
    while True:
        nxt = lines.peek()
        if nxt is None or nxt[0] <= indent:
            break
        parts.append(nxt[1].strip())
        lines.pos += 1
    return " ".join(parts)


def _inline_value(lines, rest, indent):
    if rest == "":
        return _node(lines, indent)
    if rest[0] in "|>" and re.fullmatch(r"[|>][-+]?", rest):
        return _block_scalar(lines, indent, rest)
    if rest[0] in "\"'":
        return _scalar(rest)
    if rest in ("[]", "{}"):
        return _scalar(rest)
    nxt = lines.peek()
    if nxt is not None and nxt[0] > indent and not rest.startswith(("- ",)):
        return _scalar(_plain_continuation(lines, indent, rest))
    return _scalar(rest)


def _node(lines, parent_indent):
    row = lines.peek()
    if row is None or row[0] <= parent_indent and not row[1].lstrip().startswith("- "):
        return None
    indent, raw = row
    content = raw.strip()
    if content.startswith("- ") or content == "-":
        return _sequence(lines, indent)
    return _mapping(lines, indent)


def _mapping(lines, indent):
    result = {}
    while True:
        row = lines.peek()
        if row is None or row[0] != indent:
            break
        content = row[1].strip()
        if content.startswith("- ") or content == "-":
            break
        pair = _split_key(content)
        if pair is None:
            raise YamlError("cannot parse mapping line: %r" % row[1])
        lines.pos += 1
        key, rest = pair
        result[key] = _inline_value(lines, rest, indent)
    return result


def _sequence(lines, indent):
    result = []
    while True:
        row = lines.peek()
        if row is None or row[0] != indent:
            break
        content = row[1].strip()
        if not (content.startswith("- ") or content == "-"):
            break
        body = content[2:].strip() if content != "-" else ""
        if body == "":
            lines.pos += 1
            result.append(_node(lines, indent))
            continue
        pair = _split_key(body)
        if pair is None:
            lines.pos += 1
            result.append(_scalar(body))
            continue
        # A mapping that starts on the dash line: rewrite the row so that the first key sits at
        # the item's content indent, then parse the mapping from there.
        item_indent = indent + 2
        lines.rows[lines.pos] = (item_indent, " " * item_indent + body)
        result.append(_mapping(lines, item_indent))
    return result


def load_yaml(text):
    lines = Lines(text)
    first = lines.peek()
    if first is None:
        return None
    return _node(lines, -1)


# ---------------------------------------------------------------------------
# Markdown generation
# ---------------------------------------------------------------------------

EDITION_MARK = "Enterprise"


def esc(text):
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def type_of(schema):
    kind = schema.get("type", "object")
    if "x-kubernetes-int-or-string" in schema:
        return "int or string"
    if kind == "array":
        items = schema.get("items", {})
        inner = type_of(items)
        return "[]" + inner
    if kind == "object" and "additionalProperties" in schema and "properties" not in schema:
        return "map[string]" + type_of(schema["additionalProperties"])
    fmt = schema.get("format")
    if kind == "integer" and fmt:
        return "integer (%s)" % fmt
    return kind


def constraints(schema):
    out = []
    if "enum" in schema:
        out.append("one of: " + ", ".join("`%s`" % v for v in schema["enum"]))
    for key, label in (
        ("minimum", "min"),
        ("maximum", "max"),
        ("minLength", "minLength"),
        ("maxLength", "maxLength"),
        ("minItems", "minItems"),
        ("maxItems", "maxItems"),
        ("minProperties", "minProperties"),
        ("maxProperties", "maxProperties"),
    ):
        if key in schema:
            value = schema[key]
            if isinstance(value, float) and value.is_integer():
                value = int(value)
            out.append("%s %s" % (label, value))
    if "pattern" in schema:
        out.append("pattern `%s`" % schema["pattern"])
    if schema.get("uniqueItems"):
        out.append("unique items")
    return "; ".join(out)


def default_of(schema):
    if "default" in schema:
        return "`%s`" % json.dumps(schema["default"], separators=(",", ":"))
    return ""


INTERNAL_REF = re.compile(r"\s*\((?:ADR|FW|contract)[^)]*\)|,?\s*ADR-\d+")


def clean(text):
    return INTERNAL_REF.sub("", text or "")


def first_paragraph(text):
    if not text:
        return ""
    return esc(clean(text).strip().split("\n\n")[0])


def rule_lines(schema):
    rules = []
    for item in schema.get("x-kubernetes-validations", []) or []:
        rules.append((item.get("message", ""), item.get("rule", "")))
    return rules


def walk(path, schema, required, rows, rules, sections, depth):
    """Collect rows for every property below `schema`."""
    props = schema.get("properties", {})
    for name in sorted(props):
        child = props[name]
        child_path = path + "." + name if path else name
        child_required = name in schema.get("required", [])
        kind = type_of(child)
        rows.append(
            (
                child_path,
                kind,
                "yes" if child_required else "",
                default_of(child),
                constraints(child),
                first_paragraph(child.get("description", "")),
            )
        )
        for message, rule in rule_lines(child):
            rules.append((child_path, message, rule))
        target = child
        if child.get("type") == "array" and isinstance(child.get("items"), dict):
            target = child["items"]
            for message, rule in rule_lines(target):
                rules.append((child_path + "[]", message, rule))
            child_path = child_path + "[]"
        elif "additionalProperties" in child and isinstance(child["additionalProperties"], dict):
            target = child["additionalProperties"]
            child_path = child_path + ".<key>"
        if target.get("properties"):
            walk(child_path, target, required, rows, rules, sections, depth + 1)


def table(rows):
    lines = [
        "| Field | Type | Required | Default | Constraints | Description |",
        "|---|---|---|---|---|---|",
    ]
    for path, kind, req, default, cons, desc in rows:
        lines.append(
            "| `%s` | %s | %s | %s | %s | %s |"
            % (path, esc(kind), req, default, esc(cons), esc(desc))
        )
    return lines


def rules_block(rules):
    if not rules:
        return []
    lines = ["", "Validation rules (CEL, evaluated by the API server):", ""]
    lines.append("| Applies to | Rule | Message |")
    lines.append("|---|---|---|")
    for path, message, rule in rules:
        lines.append("| `%s` | `%s` | %s |" % (path or "(object)", rule.replace("|", "\\|").replace("`", "'"), esc(message)))
    return lines


def render(crd, source_name):
    spec = crd["spec"]
    version = spec["versions"][0]
    schema = version["schema"]["openAPIV3Schema"]
    names = spec["names"]
    out = []
    out.append("# FastWafPolicy reference")
    out.append("")
    out.append(
        "<!-- Generated by docs/tools/gen_crd_reference.py from %s. Do not edit by hand. -->"
        % source_name
    )
    out.append("")
    out.append("| Property | Value |")
    out.append("|---|---|")
    out.append("| API group and version | `%s/%s` |" % (spec["group"], version["name"]))
    out.append("| Kind | `%s` (plural `%s`, short name `%s`) |" % (names["kind"], names["plural"], ", ".join(names.get("shortNames", []))))
    out.append("| Scope | %s |" % spec["scope"])
    out.append("| Categories | %s |" % ", ".join("`%s`" % c for c in names.get("categories", [])))
    labels = crd["metadata"].get("labels", {})
    for key in sorted(labels):
        out.append("| CRD label | `%s: %s` |" % (key, labels[key]))
    cols = version.get("additionalPrinterColumns", [])
    if cols:
        out.append("| `kubectl get` columns | %s |" % ", ".join(c["name"] for c in cols))
    out.append("")
    out.append(
        "`FastWafPolicy` is a Gateway API inherited policy (GEP-713). `spec.defaults` can be "
        "overridden by more specific policies; `spec.overrides` cannot. How the levels combine "
        "is described in [Policy merging](../concepts/merging.md)."
    )
    out.append("")

    spec_schema = schema["properties"]["spec"]
    out.append("## spec")
    out.append("")
    top_rows = []
    top_rules = list(("(spec)", m, r) for m, r in rule_lines(spec_schema))
    for name in sorted(spec_schema.get("properties", {})):
        child = spec_schema["properties"][name]
        if name in ("defaults", "overrides"):
            top_rows.append(
                (
                    name,
                    "object (PolicySettings)",
                    "",
                    "",
                    "",
                    first_paragraph(child.get("description", "")),
                )
            )
            continue
        sub_rows = []
        walk("", {"properties": {name: child}, "required": spec_schema.get("required", [])}, [], sub_rows, top_rules, [], 0)
        top_rows.extend(sub_rows)
    out.extend(table(top_rows))
    out.extend(rules_block(top_rules))
    out.append("")

    for settings_name in ("defaults", "overrides"):
        pass
    defaults = spec_schema["properties"].get("defaults")
    if defaults:
        out.append("## spec.defaults and spec.overrides (PolicySettings)")
        out.append("")
        out.append(
            "`defaults` and `overrides` share one schema. All paths below are relative to either "
            "of them (`mode` means `spec.defaults.mode` or `spec.overrides.mode`)."
        )
        out.append("")
        for sec in sorted(defaults.get("properties", {})):
            child = defaults["properties"][sec]
            out.append("### %s" % sec)
            out.append("")
            desc = clean(child.get("description")).strip()
            if desc:
                out.append(desc)
                out.append("")
            rows = []
            rules = []
            rows.append((sec, type_of(child), "", default_of(child), constraints(child), ""))
            for message, rule in rule_lines(child):
                rules.append((sec, message, rule))
            target = child
            prefix = sec
            if child.get("type") == "array" and isinstance(child.get("items"), dict):
                target = child["items"]
                prefix = sec + "[]"
                for message, rule in rule_lines(target):
                    rules.append((prefix, message, rule))
            if target.get("properties"):
                walk(prefix, target, [], rows, rules, [], 0)
            out.extend(table(rows))
            out.extend(rules_block(rules))
            out.append("")

    status = schema["properties"].get("status")
    if status:
        out.append("## status")
        out.append("")
        rows = []
        rules = []
        walk("", status, [], rows, rules, [], 0)
        out.extend(table(rows))
        out.extend(rules_block(rules))
        out.append("")
        out.append(
            "Condition types and reasons are listed in [Conditions and reasons](conditions.md)."
        )
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crd", default=str(ROOT / "deploy/crds/fastwafpolicies.yaml"))
    parser.add_argument("--out", default=str(ROOT / "docs/reference/fastwafpolicy.md"))
    parser.add_argument("--check", action="store_true", help="fail if the output file is stale")
    parser.add_argument("--dump-json", action="store_true", help="print the parsed CRD as JSON")
    args = parser.parse_args(argv)
    text = Path(args.crd).read_text(encoding="utf-8")
    crd = load_yaml(text)
    if args.dump_json:
        json.dump(crd, sys.stdout, indent=1, sort_keys=True)
        return 0
    try:
        source = str(Path(args.crd).resolve().relative_to(ROOT))
    except ValueError:
        source = Path(args.crd).name
    rendered = render(crd, source)
    out = Path(args.out)
    if args.check:
        if not out.exists() or out.read_text(encoding="utf-8") != rendered:
            print("%s is stale; run docs/tools/gen_crd_reference.py" % out, file=sys.stderr)
            return 1
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
