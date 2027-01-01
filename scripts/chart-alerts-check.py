#!/usr/bin/env python3
"""Check the PrometheusRule rendered by the chart.

Usage: chart-alerts-check.py RENDERED.yaml [--enterprise] [--gateway-only]

promtool is not needed. Per alert: a name from the expected list (no unexpected alert), a
severity label, a summary and a description (the description of the alerts that need an
operator action carries a "What to do" step), a `for` duration unless the alert is
intentionally instantaneous, and an expression that has balanced brackets and quotes, no
leftover Helm markers, and uses only metric names that are documented in
docs/reference/metrics.md or come from cAdvisor and kube-state-metrics. Annotation templates
({{ $value }}, {{ $labels.x }}) must be balanced and use only $value, $labels and the
functions humanize, humanizePercentage and humanizeDuration. Every alert must be named in
docs/operations/observability.md. FastWafLicenseExpiring is expected only with --enterprise. With --gateway-only (dataplane.enabled
false) the alerts about the data plane must be absent.
Requires Python 3.9+ and PyYAML.
"""

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL_METRICS = {"container_memory_working_set_bytes", "kube_pod_container_resource_limits"}
PROMQL_WORDS = {
    "by", "without", "on", "ignoring", "group_left", "group_right", "and", "or", "unless", "bool",
    "max", "min", "sum", "avg", "count", "rate", "increase", "absent", "time", "pod", "gateway", "filter",
    "state", "result", "kind", "namespace", "database", "rule", "family", "offset",
}
INSTANT = {"FastWafUnlistedPageScript", "FastWafSnapshotApplyFailed", "FastWafInternalPanics"}
ACTION = {"FastWafUnlistedPageScript", "FastWafPolicyNotProgrammed", "FastWafDataPlaneMemoryHigh", "FastWafLicenseExpiring", "FastWafRuleFeedStale"}
BASE = [
    "FastWafNoLeader", "FastWafDataPlaneDisconnected", "FastWafSnapshotApplyFailed", "FastWafDataPlanesOutOfSync",
    "FastWafUnlistedPageScript", "FastWafInternalPanics", "FastWafShedding", "FastWafGatewayFailOpen",
    "FastWafPoliciesInvalid",
    "FastWafPolicyNotProgrammed", "FastWafDataPlaneMemoryHigh", "FastWafRuleFeedStale",
]
DATA_PLANE = {
    "FastWafDataPlaneDisconnected", "FastWafSnapshotApplyFailed", "FastWafDataPlanesOutOfSync", "FastWafShedding",
    "FastWafGatewayFailOpen", "FastWafDataPlaneMemoryHigh",
}
FUNCS = {"humanize", "humanizePercentage", "humanizeDuration"}


def balanced(text):
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    quote = None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack and quote is None


def metrics_in(expr):
    cleaned = re.sub(r'"[^"]*"', '""', expr)
    cleaned = re.sub(r"\{[^}]*\}", "", cleaned)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned)
    names = set()
    for m in re.finditer(r"[A-Za-z_:][A-Za-z0-9_:]*", cleaned):
        name = m.group(0)
        if name in PROMQL_WORDS or name.startswith("0"):
            continue
        names.add(name)
    return {n for n in names if n.startswith(("fastwaf_", "container_", "kube_"))}


def check(path, enterprise, gateway_only):
    docs = [d for d in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")) if isinstance(d, dict)]
    rules = [d for d in docs if d["kind"] == "PrometheusRule"]
    if len(rules) != 1:
        return [f"expected one PrometheusRule, found {len(rules)}"]
    metrics_doc = (ROOT / "docs/reference/metrics.md").read_text(encoding="utf-8")
    ops_doc = (ROOT / "docs/operations/observability.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"`([a-z_:]+)`", metrics_doc))
    errors = []
    alerts = {}
    for group in rules[0]["spec"]["groups"]:
        for rule in group["rules"]:
            if "alert" in rule:
                if rule["alert"] in alerts:
                    errors.append(f"{rule['alert']}: defined twice")
                alerts[rule["alert"]] = rule
    base = [n for n in BASE if not (gateway_only and n in DATA_PLANE)]
    want = base + (["FastWafLicenseExpiring", "FastWafAddressDatabaseMissing"] if enterprise else [])
    for name in want:
        if name not in alerts:
            errors.append(f"{name}: not rendered")
    for name in alerts:
        if name not in want:
            errors.append(f"{name}: unexpected alert")
    for name, rule in alerts.items():
        expr = str(rule.get("expr", ""))
        if not expr.strip():
            errors.append(f"{name}: empty expr")
        if not balanced(expr) or "{{" in expr or "}}" in expr or "<no value>" in expr:
            errors.append(f"{name}: expr has unbalanced brackets or Helm leftovers")
        for metric in metrics_in(expr):
            if metric not in documented and metric not in EXTERNAL_METRICS:
                errors.append(f"{name}: metric {metric} is not documented in docs/reference/metrics.md")
        if "for" not in rule and name not in INSTANT:
            errors.append(f"{name}: no for duration")
        if "for" in rule and not re.fullmatch(r"([0-9]+(\.[0-9]+)?(ms|s|m|h|d|w|y))+", str(rule["for"])):
            errors.append(f"{name}: for {rule['for']!r} is not a duration")
        if (rule.get("labels") or {}).get("severity") not in ("info", "warning", "critical"):
            errors.append(f"{name}: severity label missing or unknown")
        ann = rule.get("annotations") or {}
        for key in ("summary", "description"):
            if not str(ann.get(key, "")).strip():
                errors.append(f"{name}: annotation {key} missing")
        desc = str(ann.get("description", ""))
        if name in ACTION and "What to do" not in desc:
            errors.append(f"{name}: description has no 'What to do' step")
        for text in (str(ann.get("summary", "")), desc):
            if not balanced(text.replace("{{", "(").replace("}}", ")")):
                errors.append(f"{name}: annotation template is unbalanced")
            for tpl in re.findall(r"\{\{(.*?)\}\}", text):
                words = set(re.findall(r"\$?[A-Za-z_.]+", tpl))
                bad = {w for w in words if not (w == "$value" or w.startswith("$labels.") or w in FUNCS)}
                if bad:
                    errors.append(f"{name}: annotation template uses {sorted(bad)}")
        if name not in ops_doc:
            errors.append(f"{name}: not listed in docs/operations/observability.md")
    return errors


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        sys.exit(__doc__)
    errors = check(args[0], "--enterprise" in argv, "--gateway-only" in argv)
    print(f"{args[0]}: {'ok' if not errors else 'FAIL'}")
    for e in errors:
        print(f"  {e}")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main(sys.argv)
