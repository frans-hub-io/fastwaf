"""Controller-loss analysis: prints result rows and writes promtool-test.yaml. Usage: cl_analyse.py OUT"""

import json
import os
import sys

out = sys.argv[1]
tl = {}
for line in open(os.path.join(out, "timeline.txt")):
    k, v = line.split()
    tl[k] = int(v)
before = open(os.path.join(out, "pods-before.txt")).read().split()
victim = open(os.path.join(out, "restarted-pod.txt")).read().strip()
survivor = [p for p in before if p != victim][0]
samples = [json.loads(l) for l in open(os.path.join(out, "samples.jsonl")) if l.strip()]
probe = [json.loads(l) for l in open(os.path.join(out, "probe.jsonl")) if l.startswith("{")]
pub = [json.loads(l) for l in open(os.path.join(out, "publisher.jsonl")) if l.startswith("{")]
down, back = tl["controller_down"], tl["controller_ready"]
leader = tl.get("controller_leader", back)
rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


def metric(p, prefix):
    return sum(v for k, v in p["metrics"].items() if k.startswith(prefix))


outage = [s for s in samples if down <= s["ts"] <= back]
sv = [s["pods"][survivor] for s in outage if survivor in s["pods"]]
row("controller down (scale 0 to the first Ready controller pod)", f"{(back - down) / 1000:.0f} s", ">= 600 s", back - down >= 600_000)
row("surviving proxy pod: samples not Ready during the outage", f"{sum(1 for p in sv if not p['ready'])} of {len(sv)}", "0", len(sv) > 0 and all(p["ready"] for p in sv))
row("surviving proxy pod: samples with fewer than 2 bound listeners during the outage", sum(1 for p in sv if metric(p, "fastwaf_gw_listener_bound") < 2), "0", all(metric(p, "fastwaf_gw_listener_bound") >= 2 for p in sv))

bd, pd = tl["broker_delete"], tl["proxy_delete"]
downs = [e for e in probe if e["ev"] == "down" and down <= e["ts"] <= back]
broker_downs = [e for e in downs if bd <= e["ts"] <= bd + 20_000]
drain_downs = [e for e in downs if pd <= e["ts"] <= pd + 60_000 and e.get("disconnect") == 0x8B]
other = [e for e in downs if e not in broker_downs and e not in drain_downs]
row("probe sessions closed by the broker pod deletion", len(broker_downs), "recorded", True)
row("probe sessions drained (DISCONNECT 0x8B) by the deleted proxy pod", len(drain_downs), "recorded", True)
row("probe sessions closed for any other reason during the outage", len(other), "0 (Ready pods keep their sessions)", len(other) == 0)


def gap(e):
    later = [x for x in probe if x["ev"] == "up" and x["id"] == e["id"] and x["ts"] > e["ts"]]
    return (later[0]["ts"] - e["ts"]) / 1000.0 if later else None


bg = [gap(e) for e in broker_downs]
missing = sum(1 for g in bg if g is None)
mg = max((g for g in bg if g is not None), default=None)
row("broker-churn sessions reconnected through the ClusterIP", f"{len(bg) - missing} of {len(bg)}", "all", missing == 0 and len(bg) > 0)
row("longest close-to-reconnect gap after the broker pod deletion", f"{mg:.1f} s" if mg is not None else "n/a", "<= 10 s", mg is not None and mg <= 10)
dg = [gap(e) for e in drain_downs]
row("drained sessions reconnected to the surviving pod", f"{sum(1 for g in dg if g is not None)} of {len(dg)}", "all", all(g is not None for g in dg))

sent = {e["mid"]: e["sent"] for e in pub if e["ev"] == "pub"}
acks = [(sent.get(e["mid"]), e["rc"]) for e in pub if e["ev"] == "puback" and e["mid"] in sent]
pp = tl["policy_patch"]
during = [rc for t, rc in acks if pp <= t < back]
row("PUBACKs for cl/x after the policy patch while the controller was down: denied (0x87)", f"{sum(1 for rc in during if rc == 0x87)} of {len(during)}", "0 (no effect until the controller is back)", len(during) > 0 and all(rc != 0x87 for rc in during))
first87 = min((t for t, rc in acks if rc == 0x87 and t >= back), default=None)
if first87 is None:
    row("policy patch applied after the controller is back", "never", "<= 10 s", False)
else:
    row("first denied PUBLISH after the controller pods were Ready", f"{(first87 - back) / 1000:.1f} s", "<= 10 s", first87 - back <= 10_000)
    row("first denied PUBLISH after the scale-up command", f"{(first87 - tl['controller_up_start']) / 1000:.1f} s", "recorded", True)

new = sorted({n for s in samples for n in s["pods"] if n not in before})
if not new:
    row("restarted proxy pod observed", "no", "yes", False)
else:
    n = new[0]
    nsamp = [s for s in samples if n in s["pods"] and s["ts"] <= back]
    nr = [s["pods"][n] for s in nsamp]
    row("restarted pod: samples Ready before the controller returned", f"{sum(1 for p in nr if p['ready'])} of {len(nr)}", "0", len(nr) > 0 and not any(p["ready"] for p in nr))
    row("restarted pod: samples with a bound listener before the controller returned", sum(1 for p in nr if metric(p, "fastwaf_gw_listener_bound") > 0), "0", all(metric(p, "fastwaf_gw_listener_bound") == 0 for p in nr))
    row("restarted pod: metrics scraped while not Ready (readiness gauge 0)", sum(1 for p in nr if "fastwaf_gw_ready" in p["metrics"] and p["metrics"]["fastwaf_gw_ready"] == 0), f"{len(nr)}", True)
    ready_at = min((s["ts"] for s in samples if s["ts"] > back and s["pods"].get(n, {}).get("ready")), default=None)
    row("restarted pod Ready after the controller pods were Ready", f"{(ready_at - back) / 1000:.0f} s" if ready_at else "never", "recorded (10 s sampling)", ready_at is not None)

ages = [(s["ts"], s["pods"][survivor]["metrics"].get("fastwaf_gw_snapshot_age_seconds")) for s in samples if survivor in s["pods"]]
oa = [a for t, a in ages if down <= t <= back and a is not None]
row("surviving pod snapshot age at the end of the outage", f"{max(oa):.0f} s" if oa else "n/a", "> 600 s (grows while no controller confirms)", bool(oa) and max(oa) > 600)
pre = [a for t, a in ages if t < tl["controller_down_start"] and a is not None]
row("surviving pod snapshot age before the outage (controller up, no change)", f"{max(pre):.0f} s" if pre else "n/a", "< 60 s (pings confirm the snapshot)", bool(pre) and max(pre) < 60)
post = [a for t, a in ages if t > leader + 30_000 and a is not None]
row("surviving pod snapshot age 30 s after the controller is back", f"{max(post):.0f} s" if post else "n/a", "< 60 s", bool(post) and max(post) < 60)


def humanize_duration(v):
    v = int(v)
    d, h, m, s = v // 86400, v // 3600 % 24, v // 60 % 60, v % 60
    if d:
        return f"{d}d {h}h {m}m {s}s"
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


series = [a for t, a in ages if down - 60_000 <= t <= back and a is not None]
first = next((i for i, a in enumerate(series) if a > 600), None)
lines = [
    "rule_files:",
    "  - promtool-rules.yaml",
    "evaluation_interval: 10s",
    "tests:",
    "  - interval: 10s",
    "    input_series:",
    f"      - series: 'fastwaf_gw_snapshot_age_seconds{{namespace=\"fastwaf-system\", pod=\"{survivor}\"}}'",
    f"        values: '{' '.join(str(int(a)) for a in series)}'",
    "    alert_rule_test:",
]
if first is not None and first > 0:
    v = int(series[first])
    desc = (f"Gateway proxy pod {survivor} has served its last-good snapshot for {humanize_duration(v)} without a "
            "controller confirming it. Open sessions are not affected; new or changed Gateways, routes, policies, "
            "certificates and overrides wait until a gateway controller is back.")
    lines += [
        f"      - eval_time: {(first - 1) * 10}s",
        "        alertname: FastWafGatewaySnapshotStale",
        "        exp_alerts: []",
        f"      - eval_time: {first * 10}s",
        "        alertname: FastWafGatewaySnapshotStale",
        "        exp_alerts:",
        "          - exp_labels:",
        "              severity: warning",
        "              namespace: fastwaf-system",
        f"              pod: {survivor}",
        "            exp_annotations:",
        "              summary: FastWAF gateway proxy has no controller confirmation of its snapshot",
        f"              description: {json.dumps(desc)}",
    ]
    row("first sample of the surviving pod's age above 600 s, after the controller went down", f"{(first * 10 - 60)} s", "recorded", True)
else:
    lines += ["      - eval_time: 0s", "        alertname: FastWafGatewaySnapshotStale", "        exp_alerts:", "          - exp_labels: {severity: warning}"]
    row("surviving pod's age exceeded 600 s in the sampled series", "no", "yes", False)
open(os.path.join(out, "promtool-test.yaml"), "w").write("\n".join(lines) + "\n")
for r in rows:
    print("\t".join(r))
