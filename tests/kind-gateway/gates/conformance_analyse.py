"""Conformance rows from the run files. Usage: conformance_analyse.py OUT SKIP_LIST"""

import os
import re
import sys

import yaml

out, skip_path = sys.argv[1], sys.argv[2]
EXPECTED_SKIPS = {
    "GatewayListenerUnsupportedProtocol", "GatewayInvalidRouteKind", "GatewayInvalidTLSConfiguration",
    "GatewayModifyListeners", "GatewayObservedGenerationBump", "GatewaySecretInvalidReferenceGrant",
    "GatewaySecretMissingReferenceGrant", "GatewaySecretReferenceGrantAllInNamespace",
    "GatewaySecretReferenceGrantSpecific", "TLSRouteInvalidNoMatchingListener", "TCPRouteInvalidNonTCPListener",
    "GatewayPreserveForeignConditions",
}
rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


def read(name):
    p = os.path.join(out, name)
    return open(p).read() if os.path.exists(p) else ""


ra = yaml.safe_load(read("report-a.yaml") or "{}") or {}
waits_a = read("run-a-setup-waits.txt")
stalled = "not Accepted yet" in waits_a and not ra.get("profiles")
row("run A (unmodified suite): stops in Setup on the HTTP/HTTPS-only base Gateways", f"{'yes' if stalled else 'no'} (exit {read('run-a-exit.txt').strip()}, profiles {ra.get('profiles')})", "recorded (section 5.4 predicts a Setup stall)", True)
for line in read("run-a-gateways.tsv").splitlines():
    g, acc, prog = line.split("\t")
    row(f"run A base Gateway {g} Accepted / Programmed", f"{acc} {prog}", "recorded", True)

skips = {l.strip() for l in open(skip_path) if l.strip()}
row("run B skip list equals contract section 5.4 (amendment A8)", f"{len(skips)} tests, {'equal' if skips == EXPECTED_SKIPS else 'different'}", "the 12 tests of 5.4 as amended", skips == EXPECTED_SKIPS)
rb = yaml.safe_load(read("report-b.yaml") or "{}") or {}
row("run B exit code", read("run-b-exit.txt").strip(), "recorded", True)
profiles = {p["name"]: p for p in rb.get("profiles") or []}
for name in ("GATEWAY-TLS", "GATEWAY-TCP", "GATEWAY-UDP"):
    p = profiles.get(name)
    gated = name != "GATEWAY-UDP"
    if not p:
        row(f"run B {name}", "no profile in the report", "0 failures" if gated else "measured", not gated)
        continue
    for part in ("core", "extended"):
        sec = p.get(part)
        if not sec:
            continue
        st = sec.get("statistics", {})
        failed = st.get("Failed", 0)
        ft = sec.get("failedTests") or []
        got = f"result {sec.get('result')}: {st.get('Passed', 0)} passed, {failed} failed, {st.get('Skipped', 0)} skipped" + (f"; failed: {', '.join(ft)}" if ft else "")
        thr = "0 failures among tests not skipped" if gated else "measured, not gated"
        row(f"run B {name} {part}", got, thr, failed == 0 or not gated)
    feats = p.get("extended", {}).get("supportedFeatures") or []
    if name == "GATEWAY-TLS":
        row("run B GATEWAY-TLS extended features claimed", ", ".join(feats), "recorded", True)
tests = read("run-b-tests.txt")
mixed = re.search(r"--- (PASS|FAIL|SKIP): TestRunB/TLSRouteMixedTerminationSameNamespace ", tests)
row("TLSRouteMixedTerminationSameNamespace in run B", mixed.group(1) if mixed else "not run", "PASS (needed to claim TLSRouteModeMixed)", bool(mixed) and mixed.group(1) == "PASS")
passed = len(re.findall(r"^    --- PASS: TestRunB/[^/ ]+ ", tests, re.M))
failed = re.findall(r"^    --- FAIL: TestRunB/([^/ ]+) ", tests, re.M)
row("run B top-level tests passed / failed (all profiles)", f"{passed} / {len(failed)}" + (f" ({', '.join(failed)})" if failed else ""), "recorded", True)
for r in rows:
    print("\t".join(r))
