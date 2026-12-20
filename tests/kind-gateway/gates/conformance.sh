#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin conformance

if [ "${SKIP_RUNS:-0}" != 1 ]; then
  "$G/conformance-run.sh" a sigs.k8s.io/gateway-api/conformance TestConformance || true
  "$G/conformance-run.sh" b . TestRunB || true
fi
for r in a b; do
  grep -E 'not Accepted yet|not Programmed yet' "$WORK/conformance-$r.log" | sed -E 's/^.*Z: //' | sort | uniq -c | sort -rn | head -10 > "$GOUT/run-$r-setup-waits.txt" || true
  grep -E '^\s*--- FAIL' "$WORK/conformance-$r.log" > "$GOUT/run-$r-failures.txt" || true
done
python3 "$G/conformance_analyse.py" "$GOUT" "$H/conformance/skip-list.txt" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- Gateway API v1.7.1 conformance suite (\`sigs.k8s.io/gateway-api/conformance v1.7.1\`, Go 1.27) in a golang container on the kind Docker network. Gateway addresses are LoadBalancer addresses from cloud-provider-kind v0.7.0 (run as a container next to the kind node)."
note "- Run A: the upstream \`TestConformance\`, unmodified, profiles GATEWAY-TLS, GATEWAY-TCP, GATEWAY-UDP. Run B: \`tests/kind-gateway/conformance/run_b_test.go\` with the modified base manifests (\`base-manifests.diff\`: the four base Gateways' HTTP and HTTPS listeners become TCP and TLS) and the twelve-test skip list of contract section 5.4 as amended by A8 (\`conformance/skip-list.txt\`)."
note "- The GatewayClass claims TLSRouteModeMixed (amendment A7), so the suite skips its counterpart TLSRouteListenerMixedTerminationNotSupported itself."
note "- GATEWAY-UDP is measured, not gated. UDPRouteWeightedRouting opens a new UDP socket per request from one source address (the cloud-provider-kind Envoy); the proxy's per-source UDP session cap (default 64, \`gateway.proxy.limits.udpMaxSessionsPerSource\`) drops the new flows by design."
note "- Reports: \`report-a.yaml\`, \`report-b.yaml\`; per-test lines: \`run-b-tests.txt\`; base Gateway conditions: \`run-*-gateways.tsv\`."
gate_end "Conformance gate (runs A and B)"
