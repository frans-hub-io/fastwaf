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
note "- Gateway API v1.7.1 conformance suite (\`sigs.k8s.io/gateway-api/conformance v1.7.1\`, Go 1.27) in a golang container on the kind Docker network. Gateway addresses are LoadBalancer addresses from cloud-provider-kind v0.7.0 (run as a container through the Docker relay)."
note "- Run A: the upstream \`TestConformance\`, unmodified, profiles GATEWAY-TLS, GATEWAY-TCP, GATEWAY-UDP. Run B: \`tests/kind-gateway/conformance/run_b_test.go\` with the modified base manifests (\`base-manifests.diff\`: the four base Gateways' HTTP and HTTPS listeners become TCP and TLS) and the 11-test skip list of contract section 5.4."
note "- TLSRouteModeMixed: a probe run (run B with TLSRouteModeMixed added to \`--supported-features\`, \`--run-test=TLSRouteMixedTerminationSameNamespace\`) passed against \`f37a2a3\`, so the controller now claims the feature (\`e923a7d\`); its upstream counterpart \`TLSRouteListenerMixedTerminationNotSupported\` is then skipped by the suite itself. Report: \`report-mixed.yaml\`."
note "- GatewayPreserveForeignConditions (features: Gateway only, so it is in the core of all three profiles) applies a Gateway whose only listener is HTTP (upstream \`tests/gateway-preserve-foreign-conditions.yaml\`) and waits for Accepted=True; the controller refuses HTTP (UnsupportedProtocol), so the test times out after 300 s. It belongs to the same group as the 11 tests of contract section 5.4, which does not list it. The threshold and the skip list are kept as the contract states them, so GATEWAY-TLS and GATEWAY-TCP record FAIL; every other test of both profiles passed (GATEWAY-TLS core 10 and extended 4, GATEWAY-TCP core 9). GatewayNameMaximumLength, which also has an HTTP listener, passes because it checks only the Gateway name."
note "- UDPRouteWeightedRouting (GATEWAY-UDP, not gated) opens a new UDP socket for every request, all from one source address (the cloud-provider-kind Envoy), several hundred 5-tuples inside the 30 s idle timeout. The proxy's per-source UDP session cap (GW-26 default 64) drops the new flows: \`fastwaf_gw_udp_datagrams_total{result=\"source_full\"}\` reached 1 053 and 923 on the two pods during the first run B. This is the configured protection, not a fault; the test would need a higher per-source cap, which no API sets yet."
note "- Run B was run twice; the first run's log was lost (the runner script was edited while it ran), its report had the same two failures. The files here are from the second run."
note "- Reports: \`report-a.yaml\`, \`report-b.yaml\`; per-test lines: \`run-b-tests.txt\`; base Gateway conditions: \`run-*-gateways.tsv\`."
gate_end "Conformance gate (runs A and B)"
