#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin conformance

udp_poll() {
  local ips
  while true; do
    ips=$(k -n "$NS" get pods -l app.kubernetes.io/component=gateway-proxy --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}{","}{end}' 2>/dev/null || true)
    if [ -n "$ips" ]; then
      echo "# $(now_ms)"
      metrics "${ips%,}" fastwaf_gw_udp_datagrams_total fastwaf_gw_udp_unconfirmed_sessions fastwaf_gw_sessions_closed_total 2>/dev/null | grep -E 'udp|UDP|listener="udp' || true
    fi
    sleep 15
  done
}
udp_poll > "$WORK/conformance-udp-metrics.txt" 2>&1 &
upoll=$!
trap 'kill "$upoll" 2> /dev/null || true' EXIT
if [ "${SKIP_RUNS:-0}" != 1 ]; then
  "$G/conformance-run.sh" a sigs.k8s.io/gateway-api/conformance TestConformance || true
  "$G/conformance-run.sh" b . TestRunB || true
fi
for r in a b; do
  grep -E 'not Accepted yet|not Programmed yet' "$WORK/conformance-$r.log" | sed -E 's/^.*Z: //' | sort | uniq -c | sort -rn | head -10 > "$GOUT/run-$r-setup-waits.txt" || true
  grep -E '^\s*--- FAIL' "$WORK/conformance-$r.log" > "$GOUT/run-$r-failures.txt" || true
done
python3 "$G/conformance_analyse.py" "$GOUT" "$H/conformance/skip-list.txt" >> "$GOUT/results.tsv"
if [ "${UDP_WEIGHTED_CHECK:-1}" = 1 ]; then
  printf '%s\n' "apiVersion: fastwaf.franshub.io/v1alpha1" "kind: FastWafListenerPolicy" "metadata:" "  name: udp-weighted-sessions" "  namespace: gateway-conformance-infra" "spec:" "  targetRefs:" "    - kind: Gateway" "      name: udp-weighted-gateway" "      sectionName: udp" "  udp:" "    maxSessionsPerSource: ${UDP_PER_SOURCE:-10000}" | k apply -f - > /dev/null
  ( while true; do echo "$(now_ms) $(k -n gateway-conformance-infra get fastwaflistenerpolicy udp-weighted-sessions -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status}/{.status.conditions[?(@.type=="Accepted")].reason}' 2>/dev/null)"; sleep 2; done ) > "$GOUT/udpw-policy-status.txt" &
  poll=$!
  "$G/conformance-run.sh" udpw . TestRunB --run-test=UDPRouteWeightedRouting || true
  kill "$poll" 2> /dev/null || true
  k -n gateway-conformance-infra delete fastwaflistenerpolicy udp-weighted-sessions --ignore-not-found > /dev/null
  r=$(grep -oE -- '--- (PASS|FAIL|SKIP): TestRunB/UDPRouteWeightedRouting ' "$GOUT/run-udpw-tests.txt" | head -1 | awk '{print $2}' | tr -d :)
  acc=$(awk '{print $2}' "$GOUT/udpw-policy-status.txt" | grep -c '^True/Accepted$' || true)
  row "UDPRouteWeightedRouting with a FastWafListenerPolicy raising udp.maxSessionsPerSource to ${UDP_PER_SOURCE:-10000} on its Gateway (not gated)" "${r:-not run} (policy Accepted=True in $acc status polls)" "recorded, not gated" PASS
  note "- UDPRouteWeightedRouting was run once more alone (\`--run-test\`, run B setup) with a FastWafListenerPolicy \`udp-weighted-sessions\` created before the test's Gateway \`udp-weighted-gateway\`, raising \`udp.maxSessionsPerSource\` on its \`udp\` listener; policy status every 2 s in \`udpw-policy-status.txt\`, per-test lines in \`run-udpw-tests.txt\`. Not gated."
fi
kill "$upoll" 2> /dev/null || true
python3 "$G/udp_metrics_analyse.py" "$WORK/conformance-udp-metrics.txt" > "$GOUT/udp-metrics.tsv" || true
cat "$GOUT/udp-metrics.tsv" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- UDP sessions (amendments A24-P and A25-P): a session is confirmed once its client sends a datagram after the backend's first reply; before that, replies are capped at three times the bytes the client sent, with no allowance. The conformance UDP tests send each request from a new socket, so every session stays unconfirmed; a reply larger than three times its request is dropped by design (\`fastwaf_gw_udp_datagrams_total{direction=\"out\",result=\"amplification\"}\`). The proxy UDP counters of all gateway pods were polled every 15 s during the runs; the rows above give the largest values seen per result."
note "- Gateway API v1.7.1 conformance suite (\`sigs.k8s.io/gateway-api/conformance v1.7.1\`, Go 1.27) in a golang container on the kind Docker network. Gateway addresses are LoadBalancer addresses from cloud-provider-kind v0.7.0 (run as a container next to the kind node)."
note "- Run A: the upstream \`TestConformance\`, unmodified, profiles GATEWAY-TLS, GATEWAY-TCP, GATEWAY-UDP. Run B: \`tests/kind-gateway/conformance/run_b_test.go\` with the modified base manifests (\`base-manifests.diff\`: the four base Gateways' HTTP and HTTPS listeners become TCP and TLS) and the twelve-test skip list of contract section 5.4 as amended by A8 (\`conformance/skip-list.txt\`)."
note "- The GatewayClass claims TLSRouteModeMixed (amendment A7), so the suite skips its counterpart TLSRouteListenerMixedTerminationNotSupported itself."
note "- GATEWAY-UDP is measured, not gated. UDPRouteWeightedRouting opens a new UDP socket per request from one source address (the cloud-provider-kind Envoy); the proxy's per-source UDP session cap (default 64, \`gateway.proxy.limits.udpMaxSessionsPerSource\`) drops the new flows by design."
note "- Reports: \`report-a.yaml\`, \`report-b.yaml\`; per-test lines: \`run-b-tests.txt\`; base Gateway conditions: \`run-*-gateways.tsv\`."
gate_end "Conformance gate (runs A and B)"
