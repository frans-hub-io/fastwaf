# Conformance gate (runs A and B)

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T01:45:53.561Z, finished 2026-12-20T01:45:53.610Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| run A (unmodified suite): stops in Setup on the HTTP/HTTPS-only base Gateways | yes (exit 1, profiles None) | recorded (section 5.4 predicts a Setup stall) | PASS |
| run A base Gateway all-namespaces Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway backend-namespaces Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway same-namespace Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway same-namespace-with-https-listener Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run B skip list equals contract section 5.4 | 11 tests, equal | the 11 tests of 5.4 | PASS |
| run B exit code | 1 | recorded | PASS |
| run B GATEWAY-TLS core | result failure: 10 passed, 1 failed, 10 skipped; failed: GatewayPreserveForeignConditions | 0 failures among tests not skipped | FAIL |
| run B GATEWAY-TLS extended | result success: 4 passed, 0 failed, 0 skipped | 0 failures among tests not skipped | PASS |
| run B GATEWAY-TLS extended features claimed | TLSRouteModeMixed, TLSRouteModeTerminate | recorded | PASS |
| run B GATEWAY-TCP core | result failure: 9 passed, 1 failed, 10 skipped; failed: GatewayPreserveForeignConditions | 0 failures among tests not skipped | FAIL |
| run B GATEWAY-UDP core | result failure: 10 passed, 2 failed, 9 skipped; failed: GatewayPreserveForeignConditions, UDPRouteWeightedRouting | measured, not gated | PASS |
| TLSRouteMixedTerminationSameNamespace in run B | PASS | PASS (needed to claim TLSRouteModeMixed) | PASS |
| run B top-level tests passed / failed (all profiles) | 29 / 2 (GatewayPreserveForeignConditions, UDPRouteWeightedRouting) | recorded | PASS |

## Notes

- Gateway API v1.7.1 conformance suite (`sigs.k8s.io/gateway-api/conformance v1.7.1`, Go 1.27) in a golang container on the kind Docker network. Gateway addresses are LoadBalancer addresses from cloud-provider-kind v0.7.0 (run as a container next to the kind node).
- Run A: the upstream `TestConformance`, unmodified, profiles GATEWAY-TLS, GATEWAY-TCP, GATEWAY-UDP. Run B: `tests/kind-gateway/conformance/run_b_test.go` with the modified base manifests (`base-manifests.diff`: the four base Gateways' HTTP and HTTPS listeners become TCP and TLS) and the 11-test skip list of contract section 5.4.
- TLSRouteModeMixed: a probe run (run B with TLSRouteModeMixed added to `--supported-features`, `--run-test=TLSRouteMixedTerminationSameNamespace`) passed against `f37a2a3`, so the controller now claims the feature (`e923a7d`); its upstream counterpart `TLSRouteListenerMixedTerminationNotSupported` is then skipped by the suite itself. Report: `report-mixed.yaml`.
- GatewayPreserveForeignConditions (features: Gateway only, so it is in the core of all three profiles) applies a Gateway whose only listener is HTTP (upstream `tests/gateway-preserve-foreign-conditions.yaml`) and waits for Accepted=True; the controller refuses HTTP (UnsupportedProtocol), so the test times out after 300 s. It belongs to the same group as the 11 tests of contract section 5.4, which does not list it. The threshold and the skip list are kept as the contract states them, so GATEWAY-TLS and GATEWAY-TCP record FAIL; every other test of both profiles passed (GATEWAY-TLS core 10 and extended 4, GATEWAY-TCP core 9). GatewayNameMaximumLength, which also has an HTTP listener, passes because it checks only the Gateway name.
- UDPRouteWeightedRouting (GATEWAY-UDP, not gated) opens a new UDP socket for every request, all from one source address (the cloud-provider-kind Envoy), several hundred 5-tuples inside the 30 s idle timeout. The proxy's per-source UDP session cap (GW-26 default 64) drops the new flows: `fastwaf_gw_udp_datagrams_total{result="source_full"}` reached 1 053 and 923 on the two pods during the first run B. This is the configured protection, not a fault; the test would need a higher per-source cap, which no API sets yet.
- Run B was run twice; the first run's log was lost (the runner script was edited while it ran), its report had the same two failures. The files here are from the second run.
- Reports: `report-a.yaml`, `report-b.yaml`; per-test lines: `run-b-tests.txt`; base Gateway conditions: `run-*-gateways.tsv`.
