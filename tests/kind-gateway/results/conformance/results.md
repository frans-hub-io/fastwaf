# Conformance gate (runs A and B)

Cluster `fastwaf-gw-conf` (kind, one node), image `fastwaf:gw-conf-2b84ca8`, started 2026-12-20T05:49:48.605Z, finished 2026-12-20T06:06:13.303Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| run A (unmodified suite): stops in Setup on the HTTP/HTTPS-only base Gateways | yes (exit 1, profiles None) | recorded (section 5.4 predicts a Setup stall) | PASS |
| run A base Gateway all-namespaces Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway backend-namespaces Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway same-namespace Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run A base Gateway same-namespace-with-https-listener Accepted / Programmed | False/ListenersNotValid False/Invalid | recorded | PASS |
| run B skip list equals contract section 5.4 (amendment A8) | 12 tests, equal | the 12 tests of 5.4 as amended | PASS |
| run B exit code | 1 | recorded | PASS |
| run B GATEWAY-TLS core | result partial: 10 passed, 0 failed, 11 skipped | 0 failures among tests not skipped | PASS |
| run B GATEWAY-TLS extended | result success: 4 passed, 0 failed, 0 skipped | 0 failures among tests not skipped | PASS |
| run B GATEWAY-TLS extended features claimed | TLSRouteModeMixed, TLSRouteModeTerminate | recorded | PASS |
| run B GATEWAY-TCP core | result partial: 9 passed, 0 failed, 11 skipped | 0 failures among tests not skipped | PASS |
| run B GATEWAY-UDP core | result failure: 10 passed, 1 failed, 10 skipped; failed: UDPRouteWeightedRouting | measured, not gated | PASS |
| TLSRouteMixedTerminationSameNamespace in run B | PASS | PASS (needed to claim TLSRouteModeMixed) | PASS |
| run B top-level tests passed / failed (all profiles) | 29 / 1 (UDPRouteWeightedRouting) | recorded | PASS |

## Notes

- Gateway API v1.7.1 conformance suite (`sigs.k8s.io/gateway-api/conformance v1.7.1`, Go 1.27) in a golang container on the kind Docker network. Gateway addresses are LoadBalancer addresses from cloud-provider-kind v0.7.0 (run as a container next to the kind node).
- Run A: the upstream `TestConformance`, unmodified, profiles GATEWAY-TLS, GATEWAY-TCP, GATEWAY-UDP. Run B: `tests/kind-gateway/conformance/run_b_test.go` with the modified base manifests (`base-manifests.diff`: the four base Gateways' HTTP and HTTPS listeners become TCP and TLS) and the twelve-test skip list of contract section 5.4 as amended by A8 (`conformance/skip-list.txt`).
- The GatewayClass claims TLSRouteModeMixed (amendment A7), so the suite skips its counterpart TLSRouteListenerMixedTerminationNotSupported itself.
- GATEWAY-UDP is measured, not gated. UDPRouteWeightedRouting opens a new UDP socket per request from one source address (the cloud-provider-kind Envoy); the proxy's per-source UDP session cap (default 64, `gateway.proxy.limits.udpMaxSessionsPerSource`) drops the new flows by design.
- Reports: `report-a.yaml`, `report-b.yaml`; per-test lines: `run-b-tests.txt`; base Gateway conditions: `run-*-gateways.tsv`.
