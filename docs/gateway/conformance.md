# Gateway API conformance

FastWAF Gateway runs the unmodified conformance suite of Gateway API v1.7.1 (`sigs.k8s.io/gateway-api/conformance`) for
the profiles `GATEWAY-HTTP`, `GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP` and `GATEWAY-UDP`. Of 111 tests 103 pass. The
other eight fail because of two decisions described below, so FastWAF does not claim full conformance for any profile.

## Results

Kind, Kubernetes v1.37, Gateway API v1.7.1 standard channel, no skipped core tests:

| Profile | Core | Extended |
|---|---|---|
| `GATEWAY-HTTP` | 38 passed, 2 failed | 31 passed, 0 failed |
| `GATEWAY-GRPC` | 15 passed, 2 failed | 1 passed, 0 failed |
| `GATEWAY-TLS` | 19 passed, 2 failed | 5 passed, 0 failed |
| `GATEWAY-TCP` | 18 passed, 2 failed | |
| `GATEWAY-UDP` | 13 passed, 8 failed | |

A test counts in every profile it belongs to. Extended tests run for the features the GatewayClass reports, see
[Supported features](#supported-features).

## Tests that fail on purpose

`GatewaySecretReferenceGrantAllInNamespace` and `GatewaySecretReferenceGrantSpecific` (in every profile) expect a listener
to use a certificate Secret from another namespace that a `ReferenceGrant` allows. FastWAF reads listener certificates only
from the namespace of the Gateway. Such a reference gets `ResolvedRefs=False`.

`UDPRoute`, `UDPRouteMultipleRoutesAttachment`, `UDPRouteParentRefAttachAllListeners`,
`UDPRouteParentRefPortAndSectionName`, `UDPRouteReferenceGrant` and `UDPRouteWeightedRouting` send each request from a new
socket and expect the first reply. Until a client sends a second datagram on the same session, FastWAF limits replies to
three times the bytes the client sent. The reply of the test's echo backend is larger, so it is dropped. A client that
retries from the same socket gets the next reply. See [`spec.udp`](reference/listenerpolicy.md#specudp).

## Run it

`tests/kind-gateway/run.sh` in the repository creates a kind cluster, installs the chart, checks FastWAF's own Gateway and
runs the suite. It fails when the set of failing tests differs from the one above.

`GatewayObservedGenerationBump` waits up to 60 seconds until every Gateway in the namespace is programmed. The suite runs
it in parallel with the two `ReferenceGrant` tests above, whose Gateways are never programmed and exist for the same 60
seconds, so its result depends on which test starts first. When it fails, the script repeats it alone and uses that result.

## Supported features

`status.supportedFeatures` of the GatewayClass:

- `BackendTLSPolicy`
- `BackendTLSPolicySANValidation`
- `GRPCRoute`
- `GRPCRouteNamedRouteRule`
- `GRPCRouteRequestHeaderModifier`
- `Gateway`
- `GatewayHTTPListenerIsolation`
- `HTTPRoute`
- `HTTPRoute303RedirectStatusCode`
- `HTTPRoute307RedirectStatusCode`
- `HTTPRoute308RedirectStatusCode`
- `HTTPRouteBackendProtocolH2C`
- `HTTPRouteBackendProtocolWebSocket`
- `HTTPRouteBackendTimeout`
- `HTTPRouteCORS`
- `HTTPRouteHostRewrite`
- `HTTPRouteMethodMatching`
- `HTTPRouteNamedRouteRule`
- `HTTPRouteParentRefPort`
- `HTTPRoutePathRedirect`
- `HTTPRoutePathRewrite`
- `HTTPRoutePortRedirect`
- `HTTPRouteQueryParamMatching`
- `HTTPRouteRequestMirror`
- `HTTPRouteRequestMultipleMirrors`
- `HTTPRouteRequestPercentageMirror`
- `HTTPRouteRequestTimeout`
- `HTTPRouteResponseHeaderModification`
- `HTTPRouteRetryConnectionError`
- `HTTPRouteSchemeRedirect`
- `ReferenceGrant`
- `TCPRoute`
- `TLSRoute`
- `TLSRouteModeMixed`
- `TLSRouteModeTerminate`
- `UDPRoute`
