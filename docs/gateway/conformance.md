# Gateway API conformance

!!! note "Measured before HTTP support"
    The results on this page are from the version that served only TLS, TCP and UDP. The HTTP and gRPC profiles have not
    been measured yet, and the reasons below for skipping tests with HTTP listeners no longer hold.

FastWAF Gateway reports **PARTIAL** conformance for Gateway API v1.7.1 in the profiles `GATEWAY-TLS` and
`GATEWAY-TCP`, and measures `GATEWAY-UDP`. Every `GATEWAY-TLS` and `GATEWAY-TCP` test that does not need an HTTP
listener passes; six `GATEWAY-UDP` tests fail (see [Results](#results)).

## Why PARTIAL

The conformance profiles for TLS, TCP and UDP do not require `HTTPRoute`, but the suite's setup does require HTTP and
HTTPS **listeners**: it applies four base Gateways that have only `HTTP` and `HTTPS` listeners and waits until all
of them are `Accepted` and `Programmed`. FastWAF Gateway does not serve HTTP, so it reports those Gateways as
`Accepted=False` with reason `ListenersNotValid`, as the Gateway API specification requires for a Gateway without a
valid listener. The unmodified suite therefore stops in its setup, before any TLS, TCP or UDP test runs.

Accepting HTTP listeners in status without serving them would make the suite pass, and would report a capability
the product does not have. FastWAF does not do that.

## How it is tested

The run uses the upstream suite (`sigs.k8s.io/gateway-api/conformance` v1.7.1, unmodified tests) with two options of
its Go API:

- **Base manifests**: the upstream base with the listeners of the four base Gateways changed from `HTTP` to `TCP`
  and from `HTTPS` to `TLS`, on the same ports. Nothing else differs.
- **Skipped tests**: the twelve tests that create, or wait on, a Gateway whose only listeners are HTTP or HTTPS, or
  assert HTTP listener status:

| Test | Why it is skipped |
|---|---|
| `GatewayListenerUnsupportedProtocol`, `GatewayInvalidRouteKind`, `GatewayInvalidTLSConfiguration`, `GatewayModifyListeners`, `GatewayObservedGenerationBump`, `GatewaySecretInvalidReferenceGrant`, `GatewaySecretMissingReferenceGrant` | assert the status of HTTP or HTTPS listeners |
| `GatewaySecretReferenceGrantAllInNamespace`, `GatewaySecretReferenceGrantSpecific` | assert HTTPS listener status, and need listener certificates from another namespace, which FastWAF does not read |
| `TLSRouteInvalidNoMatchingListener`, `TCPRouteInvalidNonTCPListener` | wait on Gateways whose only listeners are HTTP |
| `GatewayPreserveForeignConditions` | waits for a Gateway whose only listener is HTTP to become `Accepted` |

Skipped core tests make the official report `PARTIAL`.

## Results

Kind, Kubernetes v1.37, Gateway API v1.7.1 standard channel:

| Profile | Core | Extended |
|---|---|---|
| `GATEWAY-TLS` | 10 passed, 0 failed, 11 skipped | 4 passed (`TLSRouteModeTerminate`, `TLSRouteModeMixed`) |
| `GATEWAY-TCP` | 9 passed, 0 failed, 11 skipped | |
| `GATEWAY-UDP` (measured) | 5 passed, 6 failed, 10 skipped | |

The UDP failures are `UDPRoute`, `UDPRouteMultipleRoutesAttachment`, `UDPRouteParentRefAttachAllListeners`,
`UDPRouteParentRefPortAndSectionName`, `UDPRouteReferenceGrant` and `UDPRouteWeightedRouting`. These tests send each
request from a new socket and expect the first reply. Until a client sends a second datagram on the same session,
FastWAF limits replies to three times the bytes the client sent, and the echo backend's reply is larger than that, so
it is dropped. A client that retries from the same socket gets the next reply. `UDPRouteWeightedRouting` also exceeds
the default limit of 64 UDP sessions per source, and raising `udp.maxSessionsPerSource` alone does not make it pass.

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
