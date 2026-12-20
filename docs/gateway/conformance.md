# Gateway API conformance

FastWAF Gateway reports **PARTIAL** conformance for Gateway API v1.7.1 in the profiles `GATEWAY-TLS` and
`GATEWAY-TCP`, and measures `GATEWAY-UDP`. Every test of those profiles that does not need an HTTP listener passes.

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
| `GATEWAY-UDP` (measured) | 10 passed, 1 failed | |

The UDP failure is `UDPRouteWeightedRouting`: the test sends every flow from one source address, and the default
limit of 64 UDP sessions per source refuses the flows above it. That is the limit working as configured; a
`FastWafListenerPolicy` with a higher `udp.maxSessionsPerSource` on the test Gateway's listener lifts it.

`status.supportedFeatures` of the GatewayClass: `Gateway`, `ReferenceGrant`, `TCPRoute`, `TLSRoute`,
`TLSRouteModeMixed`, `TLSRouteModeTerminate`, `UDPRoute`.
