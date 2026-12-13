# Envoy Gateway

Recommended gateway. Tested with Envoy Gateway 1.10 and Gateway API v1.7.

## Prerequisites

- Envoy Gateway CRDs installed (`EnvoyExtensionPolicy`, `ClientTrafficPolicy`, `BackendTrafficPolicy`).
- `networkPolicy.gatewaySelectors`: namespace `envoy-gateway-system` (or where your proxies run) and pod label
  `app.kubernetes.io/managed-by: envoy-gateway`.
- A cross-namespace `backendRef` to the data plane (policies outside `fastwaf-system`) needs a `ReferenceGrant`;
  the controller manages it (`fastwaf-glue`).

## What the controller generates

Per policy, in the policy's namespace, an `EnvoyExtensionPolicy` that targets the policy's targets (routes keep
a rule `sectionName`):

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyExtensionPolicy
metadata:
  name: fastwaf-orders-api
  namespace: shop
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  extProc:
    - backendRefs:
        - {name: fastwaf-dataplane, namespace: fastwaf-system, port: 9002}
      failOpen: false
      messageTimeout: 200ms
      processingMode:
        allowModeOverride: true
        request:
          body: BufferedPartial
          attributes: [xds.route_name, source.address]
      backendSettings:
        healthCheck:     # active /readyz on port 9090 (every 5s), passive outlier detection
          active: {...}
          passive: {...}
```

No `response` block is written unless a policy needs response processing, so Envoy Gateway sends no response
headers or bodies to FastWAF. With `shadow: true`, `shadowMode: true` is set and the request body is streamed
(Envoy's observability mode needs streaming).

Per Gateway that has at least one policy at any level:

- A `ClientTrafficPolicy` named `fastwaf-<gateway>` with `connection.bufferLimit` = largest `maxBodyBytes` + 1 MiB,
  `headers.requestID: Generate` and a late response header `x-request-id: %REQ(x-request-id)%`.
- A `BackendTrafficPolicy` with `responseOverride` for gateway-generated 500, 502, 503 and 504 (`source: Local`): a generic
  problem document with the request id; the status is kept. Backend responses are untouched.

Both are skipped, with a warning, when you already have such a policy for the Gateway.

## Client IP

By default FastWAF uses the address of the connection that Envoy accepted. Behind a load balancer or CDN, set Envoy's
client IP detection on the Gateway; FastWAF then reads the result from `source.address` and reports the source
`gateway` (or `peer` when the address was not replaced). Background and the algorithm:
[Client IP](../concepts/client-ip.md).

Use a `ClientTrafficPolicy` with `clientIPDetection`. Set **one** of `numTrustedHops` and `trustedCIDRs` for
`xForwardedFor`:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: edge, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  connection:
    bufferLimit: 5Mi
  clientIPDetection:
    xForwardedFor:
      trustedCIDRs: [198.51.100.0/24]
```

```yaml
  clientIPDetection:
    xForwardedFor:
      numTrustedHops: 1
```

A CDN header that the CDN always overwrites works too:

```yaml
  clientIPDetection:
    customHeader:
      name: cf-connecting-ip
      failClosed: true
```

For a load balancer that sends PROXY protocol, enable it on the listener (the load balancer must send it on every
connection):

```yaml
  proxyProtocol: {}
```

FastWAF writes its own `ClientTrafficPolicy` (`fastwaf-<gateway>`) only when the Gateway has none. If you need client
IP detection, put it into your own `ClientTrafficPolicy` together with the buffer limit this page asks for
(`connection.bufferLimit` at least the largest `maxBodyBytes` plus 1 MiB), and the request id setting
(`headers.requestID: Generate`) if you rely on the generated one.

Then leave `clientIp` in the FastWAF configuration empty for this gateway. Do not trust hops by count in both places.

## TLS to the data plane

Envoy Gateway can call the data plane over mutual TLS through a `Backend`; see
[TLS between the gateway and the data plane](../operations/gateway-tls.md#envoy-gateway).

## Limitations

- `GRPCRoute` targets are not supported yet (`GatewayUnsupported`); the route name format for gRPC routes is not confirmed.
- `shadow` streams the request body.
- The request id on allowed responses depends on the `lateResponseHeaders` command operator; blocks always carry it.
- Gateway API `ExternalAuth` filters are not supported by Envoy Gateway 1.10; do not use them with FastWAF there, and
  never with `forwardBody.maxSize` above 65535 (see [ExternalAuth](external-auth.md)).

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Large POST bodies get 413 without an audit event | the gateway buffer is smaller than the body; check `ClientTrafficPolicy.connection.bufferLimit` (a user policy overrides the generated one; condition `BufferLimitTooSmall`) |
| All requests give 500 or 503 after install | the data plane is not Ready (no snapshot) and the failure mode is closed; `kubectl -n fastwaf-system get pods`, controller logs |
| Policy `Programmed=False`, `GatewayUnsupported` | a `GRPCRoute` target |
| Requests are `unmapped` | route not yet reconciled, or the route is not attached to a Gateway that has a policy |
| `EnvoyExtensionPolicy` not accepted by Envoy Gateway | `kubectl describe envoyextensionpolicy`; usually a missing `ReferenceGrant` for the cross-namespace backend |
| Data plane receives no calls | `networkPolicy.gatewaySelectors` does not match the proxy pods |
