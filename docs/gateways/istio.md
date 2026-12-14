# Istio

Tested with Istio 1.32 and Gateway API v1.7 (Istio's Gateway API implementation, not the sidecar mesh).

## Prerequisites

- Istio CRDs `EnvoyFilter` (`networking.istio.io/v1alpha3`) and `DestinationRule`.
- `networkPolicy.gatewaySelectors`: the namespace of the `Gateway`, label
  `gateway.networking.k8s.io/gateway-name: <gateway>`.

## What the controller generates

For each Gateway that has a FastWafPolicy at Gateway or listener level, **one** controller-owned `EnvoyFilter`
named `fastwaf-<gateway>` in the Gateway's namespace. It is merged across all policies of that Gateway; there is
never one `EnvoyFilter` per policy.

- It selects the Gateway's proxies with `workloadSelector` on `gateway.networking.k8s.io/gateway-name`.
- It inserts the `envoy.filters.http.ext_proc` filter before the router, with `failure_mode_allow` written
  explicitly, `allow_mode_override: true`, request headers `SEND`, response headers `SKIP`, request body
  `BUFFERED_PARTIAL`, and `request_attributes: [xds.route_name, source.address]`.
- The filter sends the gRPC initial metadata `x-fastwaf-binding: <namespace>/<binding>`; that name is the key the data
  plane maps to the effective policy.
- Listener targets (a Gateway target with `sectionName`) match by port number.
- A second patch merges `per_connection_buffer_limit_bytes` (largest `maxBodyBytes` + 1 MiB) into the listener.

Per installation, a `DestinationRule` for the data-plane host with passive outlier detection.

## Alternative: ext_authz through AuthorizationPolicy

Instead of the generated ext_proc filter you can call FastWAF's Envoy `ext_authz` gRPC service from Istio's own
authorization layer. This path is written and applied by you; the controller does not generate it, and it is not part
of the tested gateway matrix. Use it when you cannot use `EnvoyFilter`, and accept the limits below.

1. Register the data plane as an extension provider in the mesh configuration:

```yaml
meshConfig:
  extensionProviders:
    - name: fastwaf
      envoyExtAuthzGrpc:
        service: fastwaf-dataplane.fastwaf-system.svc.cluster.local
        port: 9002
        timeout: 2s
        failOpen: false
        statusOnError: "503"
        includeRequestBodyInCheck:
          maxRequestBytes: 65536
          allowPartialMessage: true
```

2. Apply it to the gateway with an `AuthorizationPolicy` of action `CUSTOM`:

```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: fastwaf, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  action: CUSTOM
  provider: {name: fastwaf}
  rules:
    - {}
```

What this path does and does not do:

- **Request only.** `ext_authz` sees the request line, the headers and, only when `includeRequestBodyInCheck` is set,
  up to `maxRequestBytes` of the body. Response headers and bodies are never sent. Without
  `includeRequestBodyInCheck` the body is not inspected, and a body longer than `maxRequestBytes` is marked partial
  and gets the policy's oversize action. Keep `maxRequestBytes` at or above the policy's `maxBodyBytes` for full
  coverage.
- **Allow, block and tags.** An allowed request passes; a blocked request gets the policy's status, headers and body.
  `x-fastwaf-tags` is set on the request towards the backend by the gRPC response, with no provider setting needed.
  The gRPC provider has no `headersToUpstreamOnAllow`; that setting belongs to the HTTP provider
  (`envoyExtAuthzHttp`), which FastWAF does not use. All request headers are sent in the check.
- **Policy selection.** FastWAF selects a policy from the binding that the gateway names in the check
  (`context_extensions["fastwaf.franshub.io/binding"]`); the Istio provider settings do not carry that key, so the
  checks run the baseline policy of the data plane (see
  [Mapping a request to a policy](../concepts/architecture.md#mapping-a-request-to-a-policy), `unmapped.action`).
  Per-route policies and the `FastWafPolicy` of your Gateway do not apply on this path in 0.1.
- **Failure mode.** The provider's `failOpen` (and `statusOnError` when it is `false`) decides what happens when the data plane cannot be reached or has no
  snapshot yet; keep it `false` unless the policy is `failOpen`.
- **Not available:** `shadow`, WebSocket mode override (the handshake is checked, frames never are), the generated
  `DestinationRule` with outlier detection, and the `x-fastwaf-binding` mapping.

For the same protocol on gateways that implement the Gateway API `ExternalAuth` filter see
[Gateway API ExternalAuth](external-auth.md); the request-only and body rules there apply here too.

## Client IP

By default FastWAF uses the address of the connection that the gateway proxy accepted. Behind a load balancer, tell
Istio how many proxies are in front of the gateway, or that it receives PROXY protocol. FastWAF reads the result from
`source.address` ([Client IP](../concepts/client-ip.md)). Set `proxy.istio.io/config` on the gateway pods. For Gateway
API deployments use the Gateway's `spec.infrastructure.annotations`, which Istio copies to the generated pods:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: edge, namespace: infra}
spec:
  gatewayClassName: istio
  infrastructure:
    annotations:
      proxy.istio.io/config: |
        gatewayTopology:
          numTrustedProxies: 1
  listeners:
    - {name: https, port: 443, protocol: HTTPS}
```

With PROXY protocol on the load balancer:

```yaml
  infrastructure:
    annotations:
      proxy.istio.io/config: |
        gatewayTopology:
          proxyProtocol: {}
```

Changing the annotation restarts the gateway pods. Leave `clientIp` in the FastWAF configuration empty for this
gateway; do not trust hops by count in both places.

## TLS to the data plane

Istio supports two modes, `mutual` (a client Secret in every gateway namespace) and `istioMutual` (the data plane in
the mesh). See [TLS between the gateway and the data plane](../operations/gateway-tls.md#istio).

## Limitations

- **Route-level policies are not supported yet.** A policy that targets an `HTTPRoute` or `GRPCRoute` on Istio reports
  `Programmed=False`, reason `GatewayUnsupported`. Attach it to the Gateway (or a listener) instead.
- `shadow: true` uses Envoy's observability mode and streams the request body.
- Istio has no active health checks; only passive outlier detection.
- `EnvoyFilter` is an Istio API with weaker compatibility guarantees across Istio versions; retest on upgrade.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `GatewayUnsupported` | the target is a route; use a Gateway or listener target |
| Filter not applied | `workloadSelector` does not match the proxy pods: compare the label on the Gateway's pods with `gateway.networking.k8s.io/gateway-name` |
| Requests `unmapped` | the binding name in `x-fastwaf-binding` is not in the snapshot: check `Programmed` and `fastwaf_snapshot_info` on the data plane |
| Cluster `outbound\|9002\|\|fastwaf-dataplane...` not found | the data-plane Service is outside the mesh's visibility; check Istio `exportTo` and `Sidecar` or discovery selectors |
