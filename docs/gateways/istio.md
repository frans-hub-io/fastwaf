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
