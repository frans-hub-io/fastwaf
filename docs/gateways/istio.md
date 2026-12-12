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
