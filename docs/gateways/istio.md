# Istio

Tested with Istio 1.32 and Gateway API v1.7 (Istio's Gateway API implementation, not the sidecar mesh).

## Prerequisites

- Istio CRDs `EnvoyFilter` (`networking.istio.io/v1alpha3`) and `DestinationRule`.
- `networkPolicy.gatewaySelectors`: the namespace of the `Gateway`, label
  `gateway.networking.k8s.io/gateway-name: <gateway>`.

## What the controller generates

For each Gateway with a FastWafPolicy at any level (Gateway, listener, route or route rule), **one** controller-owned `EnvoyFilter`
named `fastwaf-<gateway>` in the Gateway's namespace. It is merged across all policies of that Gateway; there is
never one `EnvoyFilter` per policy.

- It selects the Gateway's proxies with `workloadSelector` on `gateway.networking.k8s.io/gateway-name`.
- It inserts the `envoy.filters.http.ext_proc` filter before the router, with `failure_mode_allow` written
  explicitly, `allow_mode_override: true`, request headers `SEND`, response headers `SKIP`, request body
  `BUFFERED_PARTIAL`, and `request_attributes: [xds.route_name, xds.route_metadata, source.address]`.
- The filter sends the gRPC initial metadata `x-fastwaf-binding: <namespace>/<binding>`; that name is the key of the
  Gateway in the data plane; see [Route-level policies](#route-level-policies) for how a request finds its route.
- When listeners have policies of their own (a Gateway target with `sectionName`), there is one filter per listener
  port, matched by port number.
- A second patch merges `per_connection_buffer_limit_bytes` (largest `maxBodyBytes` + 1 MiB) into the listener.

Per installation, a `DestinationRule` for the data-plane host with passive outlier detection.

## Route-level policies

A policy can target an `HTTPRoute`, a `GRPCRoute` or one named rule of them, as on other gateways, and the policies of
the Gateway and the listener apply as in [Policy merging](../concepts/merging.md). A route without a policy of its own
runs the policy of its listener or Gateway.

Istio has no place to attach a filter to one route, so the filter of the Gateway serves them all. The controller writes
a table per Gateway: which Envoy route name, on which listener and host, belongs to which route rule, and which policy
it runs. The data plane looks every request up there. Istio names a route `<namespace>.<name>.<rule index>`, or after
the rule when the rule has a `name`; the listener and the host come from the metadata Istio adds to its routes.

- **Rule names.** Rule names have to be unique among the routes that share a listener and a hostname. When two rules
  there have one name and the same effective policy, nothing changes. When their policies differ, FastWAF cannot tell
  their requests apart and denies them (static rule `fastwaf-ambiguous-route-name`; only logged when none of the
  policies blocks). The route-level policies report `Programmed=False` with reason `AmbiguousRoute`; the message names
  the rules, the listener and the host. Rename one of the rules, for example with the name of its route as a prefix.
- **Requests without a known route** (a route the controller has not seen yet, a `VirtualService` you wrote yourself, a
  route of a `ListenerSet`) run the policy of the filter: that of the Gateway or listener, or, without one, the
  installation's `unmapped.action`, the baseline policy by default.
- **One filter, one set of gateway settings.** The filter fails open only when every policy on it is `FailOpen`; a
  `FailOpen` policy next to a `FailClosed` one gets a warning. The message timeout is the longest one, the request body
  is buffered when any policy buffers it, and the observability mode is used only when every policy has the mode `Shadow`.
  Route-level policies raise the buffer up to the [ceiling](index.md#what-the-controller-always-writes). Each policy's
  own mode and limits still apply in the data plane. On a Gateway with a filter, requests of routes without any policy
  also pass through the data plane, which lets them through without inspection.
- **Several parents.** The listener is known here, so a route with several Istio listeners or Gateways runs the policy
  of the one a request came through, not a combination.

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
- **Failure mode.** The provider's `FailOpen` (and `statusOnError` when it is `false`) decides what happens when the data plane cannot be reached or has no
  snapshot yet; keep it `false` unless the policy is `FailOpen`.
- **Not available:** the mode `Shadow`, WebSocket mode override (the handshake is checked, frames never are), the generated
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
gateway; do not trust hops by count in both places. When only some Istio Gateways need a rule in FastWAF, use
`spec.clientIp.istioGateways` of the [`FastWafInstallation`](../concepts/client-ip.md#configuration).

## TLS to the data plane

Istio supports two modes, `mutual` (a client Secret in every gateway namespace) and `istioMutual` (the data plane in
the mesh). See [TLS between the gateway and the data plane](../operations/gateway-tls.md#istio).

## Limitations

- `mode: Shadow` uses Envoy's observability mode and streams the request body.
- Istio has no active health checks; only passive outlier detection.
- `EnvoyFilter` is an Istio API with weaker compatibility guarantees across Istio versions; retest on upgrade.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `AmbiguousRoute` | two rules on one listener and host have the same `name` and different policies; rename one |
| Filter not applied | `workloadSelector` does not match the proxy pods: compare the label on the Gateway's pods with `gateway.networking.k8s.io/gateway-name` |
| Requests `unmapped` | the binding name in `x-fastwaf-binding` is not in the snapshot: check `Programmed` and `fastwaf_snapshot_info` on the data plane |
| Cluster `outbound\|9002\|\|fastwaf-dataplane...` not found | the data-plane Service is outside the mesh's visibility; check Istio `exportTo` and `Sidecar` or discovery selectors |
