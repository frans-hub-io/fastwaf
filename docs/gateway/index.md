# FastWAF Gateway

FastWAF Gateway is a Gateway API implementation. It serves `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute` and
`UDPRoute`, terminates or passes through TLS, applies connection limits before a byte is read, inspects HTTP with the
FastWAF WAF policies, and inspects MQTT 3.1.1 and MQTT 5 message by message against a `FastWafBrokerPolicy`. Unlike the
WAF you attach to another gateway, it is the proxy: clients connect to it and it connects to your backends.

It ships in the same image and chart as the WAF for other gateways and is off by default (`gateway.enabled: false`).

!!! note "Preview"
    The gateway is a preview. The API group is `fastwaf.franshub.io/v1alpha1`, and field names may change before it
    leaves preview.

## What it does

| Area | Behaviour |
|---|---|
| GatewayClass | `controllerName: fastwaf.franshub.io/gateway`; the chart creates one class, `fastwaf` by default |
| Listeners | `HTTP`, `HTTPS`, `TLS` (Terminate and Passthrough), `TCP` and `UDP`. Several HTTP listeners share a port by hostname; HTTPS and TLS listeners share one by SNI. Every other protocol gets `Accepted=False` with reason `UnsupportedProtocol` |
| Routes | `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute` and `UDPRoute` in `gateway.networking.k8s.io/v1`; Service backends, weights, cross-namespace backends with a `ReferenceGrant`. See [HTTP routes](http.md) |
| HTTP | HTTP/1.1 with strict parsing, HTTP/2, HTTP/3, gRPC and WebSocket; matches, redirects, rewrites, header changes, timeouts; TLS to backends with `BackendTLSPolicy`; a WAF policy for every route |
| MQTT | 3.1.1 and 5 on TCP and TLS Terminate listeners: client id and username lists, topic rules for publish, subscribe, delivery and the Will, highest QoS, retain, publish rate limits, audit |
| L4 protection | first-byte and handshake deadlines, connection caps per listener and per source (IPv6 per /64), per-source connection rate, CIDR lists and country and network rules before the TLS handshake, UDP session caps and an anti-amplification ratio |
| Operations | per-message policy, staged drain on rollouts, a memory budget with admission, temporary `Observe` and `Passthrough` overrides, Prometheus metrics, JSON audit events |

Not in scope: Kafka, static Gateway addresses, and `infrastructure.labels` and `infrastructure.annotations`. The client address the gateway sees is the
socket peer; keep it by running the proxy Service with `externalTrafficPolicy: Local`, which the controller sets for
`LoadBalancer` Services. HTTP and HTTPS listeners can also take it from the PROXY protocol or a header, see
[`clientAddress`](reference/listenerpolicy.md#spechttpclientaddress).

## Objects

| Object | Who writes it | What it is for |
|---|---|---|
| `GatewayClass`, `Gateway`, routes | you (the class: the chart) | standard Gateway API |
| [`FastWafBrokerPolicy`](reference/brokerpolicy.md) | route owners | MQTT rules for one or more `TCPRoute` or `TLSRoute` |
| [`FastWafListenerPolicy`](reference/listenerpolicy.md) | Gateway owners | limits and HTTP settings for every listener of a Gateway, or for one listener |
| [`FastWafRoutePolicy`](reference/routepolicy.md) | route owners | authentication (JWT, OpenID Connect, passwords, your own service), session affinity, compression, caching and WebSocket limits for an `HTTPRoute`; JWT for a `GRPCRoute` |
| [`FastWafProxyConfig`](reference/proxyconfig.md) | platform team, Gateway owners | replicas, resources and Service type of the proxies |
| `BackendTLSPolicy` | Service owners | standard Gateway API: TLS from the proxy to a Service |
| [`FastWafListenerOverride`](reference/listeneroverride.md) | admins with the override role | a temporary `Observe` or `Passthrough` mode for one listener, at most 7 days |

## Pages in this section

- [Getting started on kind](getting-started.md): a broker behind a TCP and a TLS listener, with a broker policy.
- [Architecture](architecture.md): controller, one proxy Deployment per Gateway, snapshots.
- [HTTP routes](http.md): what of `HTTPRoute`, `GRPCRoute` and `BackendTLSPolicy` is served, and what a rule that is not
  served answers.
- [Security model](security-model.md): tenancy, which namespaces may own Gateways, budgets, identities, and what the
  platform team configures.
- [Policy freshness](policy-freshness.md): what a change does to new and open connections.
- [Fail closed](fail-closed.md): what the proxy refuses and what happens when something is missing.
- Reference: [FastWafBrokerPolicy](reference/brokerpolicy.md), [FastWafListenerPolicy](reference/listenerpolicy.md),
  [FastWafListenerOverride](reference/listeneroverride.md), [FastWafRoutePolicy](reference/routepolicy.md),
  [FastWafProxyConfig](reference/proxyconfig.md),
  [conditions and reasons](reference/conditions.md),
  [metrics and alerts](reference/metrics.md).
- Operations: [rollout and drain](operations/rollout.md), [controller loss](operations/controller-loss.md),
  [certificates](operations/certificates.md), [limits and sizing](operations/limits.md).
- [Conformance](conformance.md): which Gateway API tests pass, and why the report is `PARTIAL`.
