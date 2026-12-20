# L4 and MQTT gateway

FastWAF Gateway is a Gateway API implementation for non-HTTP traffic. It serves `TCPRoute`, `TLSRoute` and
`UDPRoute`, terminates or passes through TLS, applies connection limits before a byte is read, and inspects MQTT 3.1.1
and MQTT 5 message by message against a `FastWafBrokerPolicy`. Unlike the HTTP WAF, which your gateway calls, the
gateway is the proxy: clients connect to it and it connects to your backends.

It ships in the same image and chart as the HTTP WAF and is off by default (`gateway.enabled: false`). The two do not
share a data plane, a controller or a snapshot format.

!!! note "Preview"
    The gateway is a preview. The API group is `fastwaf.franshub.io/v1alpha1`, and field names may change before it
    leaves preview.

## What it does

| Area | Behaviour |
|---|---|
| GatewayClass | `controllerName: fastwaf.franshub.io/gateway`; the chart creates one class, `fastwaf` by default |
| Listeners | `TCP`, `TLS` (Terminate and Passthrough, several TLS listeners per port told apart by SNI) and `UDP`. Every other protocol gets `Accepted=False` with reason `UnsupportedProtocol` |
| Routes | `TCPRoute`, `TLSRoute` and `UDPRoute` in `gateway.networking.k8s.io/v1`; Service backends, weights, cross-namespace backends with a `ReferenceGrant` |
| MQTT | 3.1.1 and 5 on TCP and TLS Terminate listeners: client id and username lists, topic rules for publish, subscribe, delivery and the Will, highest QoS, retain, publish rate limits, audit |
| L4 protection | first-byte and handshake deadlines, connection caps per listener and per source (IPv6 per /64), per-source connection rate, CIDR allow and deny lists before the TLS handshake, UDP session caps and an anti-amplification ratio |
| Operations | per-message policy, staged drain on rollouts, a memory budget with admission, temporary `Observe` and `Passthrough` overrides, Prometheus metrics, JSON audit events |

Not in scope: HTTP of any kind (use the HTTP WAF with your gateway), Kafka, TLS to backends, the PROXY protocol,
static Gateway addresses, `GatewayClass.parametersRef` and `infrastructure`. The client address the gateway sees is
the socket peer; keep it by running the proxy Service with `externalTrafficPolicy: Local`, which the controller sets
for `LoadBalancer` Services.

## Objects

| Object | Who writes it | What it is for |
|---|---|---|
| `GatewayClass`, `Gateway`, routes | you (the class: the chart) | standard Gateway API |
| [`FastWafBrokerPolicy`](reference/brokerpolicy.md) | route owners | MQTT rules for one or more `TCPRoute` or `TLSRoute` |
| [`FastWafListenerPolicy`](reference/listenerpolicy.md) | Gateway owners | L4 limits for every listener of a Gateway, or for one listener |
| [`FastWafListenerOverride`](reference/listeneroverride.md) | admins with the override role | a temporary `Observe` or `Passthrough` mode for one listener, at most 7 days |

## Pages in this section

- [Getting started on kind](getting-started.md): a broker behind a TCP and a TLS listener, with a broker policy.
- [Architecture](architecture.md): controller, one proxy Deployment per Gateway, snapshots.
- [Security model](security-model.md): tenancy, which namespaces may own Gateways, budgets, identities, and what the
  platform team configures.
- [Policy freshness](policy-freshness.md): what a change does to new and open connections.
- [Fail closed](fail-closed.md): what the proxy refuses and what happens when something is missing.
- Reference: [FastWafBrokerPolicy](reference/brokerpolicy.md), [FastWafListenerPolicy](reference/listenerpolicy.md),
  [FastWafListenerOverride](reference/listeneroverride.md), [conditions and reasons](reference/conditions.md),
  [metrics and alerts](reference/metrics.md).
- Operations: [rollout and drain](operations/rollout.md), [controller loss](operations/controller-loss.md),
  [certificates](operations/certificates.md), [limits and sizing](operations/limits.md).
- [Conformance](conformance.md): which Gateway API tests pass, and why the report is `PARTIAL`.
