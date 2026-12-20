# Limits and sizing

## Where limits come from

| Limit | Default | Set with |
|---|---|---|
| Open connections per listener | 10 000 | `gateway.proxy.limits.maxConnections`, then [`FastWafListenerPolicy`](../reference/listenerpolicy.md) `limits.maxConnections` |
| Open connections per source (IPv6 per /64) | 256 | `gateway.proxy.limits.maxConnectionsPerSource`, `limits.maxConnectionsPerSource` |
| New connections per source | none | `limits.connectionRatePerSource` |
| Source allow and deny lists | none | `limits.allowCidrs`, `limits.denyCidrs` |
| Idle TCP connection (no byte in either direction) | 10 min; an MQTT session at least 1.5 × its Keep Alive | `limits.idleTimeoutMs` |
| No write progress | 30 s | `limits.writeStallTimeoutMs` |
| UDP sessions per listener, per source | 10 000, 64 | `gateway.proxy.limits.udpMaxSessions`, `udpMaxSessionsPerSource`, then `udp.maxSessions`, `udp.maxSessionsPerSource` |
| UDP idle session | 30 s | `gateway.proxy.limits.udpIdleTimeoutMs`, then `udp.idleTimeoutMs` |
| UDP sessions without a two-way exchange yet, per listener | a quarter of the UDP sessions | fixed |
| UDP datagram size, reply ratio | 8 KiB; 3 × received until the client sends again after a reply, then 3 × received + 4 KiB | `udp.maxDatagramBytes`, `udp.replyRatio`, `udp.replyAllowanceBytes` |
| TLS first record, handshake | 1 s, 5 s | fixed |
| Concurrent TLS handshakes per listener, per source | 1024, 8 | fixed |
| Connections per source with no byte yet in either direction | 16 (the oldest is closed for a new one) | fixed |
| Kernel send and receive buffer per socket | 32 KiB asked, 64 KiB used by the kernel | fixed |
| MQTT CONNECT deadline | 5 s from the transport | fixed |
| MQTT packet size before and after CONNACK | 16 KiB, 256 KiB | fixed |

Every count is per proxy pod. With N replicas behind a Service, a listener accepts up to N × `maxConnections`, and a
source that the Service spreads over several pods can hold more than `maxConnectionsPerSource` in total.

A `FastWafListenerPolicy` may not go above the platform maxima in `gateway.proxy.limitMaxima`; see
[Platform maxima](../reference/listenerpolicy.md#platform-maxima). How many Gateways a namespace may own, and how many
routes and backends one Gateway takes, is set in `gateway.tenancy`; see [Security model](../security-model.md).

## Memory

Each proxy pod has a memory budget of 70 % of its container memory limit (`gateway.proxy.resources.limits.memory`,
1 GiB by default). Every connection reserves a fixed amount when it is accepted (32 KiB) and more when it buffers a
large packet; MQTT sessions also reserve their topic alias tables and pending subscriptions as they grow. A connection
on a listener that terminates TLS reserves 40 KiB more for its TLS state when its handshake starts, so its fixed part
is 72 KiB.

- When the budget is spent, a new connection is closed right after accept: `fastwaf_gw_admission_refused_total` and
  `fastwaf_gw_connections_total{result="admission"}` count it.
- An open connection that needs more pauses reading until bytes are free, and closes after 30 seconds (`budget`).
- A direction whose destination does not read stops reading (backpressure); without write progress for
  `writeStallTimeoutMs` the connection closes (`stalled`).

Watch the budget with `fastwaf_gw_budget_bytes{kind="reserved"}` against `{kind="limit"}`, and size the memory limit
for your peak connections plus headroom. Raise `maxConnections` only together with memory: the connection cap and the
budget both protect the pod, and whichever is reached first refuses.

## Replicas

Two replicas per Gateway (`gateway.proxy.replicas`) keep a Gateway serving through a rollout or a node drain. Every
Gateway runs its own pods, so the total is replicas × Gateways. For a test cluster, `gateway.proxy.replicas: 1` is
allowed; a rollout then has one draining pod and one new pod, and no PodDisruptionBudget is written.

## Client addresses

Per-source limits and CIDR lists use the socket peer. With `serviceType: LoadBalancer` the controller sets
`externalTrafficPolicy: Local`, so the load balancer keeps the client address; a load balancer that rewrites source
addresses makes every client look like a few sources, so per-source caps would then limit the load balancer. The
gateway does not read the PROXY protocol.
