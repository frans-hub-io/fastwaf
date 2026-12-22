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
| UDP sessions without a two-way exchange yet, per listener | a quarter of `udpMaxSessions` (at least 1) | `gateway.proxy.limits.udpMaxUnconfirmedSessions`, then `udp.maxUnconfirmedSessions` |
| UDP datagram size, reply ratio | 8 KiB; before the client sends again after a reply, at most the smaller of 3 and `replyRatio` × received; then `replyRatio` × received + 4 KiB | `udp.maxDatagramBytes`, `udp.replyRatio`, `udp.replyAllowanceBytes` |
| TLS first record, handshake | 1 s, 5 s | fixed |
| Concurrent TLS handshakes per listener, per source | 1024, 8 | fixed |
| Client certificate chain | 8 certificates (the client's own included) and 16 KiB in DER | fixed |
| Connections per source with no byte yet in either direction | 16 (the oldest is closed for a new one) | `gateway.proxy.limits.maxSilentConnectionsPerSource`, then `limits.maxSilentConnectionsPerSource` |
| Kernel send and receive buffer per socket | 32 KiB asked, 64 KiB used by the kernel | `gateway.proxy.limits.socketBufferBytes`, then `limits.socketBufferBytes` |
| MQTT CONNECT deadline | 5 s from the transport | fixed |
| MQTT packet size before and after CONNACK | 16 KiB, 256 KiB | fixed |

`udpMaxUnconfirmedSessions` is 0 in the chart by default, which means a quarter of `udpMaxSessions`.

Every count is per proxy pod. With N replicas behind a Service, a listener accepts up to N × `maxConnections`, and a
source that the Service spreads over several pods can hold more than `maxConnectionsPerSource` in total.

A `FastWafListenerPolicy` may not go above the platform maxima in `gateway.proxy.limitMaxima`; see
[Platform maxima](../reference/listenerpolicy.md#platform-maxima). How many Gateways a namespace may own, and how many
routes and backends one Gateway takes, is set in `gateway.tenancy`; see [Security model](../security-model.md).

## Silent connections

A connection is silent until the first byte has passed in either direction. A connection whose backend speaks first, or
whose client only receives, is not silent after that byte.

- A silent connection may be closed to make room on a full listener (reason `evicted`), see
  [Full listeners](#full-listeners).
- A source (an IPv4 address, or an IPv6 /64) keeps at most `maxSilentConnectionsPerSource` silent connections per
  listener and proxy pod (default 16). A new connection beyond that closes the source's oldest silent connection, once
  that one has been silent for 2 seconds. The grace keeps a burst of new connections that are about to speak (a
  connection pool starting, backends that send a banner) from being cut.
- On a TLS listener, a silent connection also waits in a handshake slot. A source that already uses its 8 slots makes
  room only by closing its own oldest silent connection; without one, its new connection is refused. Only when all 1024
  slots of the listener are taken is the listener's oldest silent connection closed, whichever source it belongs to.
- Raise the cap when many clients reach the Gateway from one address, for example behind a NAT, or a load balancer that
  does not keep the client address (see [Client addresses](#client-addresses)).

## Full listeners

A TCP or TLS listener that holds `maxConnections` closes one connection for a new one, if it finds one that may go:

- **Candidates.** Silent connections, and connections that carried no byte in either direction for 90 seconds, or for
  half of `idleTimeoutMs` when that is shorter. Bytes the backend sends count like bytes of the client. A connection
  that carried traffic more recently is never closed for a new one.
- **Who goes first.** The source (an IPv4 address, or an IPv6 /64) that holds the most connections on the listener and
  has a candidate; its silent connections go before its idle ones, the oldest first. Between sources that hold equally
  many, a silent connection goes before an idle one, then the longest idle one.
- **Who may displace whom.** A new connection never closes one of a source that holds fewer connections than its own
  source would then hold; it can always replace a candidate of its own source. A source that opens many connections
  therefore pays with its own.
- Without a candidate, the new connection is refused (`listener_full`). While a listener holds more connections than a
  lowered `maxConnections`, idle connections are not candidates either, and the number falls as connections end.

An idle connection closed this way counts as `evicted_idle` and writes an `l4_evicted` audit event. An MQTT 5 client gets
DISCONNECT 0x89 (Server busy), and the broker handles its Will as for a lost connection.

Clients that send or receive something at least every 90 seconds, such as MQTT clients with a Keep Alive of 60 seconds,
are not affected. On a listener that runs full, set shorter keep-alives, or raise `maxConnections` together with
memory. Clients behind a NAT count as one source and are asked first. When the memory budget runs out before
`maxConnections` is reached, new connections are refused with `admission` and no connection is closed for them.

A UDP listener that holds `maxSessions` works the same way, with these differences:

- An unconfirmed session (no two-way exchange yet) of any source goes first (`evicted`). For these, sources are compared
  by the unconfirmed sessions they hold.
- Without one, a confirmed session goes that had no datagram in either direction for 30 seconds, or for half of
  `udp.idleTimeoutMs` when that is shorter (15 seconds by default). It counts as `evicted_idle` with an `l4_evicted`
  audit event. The client's next datagram opens a new session, with a new source port towards the backend.

## Socket buffers

The proxy sets the kernel send and receive buffers (`SO_SNDBUF`, `SO_RCVBUF`) of the client sockets it accepts and of
its upstream TCP sockets to `socketBufferBytes`, and `SO_RCVBUF` of the upstream socket of every UDP session. This
stops the kernel from growing them without a bound. The kernel doubles the value, so the default of 32 KiB gives 64 KiB
per buffer.

Kernel buffers are bounded but not reserved from the pod memory budget. A raw TCP connection can hold up to four
kernel buffers beside its proxy buffers, so a larger `socketBufferBytes` raises the memory a pod uses at its peak
without changing what the budget counts. Only the platform can allow more than 32 KiB
(`gateway.proxy.limitMaxima.socketBufferBytes`). On a TLS port shared by several listeners, an accepted socket gets the value of the port's first listener, as for the
other [admission caps](../reference/listenerpolicy.md#several-tls-listeners-on-one-port).

## Idle connections

A TCP or TLS connection with no byte in either direction for `idleTimeoutMs` (10 minutes by default) is closed
(`idle`). That is above the keep-alive interval of common protocols and the idle timeouts of common cloud load
balancers, so clients that keep their connections alive stay connected. A parsed MQTT session gets at least 1.5 × its
Keep Alive (the client's, or the Server Keep Alive of an MQTT 5 CONNACK), so a client with a long Keep Alive is not cut.

## Memory

Each proxy pod has a memory budget of 70 % of its container memory limit (`gateway.proxy.resources.limits.memory`,
1 GiB by default). Every connection reserves a fixed amount when it is accepted (32 KiB) and more when it buffers a
large packet; MQTT sessions also reserve their topic alias tables and pending subscriptions as they grow. A connection
on a listener that terminates TLS reserves 40 KiB more for its TLS state when its handshake starts, so its fixed part
is 72 KiB.

With client certificates, a connection also reserves twice the size of the certificate chain the client presents, less
3 KiB: nothing for an ECDSA certificate with one intermediate, about 10 KiB for five RSA-4096 certificates. The chain is
kept to verify it again after a CA change. While the handshake runs, it reserves 64 KiB more. A chain over the limit in the
table fails the handshake (`fastwaf_gw_tls_handshakes_total{result="cert_chain_too_large"}`). Clients should send only
their certificate and the intermediates, not the root.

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
