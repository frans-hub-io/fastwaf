# Limits and sizing

## Where limits come from

| Limit | Default | Set with |
|---|---|---|
| Open connections per listener | 10 000 | `gateway.proxy.limits.maxConnections`, then [`FastWafListenerPolicy`](../reference/listenerpolicy.md) `limits.maxConnections` |
| Open connections per source (IPv6 per /64) | 256 | `gateway.proxy.limits.maxConnectionsPerSource`, `limits.maxConnectionsPerSource` |
| New connections per source | none | `limits.connectionRatePerSource` |
| Source allow and deny lists | none | `limits.allowCIDRs`, `limits.denyCIDRs` |
| Countries and networks of the sources | none | `limits.sourceRules` |
| Idle TCP connection (no byte in either direction) | 10 min; an MQTT session at least 1.5 × its Keep Alive | `limits.idleTimeout` |
| No write progress | 30 s | `limits.writeStallTimeout` |
| UDP sessions per listener, per source | 10 000, 64 | `gateway.proxy.limits.udpMaxSessions`, `udpMaxSessionsPerSource`, then `udp.maxSessions`, `udp.maxSessionsPerSource` |
| UDP idle session | 30 s | `gateway.proxy.limits.udpIdleTimeoutMs`, then `udp.idleTimeout` |
| UDP sessions without a two-way exchange yet, per listener | a quarter of `udpMaxSessions` (at least 1) | `gateway.proxy.limits.udpMaxUnconfirmedSessions`, then `udp.maxUnconfirmedSessions` |
| UDP datagram size, reply ratio | 8 KiB; before the client sends again after a reply, at most the smaller of 3 and `replyRatio` × received; then `replyRatio` × received + 4 KiB | `udp.maxDatagramBytes`, `udp.replyRatio`, `udp.replyAllowanceBytes` |
| TLS first record, handshake | 1 s, 5 s | fixed |
| Concurrent TLS handshakes per listener, per source | 1024, 8 | fixed |
| Client certificate chain | 8 certificates (the client's own included) and 16 KiB in DER | fixed |
| Names in a client certificate (common names, DNS and URI names) | 256, and 8 KiB together | fixed |
| Connections per source with no byte yet in either direction | 16 (the oldest is closed for a new one) | `gateway.proxy.limits.maxSilentConnectionsPerSource`, then `limits.maxSilentConnectionsPerSource` |
| Memory that one client of HTTP and HTTPS listeners may hold | 25 % of the pod's budget | `gateway.proxy.limits.maxMemoryPercentPerSource`, then `limits.maxMemoryPercentPerSource` |
| Kernel send and receive buffer per socket | 32 KiB asked, 64 KiB used by the kernel | `gateway.proxy.limits.socketBufferBytes`, then `limits.socketBufferBytes` |
| MQTT CONNECT deadline | 5 s from the transport | fixed |
| MQTT packet size before and after CONNACK | 16 KiB, 256 KiB | fixed |

`udpMaxUnconfirmedSessions` is 0 in the chart by default, which means a quarter of `udpMaxSessions`.

Every count is per proxy pod. With N replicas behind a Service, a listener accepts up to N × `maxConnections`, and a
source that the Service spreads over several pods can hold more than `maxConnectionsPerSource` in total.

A `FastWafListenerPolicy` may not go above the platform maxima in `gateway.proxy.limitMaxima`; see
[Platform maxima](../reference/listenerpolicy.md#platform-maxima). How many Gateways a namespace may own, and how many
routes and backends one Gateway takes, is set in `gateway.tenancy`; see [Security model](../security-model.md).

## HTTP

CPU per request of one proxy on an x86-64 server, with the default signatures at paranoia 1, browser headers and a backend
that answers at once:

| Request | CPU | Added latency, p50 | p99 of all requests |
|---|---|---|---|
| `GET`, signatures off, 1000 per second | 0.23 ms | 0.5 ms | 2.7 ms |
| `GET`, 1000 per second | 0.33 ms | 0.6 ms | 2.0 ms |
| JSON of 4 KiB, 200 per second | 1.0 ms | 1.4 ms | 3.0 ms |
| JSON of 64 KiB, 50 per second | 7.6 ms | 8.3 ms | 12.3 ms |

One CPU carries about 4000 `GET`, 1180 JSON requests of 4 KiB or 140 of 64 KiB per second. At that load requests wait
(p99 near 40 ms), so plan for half of it. Working memory stayed below 60 MiB with up to 64 connections. Measure with your own
requests: the body size and the signatures of a policy decide the cost.

## Silent connections

A connection is silent until the first byte has passed in either direction. A connection whose backend speaks first, or
whose client only receives, is not silent after that byte.

- A silent connection may be closed to make room on a full listener or when memory is short (reason `evicted`), see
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

When a TCP or TLS listener holds `maxConnections`, the proxy closes one connection for each new one, if one may go. When
the [memory budget](#memory) is spent, it does the same with the connections of the new connection's listener, and
under a condition with those of [other listeners](#memory).
A connection that has been [finished](#finished-connections) for 1 second and still has unsent data goes first, the oldest
one of the listener. When memory is short, it may belong to any TCP or TLS listener. It gets a TCP reset and counts as
`evicted`. Without one, the connection that goes is, in this order:

1. The oldest silent connection of a source that holds more than 16 silent ones (the source with the most first). A
   source is an IPv4 address or an IPv6 /64.
2. The oldest silent connection of the listener, whichever source it belongs to. Both count as `evicted`.
3. An idle connection: one that carried no byte in either direction for the minimum idle time below. The source with the
   most connections that has an idle one goes first, with the one idle for longest. Sources with a single connection
   therefore go last. It counts as `evicted_idle` and writes an `l4_evicted` audit event.

Otherwise the new connection is refused (`listener_full`, or `admission` when memory is short). For a listener that
untrusted networks can reach, set `allowCIDRs`, `sourceRules`, client certificates or `connectionRatePerSource`.

**Minimum idle time.** 90 seconds, or half of `idleTimeout` when that is shorter. While new connections find no room, it
halves every 5 seconds down to 10 seconds, so a full listener keeps admitting new clients unless its connections all
carry traffic more often than that. It rises again by one step for every minute without such a shortage. While it is
lowered, idle connections go before connections that have been silent for less than 2 seconds, so that a new client has
time to speak. A connection with traffic within the minimum idle time is never closed for a new one.

**Who may displace whom.** A new connection closes an idle one of another source only if that source holds more
connections than the new one's source already does. It can always replace an idle connection of its own source. An idle
connection of another source that was closed for a source counts as one the source holds for 10 minutes, also when the
new connection has ended. So a source without other connections can displace the only connection of another source once
in 10 minutes. When a connection needs the memory of several idle ones, it can close several, at most nine; all of
them count. At most one of them is the only connection of another source on its listener; if that does not free enough
memory, the new connection is refused.

**Which clients this affects.** Only on a full listener or with a spent memory budget, and only those without traffic for
the minimum idle time: at first 90 seconds, at the lowest 10 seconds. Examples are MQTT clients with a longer Keep Alive
that publish and receive nothing in between, and unused connections of a pool. Clients behind a NAT count as one source
and go before clients with one connection. An MQTT 5 client gets DISCONNECT 0x89 (Server busy), and the broker handles
its Will as for a lost connection. On a listener that runs full, raise `maxConnections` together with memory, or set
shorter keep-alives.

While a listener holds more connections than a lowered `maxConnections`, or the pod has more memory reserved than a
lowered budget, no idle connection is closed, and the number falls as connections end.

A UDP listener that holds `maxSessions`, or finds the memory budget spent, follows the same order with its own sessions:

- An unconfirmed session (no two-way exchange yet) takes the place of a silent connection, a confirmed one that of an
  idle connection.
- While the listener holds `maxUnconfirmedSessions` unconfirmed sessions, only an unconfirmed one is closed for a new
  one, also when the listener is full or memory is short.
- The minimum idle time is 30 seconds, or half of `udp.idleTimeout` when that is shorter (15 seconds by default), and
  goes down to 2 seconds. While it is lowered and there are fewer unconfirmed sessions than `maxUnconfirmedSessions`,
  an unconfirmed session younger than 2 seconds goes after the idle confirmed ones, so that its first answer can arrive.
- Displaced sessions are not counted against a source, because the source address of a datagram is not verified. For the
  same reason a datagram never closes a TCP connection.
- The client's next datagram opens a new session, with a new source port towards the backend.

## Socket buffers

The proxy sets the kernel send and receive buffers (`SO_SNDBUF`, `SO_RCVBUF`) of the client sockets it accepts and of
its upstream TCP sockets to `socketBufferBytes`, and `SO_RCVBUF` of the upstream socket of every UDP session. This
stops the kernel from growing them without a bound. The connections to HTTP and gRPC backends are shared by all listeners
of a Gateway, so they have the value of `gateway.proxy.limits.socketBufferBytes`, not that of a listener policy. The kernel doubles the value, so the default of 32 KiB gives 64 KiB
per buffer.

Kernel buffers are bounded but not reserved from the pod memory budget. A raw TCP connection can hold up to four
kernel buffers beside its proxy buffers, so a larger `socketBufferBytes` raises the memory a pod uses at its peak
without changing what the budget counts. The [memory guard](#memory-guard) sees them: it acts on the memory the
container really uses. Only the platform can allow more than 32 KiB
(`gateway.proxy.limitMaxima.socketBufferBytes`). On a TLS port shared by several listeners, an accepted socket gets the value of the port's first listener, as for the
other [admission caps](../reference/listenerpolicy.md#several-listeners-on-one-port).

## Idle connections

A TCP or TLS connection with no byte in either direction for `idleTimeout` (10 minutes by default) is closed
(`idle`). That is above the keep-alive interval of common protocols and the idle timeouts of common cloud load
balancers, so clients that keep their connections alive stay connected. A parsed MQTT session gets at least 1.5 × its
Keep Alive (the client's, or the Server Keep Alive of an MQTT 5 CONNACK), so a client with a long Keep Alive is not cut.

## Finished connections

When a connection ends, the kernel can still hold data that the peer has not taken. The proxy sends the end of the stream at
once and closes the socket when the peer has acknowledged everything. For a client that reads, that takes about one round
trip more, which the client does not notice. This holds for every way a connection ends, for the client's side and
the backend's.

- Until then the connection keeps its slot, its place in `maxConnectionsPerSource` and its fixed memory reservation, and
  `fastwaf_gw_connections_open` counts it.
- A peer that takes no data for `writeStallTimeout` (30 seconds by default) gets a TCP reset. So does one that takes less
  than 1 KiB per second on average over the time after that. At the default buffer size a finished connection is therefore
  kept for at most 94 seconds, with larger buffers for at most 5 minutes.
- A connection that the proxy decided to close, to make room or because the client's certificate expired, is kept for at most
  1 second after its flush time.
- When a source or a certificate is no longer accepted (`denied`, `client_cert`), unsent data is dropped at once.
- A connection that ends with a reset this way counts as `stalled`, unless the proxy had decided to close it.

The proxy reads the length of the send queue over a `sock_diag` netlink socket, which needs no privileges. Where the
kernel or a sandbox does not offer it, the proxy logs `no sock_diag for TCP` once at the start. It then cannot see whether the
data has arrived. A finished connection ends when the peer has closed its side too. Otherwise it is kept, and counted, for
`writeStallTimeout` at most, and then reset. On such a node a client that needs longer than that for the last data loses the rest.

## Memory

Each proxy pod has a memory budget of 70 % of its container memory limit (`gateway.proxy.resources.limits.memory`,
1 GiB by default). Every connection reserves a fixed amount when it is accepted (32 KiB) and more when it buffers a
large packet; MQTT sessions also reserve their topic alias tables and pending subscriptions as they grow. A connection
on a listener that terminates TLS reserves 40 KiB more for its TLS state when its handshake starts, so its fixed part
is 72 KiB. HTTP/2 and HTTP/3 connections reserve about 64 KiB more, and each open stream what may wait for the client and,
while a request body arrives, for the backend: up to about 192 KiB.

With client certificates, a connection also reserves twice the size of the certificate chain the client presents, less
3 KiB: nothing for an ECDSA certificate with one intermediate, about 10 KiB for five RSA-4096 certificates. The chain is
kept to verify it again after a CA change. While the handshake runs, it reserves 64 KiB more. A chain over the limit in the
table fails the handshake (`fastwaf_gw_tls_handshakes_total{result="cert_chain_too_large"}`). Clients should send only
their certificate and the intermediates, not the root. The names the proxy reads from the client's certificate are
reserved as well; a certificate with more names than the limit in the table is refused (`cert_names_too_many`).

- When the budget is spent, a new connection takes the place of a silent or idle one of its own listener, as on a
  [full listener](#full-listeners), and waits up to 1 second for its memory. If its listener has none that may go, it
  takes the place of one of another TCP or TLS listener, but only of a listener that holds more than an equal share: the
  TCP and TLS connections of the pod, the new one included, divided by the number of listeners that hold any. TLS
  listeners that share a port count as one. The share counts connections, not the bytes they reserve. So a listener with
  few connections does not lose them to one with many.
- Without such a connection the new one is closed: `fastwaf_gw_admission_refused_total` and
  `fastwaf_gw_connections_total{result="admission"}` count it. At most 256 connections of a pod wait at once, 8 of
  one source; the others are refused.
- One client (an IPv4 address, or an IPv6 /64) of the HTTP and HTTPS listeners holds at most `maxMemoryPercentPerSource`
  of the budget. Its connections count, the bodies, streams and messages of its requests, and what a backend has sent for
  it that it has not read yet. A request that needs more gets 503 and a new connection is closed (`admission`), while
  other clients are served as before. Behind a load balancer or a CDN, set `http.clientAddress` in a
  [listener policy](../reference/listenerpolicy.md): a request then counts for the client it names, and the connections
  of the load balancer for nobody. Otherwise everything counts as one client; if that cannot be changed, set 100, which
  means no limit.
- The share is for each address, not for all together: four addresses that each hold 25 % use the whole budget of a
  proxy. See [Choosing the share](#choosing-the-share).
- A client may read a response as slowly as it likes. Only while less than 15 % of the budget is left, a response of
  which the client takes nothing for a third of `writeStallTimeout`, or less than 1 KiB a second over the whole of it,
  ends.
- With `bodyLimits.bodyMode: Streamed` the WAF keeps the text of a request body until its end, decompressed. That counts for
  the client too, until the WAF has decided.
- A response with a `Content-Encoding` whose body the WAF inspects reserves the memory for decompressing it. Without
  room for that the client gets 503.
- A connection that forwards a lot of data gets larger buffers (up to 60 KiB more per direction) while the budget has
  room and no connection waits for memory, and gives them back after 5 seconds without data.
- An open connection that needs more pauses reading until bytes are free, and closes after 30 seconds (`budget`).
- A direction whose destination does not read stops reading (backpressure); without write progress for
  `writeStallTimeout` the connection closes (`stalled`). The side that does not read gets a TCP reset, so that the
  kernel does not keep the unsent data; the other side is closed in order and gets everything that was written to it.

Watch the budget with `fastwaf_gw_budget_bytes{kind="reserved"}` against `{kind="limit"}`, and size the memory limit
for your peak connections plus headroom. Raise `maxConnections` only together with memory: the connection cap and the
budget both protect the pod, and whichever is reached first decides.

### Choosing the share

`maxMemoryPercentPerSource` decides how many addresses it takes to fill one proxy: 100 divided by the percentage. Keep it
as low as your largest honest client allows.

- Clients with addresses of their own, as on a public site: 10 or less. With the default memory limit of 1 GiB the budget
  is 716 MiB, so 10 % is about 71 MiB. That is enough for some 220 HTTP/1.1 connections of one address that all wait for
  a large response.
- Many people behind one address (an office, a mobile network): keep 25, or give the pods more memory, so that a smaller
  percentage is still enough.
- The share must hold the largest request body that the WAF reads, several times if clients upload in parallel.
- With a memory limit of 256 Mi, 25 % is about 45 MiB or 140 such connections, less than `maxConnectionsPerSource`.

The budget and the share count in each pod on its own. More replicas (`gateway.proxy.replicas`) spread the
connections, so more addresses are needed to fill all pods, and the clients on the other pods are not affected. One address
can have its share in every pod that its connections reach. Plan the replicas so that the rest carries your traffic when
one pod is full, and choose the percentage for one pod. Limit `maxConnectionsPerSource` too, and for attacks from very many
addresses use protection in front of the cluster.

### Memory guard

The budget counts reservations. The guard looks at the memory the container really uses, kernel socket buffers
included: `memory.current` of its cgroup, without the page cache, against `memory.max`, four times a second.

| Use of the container's memory limit | What the proxy does |
|---|---|
| from 80 %, until it is below 75 % | The budget counts as spent: no larger buffers, and a new connection or UDP session [takes the place of another one](#full-listeners) or is refused (`admission`). Only heap memory that the process still has from earlier connections can be reserved as well |
| above 87 %, until it is below 80 % | Nothing new is accepted, and the proxy closes connections (`memory`), at most 512 every 250 ms. It closes no more than it needs, and counts what it has just closed |

The marks hold for the whole pod: one busy listener can bring them about for all of them.

Connections are closed in this order:

1. Those that have been [finished](#finished-connections) for 1 second or longer and still have unsent data, then those with a
   write that has made no progress for 1 second or longer, because the client or the backend does not read. The source with
   the most connections pays first.
2. Those of sources with more than 16 open connections. The source with the most pays first: its silent connections, then
   those without traffic for 10 seconds, then the others. The number is counted anew after every close.
3. Those of all other sources: silent ones, then those without traffic for 10 seconds, then the others.

A source is an IPv4 address or an IPv6 /64. A connection that moves data is closed only while the use is above 87 %. When
the next one in the order moves data and the use is not above 87 %, the proxy stops closing: the budget still counts as
spent, but no source with fewer connections pays instead. So many clients behind one address can lose active connections, but
only as many as it takes to get back to 87 %.

Closing also stops when it cannot help: when no connection is open, or when all of them together hold less than 3 % of the
limit outside the heap. The heap of the process then takes most of the memory. New connections are still accepted there, as
long as everything reserved is at most 5 % of the limit.

The guard estimates what a close frees: the memory outside the heap, less 4 KiB for each UDP session, divided by the number
of open connections. One connection is taken to hold at most twelve times `socketBufferBytes` plus 16 KiB
for its sockets: 400 KiB by default. The largest buffer size since the start of the pod counts. When the estimate is higher than that, the open connections are not the cause. The guard
then closes only connections of the first kind, and otherwise only counts the budget as spent.

The guard does not close UDP sessions. Every close writes an `l4_evicted` audit event with the reason `memory`. An MQTT broker
sees such a close as a lost connection and publishes the client's Will.

Connections that the guard closes end with a TCP reset on both sides. So do idle connections that make room for a new one
from the first mark on. After an orderly close the kernel would keep the unsent data of a client that does not read.

With the default budget, normal operation stays below the first mark. 10,000 idle MQTT sessions over TLS reserve at
most 703 MiB, and their sockets take about 80 MiB of kernel memory: 76 % of a limit of 1 GiB, even if every session used
its full reservation. Reaching a mark means that many peers read slowly, or that the pod is too small for its
connections. The process keeps the heap memory of closed connections for new ones, so its use falls less than the
number of connections.

The guard needs cgroup v2 and a memory limit. After five readings in a row without them it is off: the proxy logs
`memory guard off` once, and `fastwaf_gw_memory_guard_state` is -1. Until then the last state stays.

## Replicas

Two replicas per Gateway (`gateway.proxy.replicas`) keep a Gateway serving through a rollout or a node drain. Every
Gateway runs its own pods, so the total is replicas × Gateways. For a test cluster, `gateway.proxy.replicas: 1` is
allowed; a rollout then has one draining pod and one new pod, and no PodDisruptionBudget is written.

## Client addresses

Per-source limits and CIDR lists use the socket peer. With `proxyProtocol`, the CIDR lists of the listener that serves the
connection judge the client in the PROXY header. With `serviceType: LoadBalancer` the controller sets
`externalTrafficPolicy: Local`, so the load balancer keeps the client address; a load balancer that rewrites source
addresses makes every client look like a few sources, so per-source caps would then limit the load balancer. HTTP
and HTTPS listeners can take the client address from the PROXY protocol or a header of a trusted proxy, see
[`spec.http.clientAddress`](../reference/listenerpolicy.md#spechttpclientaddress).
