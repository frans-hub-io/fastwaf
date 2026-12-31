# FastWafListenerPolicy reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1beta1` |
| Kind | `FastWafListenerPolicy` (plural `fastwaflistenerpolicies`, short name `fwlp`) |
| Scope | Namespaced |
| Categories | `gateway-api`, `fastwaf` |
| CRD label | `gateway.networking.k8s.io/policy: direct` |
| `kubectl get` columns | Gateway, Listener, Accepted, Reason, Age |

`FastWafListenerPolicy` sets the limits and HTTP settings of the listeners of a Gateway in its own namespace: of every listener
(`targetRefs[]` without `sectionName`), or of one listener (`sectionName`). Fields it does not set keep the value
from the less specific level:

1. the chart defaults `gateway.proxy.limits` (every listener of every Gateway);
2. the oldest policy that targets the whole Gateway;
3. the oldest policy that targets the listener.

A younger policy at the same level reports `Accepted=False` with reason `Conflicted`. A policy whose values do not
combine with the less specific levels (for example `maxConnectionsPerSource` above the Gateway policy's
`maxConnections`) reports `Invalid` and is not applied; the less specific levels still are.

All limits are per proxy pod. A Gateway with two replicas accepts up to twice `maxConnections`, and a source that the
Service spreads over both replicas can hold up to twice `maxConnectionsPerSource`.

## Platform maxima

The platform team sets the highest value a policy may give each limit in `gateway.proxy.limitMaxima`. A policy whose
combined limits go above any maximum reports `Accepted=False` with reason `Invalid`, names the field and the maximum,
and is not applied; the less specific levels still are. The chart defaults (`gateway.proxy.limits`) must not exceed
the maxima either; the chart refuses to render otherwise.

| Value | Limits | Default |
|---|---|---|
| `maxConnections` | `limits.maxConnections` | `1000000` |
| `maxConnectionsPerSource` | `limits.maxConnectionsPerSource` | `1000000` |
| `idleTimeoutMs` | `limits.idleTimeout` | `86400000` |
| `writeStallTimeoutMs` | `limits.writeStallTimeout` | `600000` |
| `udpMaxSessions` | `udp.maxSessions` | `1000000` |
| `udpMaxSessionsPerSource` | `udp.maxSessionsPerSource` | `1000000` |
| `udpIdleTimeoutMs` | `udp.idleTimeout` | `3600000` |
| `udpMaxDatagramBytes` | `udp.maxDatagramBytes` | `65507` |
| `udpReplyRatio` | `udp.replyRatio` | `3` |
| `udpReplyAllowanceBytes` | `udp.replyAllowanceBytes` | `4096` |
| `socketBufferBytes` | `limits.socketBufferBytes` | `32768` |
| `maxSilentConnectionsPerSource` | `limits.maxSilentConnectionsPerSource` | `1000000` |
| `maxMemoryPercentPerSource` | `limits.maxMemoryPercentPerSource` | `100` |
| `udpMaxUnconfirmedSessions` | `udp.maxUnconfirmedSessions` | `1000000` |
| `http2MaxConcurrentStreams` | `http.http2.maxConcurrentStreams`, `http.http3.maxConcurrentStreams` | `1000` |
| `http2StreamWindowBytes` | `http.http2.streamWindowBytes` | `16777216` |
| `http2ConnectionWindowBytes` | `http.http2.connectionWindowBytes` | `16777216` |
| `http2MaxFrameBytes` | `http.http2.maxFrameBytes` | `1048576` |
| `httpHeaderBytes` | `http.headers.maxBytes` | `1048576` |
| `httpCacheBytes` | `http.cache.maxBytes` | `1073741824` |
| `http3MaxConnections` | `http.http3.maxConnections` | `100000` |

The UDP reply ratio and allowance decide how many bytes a listener may send to an address it has only received a few
bytes from, and the socket buffer size decides how much kernel memory a connection may hold outside the pod memory
budget. Their maxima default to the built-in values: a Gateway owner can lower them, and only the platform team can
allow more.

## spec

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `targetRefs` | []object | yes | minItems 1; maxItems 16; unique by name and sectionName | Gateways in the policy's namespace. |
| `targetRefs[].group` | string | | `gateway.networking.k8s.io` (default) | |
| `targetRefs[].kind` | string | yes | `Gateway` | |
| `targetRefs[].name` | string | yes | DNS subdomain, maxLength 253 | Gateway name. |
| `targetRefs[].sectionName` | string | | DNS subdomain, maxLength 253 | Listener name; without it, every listener. |
| `limits` | object | one of `limits`, `udp`, `http` | at least one field | Connection limits. |
| `udp` | object | one of `limits`, `udp`, `http` | at least one field | UDP session limits; applied to `UDP` listeners only. |
| `http` | object | one of `limits`, `udp`, `http` | | HTTP settings; applied to `HTTP` and `HTTPS` listeners only. On other listeners they have no effect, and the message of the policy says so. |

## spec.limits

| Field | Type | Chart default | Constraints | Description |
|---|---|---|---|---|
| `maxConnections` | integer | `10000` | 1 to 1 000 000 | Open connections per listener. When the listener is full, a silent or idle connection is closed for the new one; without one, the new connection is refused (`listener_full`). See [Full listeners](../operations/limits.md#full-listeners). |
| `maxConnectionsPerSource` | integer | `256` | 1 to 1 000 000, at most `maxConnections` | Open connections per source address, IPv6 per /64 (`source_full`). |
| `connectionRatePerSource.requests` | integer | none | required in the object; at least 1 | New connections (UDP: new sessions) per period and source address (`limited`). |
| `connectionRatePerSource.period` | duration | | required; `1ms` to `24h` | |
| `connectionRatePerSource.burst` | integer | `requests` | at least 1 | |
| `allowCIDRs` | []string | any | minItems 1; maxItems 64; CIDRs | Only these sources are accepted. Checked right after accept, before the TLS handshake. |
| `denyCIDRs` | []string | `[]` | maxItems 64; CIDRs | Sources refused right after accept (`denied`); checked before `allowCIDRs`. |
| `sourceRules` | []object | none | maxItems 16; unique names | [Rules on the country and network](#rules-on-the-country-and-network) of the client. |
| `idleTimeout` | duration | `10m` | `1s` to `24h` | A TCP or TLS connection with no byte in either direction for this long is closed (`idle`). An MQTT session gets at least 1.5 × its Keep Alive. On a [full listener](../operations/limits.md#full-listeners), a connection may make room for a new one after half of this time, at most 90 seconds, and after 10 seconds when the listener stays full. |
| `writeStallTimeout` | duration | `30s` | `1s` to `10m` | A connection whose queued bytes make no write progress for this long is closed (`stalled`). An HTTP response the client takes nothing of ends after the same time, and [earlier when memory is short](../operations/limits.md#memory). |
| `maxSilentConnectionsPerSource` | integer | `16` | 1 to 1 000 000 | A source (IPv4 address or IPv6 /64) keeps at most this many silent connections (no byte in either direction yet) per listener and proxy pod. A new connection beyond it closes the source's oldest silent connection once that one has been silent for 2 seconds (`evicted`). Raise it when many clients reach the Gateway from one address, for example behind a NAT or a load balancer that does not keep the client address. |
| `maxMemoryPercentPerSource` | integer | `25` | 1 to 100 | Percent of the pod's [memory budget](../operations/limits.md#memory) that one client (IPv4 address or IPv6 /64) of an HTTP or HTTPS listener may hold: connections, bodies, HTTP/2 and HTTP/3 streams, responses it has not read, and WebSocket messages. A request that needs more gets 503, and a new connection is closed. 100 sets no limit. |
| `socketBufferBytes` | integer | `32768` | 4096 to 4 194 304 | `SO_SNDBUF` and `SO_RCVBUF` the proxy asks for on the listener's accepted client sockets and on the upstream sockets of TCP and TLS routes, and `SO_RCVBUF` on those of UDP sessions. Connections to HTTP backends serve all listeners and have the value of the chart. The kernel doubles the value (the default gives 64 KiB per buffer). Kernel buffers are bounded, not reserved from the pod memory budget. |

`allowCIDRs`, `denyCIDRs` and `connectionRatePerSource` also apply to UDP listeners (per new session). A change to
`allowCIDRs`, `denyCIDRs` or `sourceRules` also closes open connections whose source is refused now (see
[Policy freshness](../policy-freshness.md)).

### Rules on the country and network

`sourceRules` decide by the country and the network (autonomous system) of the client, before the TLS handshake and for
every protocol: TCP, TLS, MQTT, UDP, HTTP and HTTPS. They need the [address databases](../../guides/geo.md#databases) of the
chart; without one the policy says so in its status, and every client is unknown.

```yaml
limits:
  sourceRules:
    - {name: only-our-markets, notCountries: [UA, PL, ZZ], action: Block}
    - {name: hosting, asns: [64496, 64500], action: Log}
```

| Field | Constraints | Matches |
|---|---|---|
| `name` | required; DNS label | |
| `countries` or `notCountries` | up to 250 two-letter ISO 3166-1 codes in upper case | clients in one, or in none, of these countries; `ZZ` is an address without a known country |
| `asns` or `notAsns` | up to 500 numbers | clients in one, or in none, of these autonomous systems; 0 is an unknown one |
| `action` | required; `Log` or `Block` | |

- A rule matches when all its conditions do, and every rule that matches acts. The CIDR lists come first.
- `Block` counts as `denied` and writes an `l4_refused` audit event with the `rule`, `country` and `asn`. `Log` lets the
  client in and writes `l4_source_rule`. Start with `Log`.
- With `http.clientAddress.proxyProtocol` the address of the PROXY header counts. Otherwise the peer does: behind a load
  balancer that hides the client address, use the [rules of a policy](../../guides/geo.md) for HTTP.
- A new version of a database applies to new connections.

## spec.udp

| Field | Type | Chart default | Constraints | Description |
|---|---|---|---|---|
| `maxSessions` | integer | `10000` | 1 to 1 000 000 | Sessions per listener. When the listener is full, an unconfirmed session, else a confirmed one that has been idle for a while, is closed for a new one; without one, the new session is refused (`listener_full`). See [Full listeners](../operations/limits.md#full-listeners). |
| `maxSessionsPerSource` | integer | `64` | 1 to 1 000 000, at most `maxSessions` | Sessions per source address. |
| `idleTimeout` | duration | `30s` | `1s` to `1h` | A session without a datagram for this long ends. On a [full listener](../operations/limits.md#full-listeners), a confirmed session may make room for a new one after half of this time, at most 30 seconds, and after 2 seconds when the listener stays full. |
| `maxDatagramBytes` | integer | `8192` | 1 to 65 507 | Larger datagrams are dropped. |
| `maxUnconfirmedSessions` | integer | `0` in the chart: a quarter of `maxSessions`, at least 1 | 1 to 1 000 000, at most `maxSessions` | Unconfirmed sessions per listener and proxy pod. A session is confirmed once the client sends a datagram after the backend's first reply. When the cap is full, a new session closes the oldest unconfirmed one (`evicted`), first of a source that holds more than 16 of them; while the cap is full, no confirmed session is closed for a new one. |
| `replyRatio` | integer | `3` | 1 to 100 | Bytes sent to a client are at most `replyRatio` times the bytes received from it, plus `replyAllowanceBytes`. Before the session is confirmed, the cap is the smaller of 3 and `replyRatio` times the bytes received, with no allowance. |
| `replyAllowanceBytes` | integer | `4096` | 0 to 1 048 576 | Extra bytes a confirmed session may receive beyond `replyRatio`. |

## spec.http

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `timeouts.requestHeader` | duration | `10s` | `1ms` to `24h` | From the first byte of a request to the end of its header fields. |
| `timeouts.bodyIdle` | duration | `30s` | `1ms` to `24h` | The longest pause while a request body is read. |
| `timeouts.keepAlive` | duration | `1m` | `1ms` to `24h` | A connection without a request in progress is closed after this long. |
| `timeouts.request` | duration | `0s` | `0s` to `24h` | The whole request, for rules without `timeouts.request`; `0s` is no limit. Set one when clients on the internet may send bodies, see [below](#a-limit-for-the-whole-request). |
| `timeouts.backendRequest` | duration | `0s` | at most `request`, unless that is `0s` | One request to a backend, for rules without `timeouts.backendRequest`; `0s` is no limit. |
| `http2.maxConcurrentStreams` | integer | `100` | 1 to 1000 | Open streams per connection. |
| `http2.streamWindowBytes` | integer | `65535` | 65 535 to 16 777 216 | Receive window of one stream. |
| `http2.connectionWindowBytes` | integer | `1048576` | 65 535 to 16 777 216 | Receive window of one connection. |
| `http2.maxFrameBytes` | integer | `16384` | 16 384 to 1 048 576 | Largest frame accepted. |
| `http2.maxPendingResets` | integer | `20` | 1 to 1000 | Streams a client may reset before the proxy has finished with them; beyond that the connection is closed. |
| `headers.maxCount` | integer | `100` | 1 to 1000 | Header fields. |
| `headers.maxBytes` | integer | `32768` | 1024 to 1 048 576 | Bytes of all header fields. |
| `headers.maxRequestLineBytes` | integer | `8192` | 256 to 65 536 | Bytes of the request line, or of the HTTP/2 path. |
| `relaxations` | []string | `[]` | `ChunkExtensions`, `FoldedHeaders`, `RepeatedContentLength` | Strict HTTP/1.1 parsing rules given up for old clients. The request to the backend is always written anew without the relaxed form. A list on one listener replaces the list of the Gateway. The message of the policy lists what is relaxed. |
| `webSocketOverHttp2` | boolean | `false` | | Offers WebSocket over HTTP/2 (RFC 8441) to clients. |

## spec.http.cache

Memory of each proxy for responses. Without it, the `cache` of a [`FastWafRoutePolicy`](routepolicy.md) has no effect.

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | `true` | | `false` on a listener undoes the cache of the Gateway. |
| `maxBytes` | integer | `67108864` | 1 to 1 073 741 824 | Memory for responses. |
| `maxEntryBytes` | integer | `1048576` | at most `maxBytes` | The largest response that is stored. |
| `maxTTL` | duration | `24h` | `1s` to `720h`, whole seconds | No response is served from the cache for longer. |

The memory is taken from the budget of the proxy, which is 70 % of its memory limit. The caches of all listeners of a
Gateway may use half of that budget together. A cache that does not fit is left out, and the message of the policy
gives the numbers; its other fields apply. A change of the listener, its routes or any WAF policy of the Gateway empties
the cache.

## spec.http.http3

`HTTPS` listeners only; on others these fields have no effect. See [HTTP/3](../http.md#http3).

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | `true` | | `false` on a listener undoes the setting of the Gateway. |
| `maxConnections` | integer | `1000` | 1 to 100 000 | Open HTTP/3 connections of the port per proxy; `limits.maxConnections` applies as well. Each one reserves about 900 KiB of the memory budget. |
| `maxConcurrentStreams` | integer | `100` | 1 to 1000 | Open requests per connection. |
| `advertisedPort` | integer | the port of the listener | 1 to 65 535 | The port in `Alt-Svc`, when clients reach the listener through another one. |
| `advertisedFor` | duration | `24h` | `0s` to `8760h`, whole seconds | How long clients may remember the offer. With `0s` no `Alt-Svc` is sent. |

When a `UDP` listener of the Gateway has the port, it keeps it: the HTTPS listener is served without HTTP/3, and the
message of the policy names the UDP listener. On a port with several HTTPS listeners, `maxConnections` is the highest
and `maxConcurrentStreams` the lowest value of those with HTTP/3.

## spec.http.clientAddress

Without `trustedProxies`, the client address is the peer of the connection and no header is believed.

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `trustedProxies` | []string | `[]` | maxItems 64; CIDRs with a prefix longer than 0 | Peers whose PROXY protocol header and header fields are believed. |
| `proxyProtocol` | boolean | `false` | needs `trustedProxies` | Every connection starts with a PROXY protocol header (version 1 or 2). Only peers in `trustedProxies` may connect. |
| `header` | string | none | `None`, `XForwardedFor`, `Forwarded`, `XRealIp`, `Custom`; needs `trustedProxies` | Request header with the client address. `None` on a listener undoes the setting of the Gateway. |
| `customHeader` | string | | required with `Custom`, not allowed otherwise | Header name. |
| `trustedHops` | integer | `0` | 0 to 16; needs `header` | Hops trusted by position, counting the peer as the first. |

## A limit for the whole request

`timeouts.bodyIdle` ends a request whose body has stopped, not one whose body arrives very slowly. By default nothing
limits how long the whole request may take, because only you know your longest upload, download or stream. Set
`timeouts.request` to a little more than that, for example `5m`, and give the few rules that need longer, such as those for
WebSocket, server-sent events, gRPC streams or large files, their own `timeouts.request` in the `HTTPRoute`. Until then the
number of connections of a client is what limits such requests: `maxConnectionsPerSource`, and `maxConnections` for all.

## Several listeners on one port

HTTP listeners with different hostnames may share a port, and so may HTTPS and TLS listeners. The proxy checks the CIDR lists of the listener the SNI
or `Host` selects (a request from another address gets 403), but the connection caps, the per-source rate and the TLS handshake slots of the port are those of its first
listener, because they apply before the client hello or request is read. The same holds for `socketBufferBytes`: the accepted
socket gets the value of the port's first listener. The PROXY protocol setting of the first HTTP or HTTPS listener
applies to all of them, and so do the request head limits of the first HTTP listener. The first listener is the one with
the lowest identifier, not the first in the Gateway. A policy on another listener of such a port is accepted, and its
`Accepted` message names the listener whose caps apply first.

## status

| Reason | Status | Meaning |
|---|---|---|
| `Accepted` | True | the settings apply to at least one listener; the message names them, any target they do not apply to, and the HTTP parsing rules that are relaxed |
| `Invalid` | False | the combined limits or HTTP settings are not valid, or one is above the platform maximum; the message says which |
| `Conflicted` | False | an older policy already sets the limits at the same level |
| `TargetNotFound` | False | no target is a programmed listener of a FastWAF Gateway in this namespace |

## Example

Tighter caps for an internet-facing MQTT listener, and smaller UDP sessions for every UDP listener of the Gateway:

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafListenerPolicy
metadata:
  name: edge-defaults
  namespace: iot
spec:
  targetRefs:
    - kind: Gateway
      name: edge
  limits:
    denyCIDRs: ["203.0.113.0/24"]
  udp:
    maxSessionsPerSource: 16
    idleTimeout: 10s
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafListenerPolicy
metadata:
  name: edge-mqtts
  namespace: iot
spec:
  targetRefs:
    - kind: Gateway
      name: edge
      sectionName: mqtts
  limits:
    maxConnections: 50000
    maxConnectionsPerSource: 20
    connectionRatePerSource:
      requests: 5
      period: 1s
      burst: 10
    idleTimeout: 10m
```

The `mqtts` listener gets the caps of `edge-mqtts` and the deny list of `edge-defaults`.
