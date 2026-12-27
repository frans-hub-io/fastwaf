# Client IP

FastWAF resolves one client address for every request. It is used by:

- rate limits keyed on `ClientIP` or `ClientIPAndRoute`;
- static rules that match a CIDR, and rules that target `client.ip`;
- the audit log (`request.clientIp`) and the decision stream.

All of them read the same resolved address. If it is wrong, a rate limit counts every user as one client, an allow
rule for a CIDR matches the wrong people, and the audit log names the wrong address. A client can also pick the
address itself when FastWAF believes a header that the client wrote.

## Default

By default FastWAF uses the **gateway's peer**: the address of the connection that the gateway accepted (after the
gateway's own client IP detection, if you configured one). Client-sent headers (`X-Forwarded-For`, `Forwarded`,
`X-Real-Ip`, `CF-Connecting-IP`, `True-Client-IP`) are never trusted unless you name the proxies that write them.

Behind a cloud load balancer or a CDN the peer is the load balancer, not the user. Then you must tell FastWAF, or the
gateway, which hops to trust.

## Where to configure it

Configure it in one place:

1. **The gateway's own client IP detection.** Preferred for Envoy-based gateways (Envoy Gateway, kgateway, Istio).
   The gateway puts the real address into the connection address it reports to FastWAF. FastWAF then sees the source
   `gateway` or `peer` and needs no `clientIp` settings. See the "Client IP" section of each
   [gateway page](../gateways/index.md).
2. **FastWAF's `clientIp` settings**, in the `FastWafInstallation` object or the Helm values. Use them when the gateway cannot do it (Traefik)
   or when you want one setting for all gateways.

Do not trust hops by count in both. If the gateway already removed one hop and FastWAF removes another, the address is
two hops too far left, and a client can choose it.

## Algorithm

1. **The gateway already replaced the address** (ext_proc only). If `X-Forwarded-For` is present and its last entry
   differs from the connection address the gateway reports, the gateway has applied its own trusted-hops or
   custom-header setting. The client is the reported address, the source is `gateway`. Stop.
2. **Trusted hop.** A hop is trusted when it is inside `clientIp.trustedProxies`, or, with `trustedHops` above 0, when
   it is among the last `trustedHops` hops, counting the gateway's peer as hop 1. When both are set, a hop must
   satisfy both.
3. **Chain headers** (`xForwardedFor`, `forwarded`). The chain is every `X-Forwarded-For` entry (all header lines, in
   order, comma-separated), followed by the peer. If the last entry already equals the peer (the gateway appended it),
   it is not added twice. For `forwarded` the chain is the `for=` values of every `Forwarded` element in order (RFC
   7239: quotes, `[v6]:port` and ports are handled; ports are dropped), followed by the peer.
   FastWAF walks the chain **from the right**. It starts at the peer. While the current hop is trusted and there is a
   hop to its left, it moves left. The first untrusted hop is the client.
   An entry that is not an IP address (`unknown`, `_hidden`, garbage) stops the walk: the client is the hop to its
   right, the last trusted one.
4. **Single-value headers** (`xRealIp`, `custom`). The header is believed only when the peer is trusted, and its value
   must be exactly one IP address on one header line. Otherwise it is ignored.
5. **Otherwise** the client is the peer. The source is `proxy-protocol` when `proxyProtocol: true`, else `peer`.

IPv4-mapped IPv6 addresses (`::ffff:198.51.100.7`) are compared as IPv4. When the gateway reports no peer address,
there is no client IP and `request.clientIp` is absent.

With empty `trustedProxies` and `trustedHops: 0` no hop is trusted, the walk ends at the peer, and the client is the
peer whatever the headers say.

## Configuration

The keys live in the data-plane configuration (`dataplane.config.clientIp` in the chart; see
[CLI](../reference/cli.md#data-plane-configuration) and [Helm values](../reference/helm-values.md)). `spec.clientAddress` of the
[`FastWafInstallation`](../reference/configuration-objects.md#fastwafinstallation) replaces them without a restart:
`default` replaces the top-level rule, each `gateways.<kind>` replaces the rule of that kind, and `istioGateways` gives
single Istio Gateways a rule of their own. The other gateways do not tell FastWAF which Gateway a request came through,
so their rules are per kind; configure the client IP detection of the Gateway itself when two Gateways of a kind differ.

| Key | Default | Meaning |
|---|---|---|
| `clientIp.trustedProxies` | `[]` | CIDRs of the proxies in front of the gateway (load balancer, CDN). At most 64. `0.0.0.0/0` and `::/0` are refused |
| `clientIp.trustedHops` | `0` | 0 to 16. Hops trusted by position, counting the gateway's peer as the first. Same meaning as Envoy `xff_num_trusted_hops` and Envoy Gateway `numTrustedHops` |
| `clientIp.header` | `xForwardedFor` | `xForwardedFor`, `forwarded`, `xRealIp` or `custom` |
| `clientIp.customHeader` | empty | with `header: custom`: the header name, lowercase, for example `cf-connecting-ip` or `true-client-ip` |
| `clientIp.proxyProtocol` | `false` | the gateway listener receives PROXY protocol. This only labels the source (`proxy-protocol`); the gateway does the parsing |
| `clientIp.gateways` | `{}` | per gateway kind (`envoy-gateway`, `kgateway`, `istio`, `traefik`, `external-auth`): the same keys without `gateways`, replacing the defaults above for that kind |

Example: Traefik behind one CDN, other gateways with their own detection:

```yaml
dataplane:
  config:
    clientIp:
      trustedProxies: []
      gateways:
        traefik:
          header: custom
          customHeader: cf-connecting-ip
          trustedProxies: [203.0.113.0/24]
        envoy-gateway:
          proxyProtocol: true
```

The same in the `FastWafInstallation`, where the kinds are spelled `envoyGateway`, `kgateway`, `istio`, `traefik` and
`externalAuth`, and the values of `header` are `XForwardedFor`, `Forwarded`, `XRealIP` and `Custom`:

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafInstallation
metadata:
  name: default
spec:
  clientAddress:
    gateways:
      traefik:
        header: Custom
        customHeader: cf-connecting-ip
        trustedProxies: [203.0.113.0/24]
      envoyGateway:
        proxyProtocol: true
```

Two Istio Gateways, one of them behind a CDN:

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafInstallation
metadata:
  name: default
spec:
  clientAddress:
    istioGateways:
      - namespace: infra
        name: public
        rule:
          header: Custom
          customHeader: cf-connecting-ip
          trustedProxies: [203.0.113.0/24]
```

A rule under `istioGateways` applies to requests whose Gateway has a `FastWafPolicy` at any level, and replaces the rule
of the kind completely. A key set under `gateways.<kind>` replaces the default for that kind completely; it is not merged with the top-level
values.

## Source values

`request.clientIpSource` in the [audit log](../reference/audit-log.md) says how the address was found.

| Value | Meaning |
|---|---|
| `peer` | the gateway's peer address; no header was used |
| `proxy-protocol` | the peer address, which the gateway took from PROXY protocol (`clientIp.proxyProtocol: true`) |
| `gateway` | the gateway replaced the address itself (its own trusted-hops or custom-header setting) and FastWAF used it |
| `xff[n]` | from `X-Forwarded-For`, after moving left `n` hops from the peer (`n` is 1 or more) |
| `forwarded[n]` | the same, from the `Forwarded` header |
| `<header name>` | from a single-value header: `x-real-ip`, or the custom header name such as `cf-connecting-ip` |

The metric `fastwaf_client_ip_source_total` uses the value without the index (`xff`, `forwarded`, `header`, `peer`,
`proxy_protocol`, `gateway`).

## Examples

The gateway's peer is a load balancer at `198.51.100.10`, and the real user is `203.0.113.7`. A malicious client
sends `X-Forwarded-For: 203.0.113.250`, an address it made up. The load balancer appends the address of its own peer,
and the gateway appends the load balancer's address, so the chain FastWAF sees is the one in the table.

| Configuration | Request headers at FastWAF | Client IP | Source |
|---|---|---|---|
| default | `X-Forwarded-For: 203.0.113.250, 198.51.100.10` | `198.51.100.10` | `peer` |
| `trustedProxies: [198.51.100.0/24]` | `X-Forwarded-For: 203.0.113.250, 203.0.113.7, 198.51.100.10` | `203.0.113.7` | `xff[1]` |
| `trustedProxies: [198.51.100.0/24]`, the request arrives directly from an untrusted peer `203.0.113.9` | `X-Forwarded-For: 203.0.113.250, 203.0.113.9` | `203.0.113.9` | `peer` |
| `trustedHops: 1` | `X-Forwarded-For: 203.0.113.250, 203.0.113.7, 198.51.100.10` | `203.0.113.7` | `xff[1]` |
| `trustedProxies: [198.51.100.0/24]`, an entry is `unknown` | `X-Forwarded-For: 203.0.113.7, unknown, 198.51.100.10` | `198.51.100.10` | `peer` |
| `header: custom`, `customHeader: cf-connecting-ip`, peer trusted | `cf-connecting-ip: 203.0.113.7` | `203.0.113.7` | `cf-connecting-ip` |
| the same, peer not trusted | `cf-connecting-ip: 203.0.113.250` | the peer | `peer` |

The made-up `203.0.113.250` never becomes the client. In row 2 the walk starts at the trusted peer, moves left once, and
stops at `203.0.113.7`: that address was written by the trusted load balancer, it is not trusted itself, so it is the
client. What the user wrote further left is never looked at. In row 3 the peer is not trusted, so the headers are
ignored altogether.

## Shared-peer warning

A common mistake is a trusted-proxy setting that is missing: the gateway sits behind a load balancer, the peer is a
private address shared by all users, and the requests carry forwarding headers that FastWAF did not use. Every rate
limit then counts all users as one client.

FastWAF counts a request as **shared peer** when all of this holds:

- the resolved source is `peer` or `proxy-protocol`;
- the peer is not a public address (RFC 1918, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `fc00::/7`,
  `fe80::/10`, `::1`);
- the request carries forwarding information that FastWAF did not use: an `X-Forwarded-For` entry other than the
  peer, `Forwarded`, `X-Real-Ip`, `CF-Connecting-IP` or `True-Client-IP`.

Each data-plane pod keeps request and shared-peer counts per binding over a window of about ten minutes and reports
them to the controller about every 15 seconds. The controller sums the reports of the last 60 seconds over the pods.
A binding is **suspect** when it has at least 20 shared-peer requests and they are at least half of its requests.

For each policy that covers a suspect binding the controller:

- adds the warning `clientIp.sharedPeer` to `status.warnings`; the message names the binding and the counts, and
  contains no addresses;
- sets the condition `fastwaf.franshub.io/ClientIP` to `False` with the reason `ProxyHeadersIgnored`, only while the
  binding is suspect ([Conditions](../reference/conditions.md));
- raises the gauge `fastwaf_controller_client_ip_suspect_bindings`.

What to do:

1. Find the proxy in front of the gateway (load balancer, CDN, ingress tier) and its address range.
2. Configure the gateway's client IP detection (see the [gateway pages](../gateways/index.md)), or add the range to
   `clientIp.trustedProxies`.
3. Check `request.clientIpSource` in the audit log: it should now be `gateway`, `xff[n]`, `proxy-protocol` or the
   header name, and the condition clears after the next report window.

What the warning cannot detect: an L4 load balancer that rewrites the source address (SNAT) and adds no headers.
Every request then comes from one address and carries nothing to compare with. For this case use
`externalTrafficPolicy: Local` on the gateway's Service so the original source address reaches the gateway, or
PROXY protocol on the load balancer and the gateway listener. Check the audit log by hand: if most requests show the
same `clientIp` and it is a node or load balancer address, the address is shared.

The warning is a hint, not proof. Traffic that really comes from a private network and carries forwarding headers (for
example an internal service behind its own proxy) counts too.
