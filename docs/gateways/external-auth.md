# Gateway API ExternalAuth

!!! note "Preview"
    The `ExternalAuth` filter is a Gateway API feature; support in gateways varies, and path semantics are not yet
    verified for every implementation. Use the gateway-specific pages where they exist.

!!! warning "Not supported on Envoy Gateway 1.10"
    Envoy Gateway 1.10 does not implement `ExternalAuth`: it sets the route to `Accepted: False`
    (`UnsupportedValue`) and the route answers 500. Worse, an `ExternalAuth` filter with `forwardBody.maxSize`
    above 65535 cannot be decoded by the Envoy Gateway 1.10 controller at all, and that single route stops it from
    reading any HTTPRoute in the cluster until the route is fixed. On Envoy Gateway use the generated
    [ext_proc glue](envoy-gateway.md) instead.

Gateways that implement the `ExternalAuth` HTTP filter can call the FastWAF forward-auth endpoint directly, without
any generated glue. You write the filter yourself:

```yaml
filters:
  - type: ExternalAuth
    externalAuth:
      protocol: HTTP
      backendRef: {name: fastwaf-dataplane, namespace: fastwaf-system, port: 8081}
      http: {path: /v1/check/shop/fastwaf-orders-api}
      forwardBody: {maxSize: 65535}
```

- The path prefix `/v1/check/<namespace>/<policy-glue-name>` selects the policy binding. The controller registers
  a binding for each `FastWafPolicy` target, so the path works without generated objects.
- The original request line comes from the path suffix appended by the gateway (the method of the call and the
  original path and query). A client-sent `X-Forwarded-Uri` is never used for this kind of binding.
- Request-only: no response inspection and no streaming bodies. `responseInspection` and `ddosProtection` have no effect on
  routes that call FastWAF through your own `ExternalAuth` filter, and the policy status cannot show it, because FastWAF
  does not see such a filter as its own.
- Keep `forwardBody.maxSize` at or below **65535**: some implementations store it as a 16-bit number (Envoy Gateway
  1.10 rejects larger values in a way that breaks its HTTPRoute handling, see above). The gateway sends at most
  `maxSize` bytes of a body (Gateway API truncates larger bodies), so FastWAF cannot inspect the rest: keep the
  policy's `maxBodyBytes` below `maxSize`, or use the gateway-specific glue when larger bodies must be
  inspected. With both at the same value, a body that was cut looks like a complete one. Gateways built on Envoy say
  when they cut a body (`x-envoy-auth-partial-body`); FastWAF then treats it as over the limit.
- Without `forwardBody` the gateway sends no body, and FastWAF decides on the request line and headers alone: the
  body is not inspected. Headers the filter does not forward are not inspected either.
- A cross-namespace `backendRef` needs a `ReferenceGrant` in `fastwaf-system`.
- A gateway built on Envoy (HTTP ext_authz) treats any 5xx from the authorization service as an error and applies its
  own fail mode: with fail-open set on the gateway, FastWAF's 503 for a `FailClosed` failure or a missing snapshot
  lets the request pass. Keep the gateway's ext_authz fail-closed unless the policy is `FailOpen`. Other gateways
  return the 503 to the client.
- Let the gateway send its `x-request-id` to the authorization service where it can (Envoy: `allowed_headers`), so
  the audit event carries the gateway's request id.

## Client IP

With `ExternalAuth` the data plane sees what the gateway sends in the forward-auth call. Which headers that includes,
and whether the gateway replaces `X-Forwarded-For`, depends on the gateway; test it. FastWAF reads the client address
from the call as follows ([Client IP](../concepts/client-ip.md)):

- By default, the last `X-Forwarded-For` entry is the gateway's peer and the client headers are not trusted.
- Behind a load balancer or CDN, list its range in `clientIp.trustedProxies` (or `trustedHops`) for the
  `external-auth` kind, and choose the header the proxy always overwrites:

```yaml
dataplane:
  config:
    clientIp:
      gateways:
        external-auth:
          header: xForwardedFor
          trustedProxies: [198.51.100.0/24]
```

On a gateway built on Envoy, configure the gateway's own client IP detection instead (see the Envoy-based gateway
pages), and keep `allowed_headers` so the gateway forwards `X-Forwarded-For`.

## TLS to the data plane

The filter is yours, so TLS to port 8081 is yours too. See
[TLS between the gateway and the data plane](../operations/gateway-tls.md#gateway-api-externalauth).

## Forward-auth contract

| Item | Behaviour |
|---|---|
| Endpoint | `ANY /v1/check/{namespace}/{name}` and `ANY /v1/check/{namespace}/{name}/{*original}` on port 8081 |
| Allow or log | `200`, empty body; with a static `Tag` rule also `X-Fastwaf-Tags` (see below) |
| Block | the policy status and the problem body, returned to the client by the gateway |
| Internal failure | `FailClosed`: 503 problem; `FailOpen`: 200 |
| No snapshot yet | `noSnapshotAction` `gateway` (default) or `failClosed`: 503 problem; `allow`: 200 |
| Unknown path | 404 (a misconfiguration; unmapped requests do not fall back to the baseline here) |
| Body | as received, up to `http.maxBodyBytes` (16 MiB) |

The gateway copies `X-Fastwaf-Tags` from the answer to the backend request only when the filter lists it in
`http.allowedResponseHeaders`. FastWAF cannot remove headers of the client on this path. Let the gateway remove
`X-Fastwaf-Tags` and the [headers that only a proxy may send](../concepts/request-id.md#headers-fastwaf-adds-and-removes),
such as `X-Original-URL`, `X-Rewrite-URL`, `X-Host` and `X-Script-Name`, from client requests, also in their spellings with
`_` (`X_Fastwaf_Tags`, `X_Original_URL`), or do not let the backend trust them.
