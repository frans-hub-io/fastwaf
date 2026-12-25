# Traefik

Tested with Traefik 3.7 and its Gateway API provider. Traefik has no `ext_proc`; FastWAF uses its
`ForwardAuth` middleware.

!!! warning "Costs and limits"
    - ForwardAuth is **request-only**: no response inspection. A policy with `responseInspection` or `ddosProtection` gets
      `Programmed=False` with reason `FieldUnsupported`; its other settings are in force.
    - It is an extra HTTP call with a copy of the body. In measurements it cost about **three times** as much per
      request as `ext_proc` on the other gateways. Size the data plane accordingly.
    - Traefik answers **401** (not 413) when the body is larger than the middleware's `maxBodySize`. The generated
      middleware sets `maxBodySize` to the policy's `maxBodyBytes`.
    - Traefik cannot fail open when the data plane is unreachable (it answers 500), and it returns the 503 of a
      data-plane pod that has no snapshot yet. `failOpen` only applies to budget, overload and internal failures
      in a pod that has its snapshot.
    - No shadow mode: `shadow: true` runs inline in monitor mode.
    - **HTTP/3**: with a body-inspecting policy the middleware forwards the body (`forwardBody: true`), and Traefik
      3.7.20 then answers **500** to every HTTP/3 request without a body (`Request.ContentLength=-1 with nil Body` in
      the Traefik log); HTTP/3 requests with a body, and HTTP/1.1 and HTTP/2, are not affected. Nothing passes
      uninspected, but do not enable `http3` on an entry point that serves FastWAF-protected routes until Traefik
      fixes this.
    - Traefik rewrites `;` in the query string to `&` before routing (unless the entry point sets
      `http.encodeQuerySemicolons: true`). FastWAF inspects the query as rewritten, which is what the backend
      receives, so a value containing `;` is seen as two parameters.

## Prerequisites

- Traefik `Middleware` CRD (`traefik.io/v1alpha1`) and Traefik's Gateway API provider.
- `networkPolicy.gatewaySelectors`: the namespace of Traefik and its pod labels.
- Check that Traefik's `ForwardAuth` may reach `fastwaf-dataplane.fastwaf-system.svc:8081` (NetworkPolicy and service mesh).

## What the controller generates

One `Middleware` named `fastwaf-<policy>` in every namespace that holds a covered route (`ExtensionRef` is
namespace-local, so a Gateway-level policy gets one per route namespace):

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: fastwaf-orders-api
  namespace: shop
spec:
  forwardAuth:
    address: http://fastwaf-dataplane.fastwaf-system.svc:8081/v1/check/shop/fastwaf-orders-api
    trustForwardHeader: false
    authResponseHeaders: [X-Request-Id]
    forwardBody: true          # only when the policy inspects bodies
    maxBodySize: 2097152       # = bodyLimits.maxBodyBytes
```

The path `/v1/check/<namespace>/<name>` is the binding: it names the middleware and therefore the policy. For
routes whose effective policy does not inspect the body, `forwardBody` is omitted, so the costly body copy happens
only where needed. The body is forwarded when signatures are on, when the policy has an OpenAPI document, or when a
virtual patch or CVE rule pack rule reads the body (`body.*` or `multipart.*` targets). Without `forwardBody` the data
plane sees no body, so `bodyLimits` (`maxBodyBytes`, `allowedContentTypes`) and the JSON, XML and multipart limits
are not applied on those routes; the policy status carries the warning `glue.bodyNotForwarded` then. The data plane reads the original request line from Traefik's `X-Forwarded-Method`,
`X-Forwarded-Uri`, `X-Forwarded-Host` and `X-Forwarded-Proto` headers (`trustForwardHeader: false`: Traefik writes them itself).

## Attaching the middleware to routes

By default the **attachment is manual**: you add the filter to the HTTPRoute rules. The policy status reports
`ExtensionRefMissing` for routes that lack it. `fastwaf glue --policy policy.yaml --policy routes.yaml
--gateway-kind traefik` prints the Middleware and, per route, the rules that need the filter
([CLI](../reference/cli.md#fastwaf-glue)).

```yaml
rules:
  - filters:
      - type: ExtensionRef
        extensionRef: {group: traefik.io, kind: Middleware, name: fastwaf-orders-api}
    backendRefs: [{name: orders, port: 8080}]
```

In `patch` mode the controller adds the filter itself (server-side apply on the route's `spec.rules`):

```yaml
controller:
  config:
    traefik:
      routeAttachment: patch
```

`patch` mode needs the extra RBAC the chart renders only for it. GitOps tools may fight over `rules` (an atomic list),
which is why `manual` is the default.

## Client IP

ForwardAuth does not pass the client's address chain to FastWAF. Verified on Traefik 3.7.20 with
`trustForwardHeader: false`:

- `X-Forwarded-For` is replaced by one entry: Traefik's direct peer (after PROXY protocol on the entry point, if used).
  The client's `X-Forwarded-For` chain and `X-Real-Ip` do not reach FastWAF.
- `Forwarded`, `CF-Connecting-IP`, `True-Client-IP` and other headers are passed as the client, or the proxy in front,
  sent them.

So behind a load balancer or CDN FastWAF sees the proxy's address unless you choose one of these
([Client IP](../concepts/client-ip.md)):

1. **PROXY protocol on the entry point**, when the load balancer can send it. Traefik then takes the real address as
   its peer and sends it to FastWAF:

    ```yaml
    entryPoints:
      websecure:
        address: ":8443"
        proxyProtocol:
          trustedIPs: [198.51.100.0/24]
    ```

    Set `clientIp.gateways.traefik.proxyProtocol: true` so the audit log says `proxy-protocol`.

2. **A header that the load balancer or CDN always overwrites**, trusted only from that proxy:

    ```yaml
    dataplane:
      config:
        clientIp:
          gateways:
            traefik:
              header: custom
              customHeader: cf-connecting-ip
              trustedProxies: [203.0.113.0/24]
    ```

    The header is believed only when Traefik's peer is inside `trustedProxies`. A header a client can set on its own
    must not be used.

`forwardedHeaders.trustedIPs` on the entry point does not help FastWAF: it controls what Traefik keeps for the
backend, and the forward-auth call carries only Traefik's peer. Never set `trustForwardHeader: true` on the
middleware: a trusted proxy could then pass a client-chosen `X-Forwarded-Uri`, and FastWAF would inspect a different
request line than the backend receives.

## TLS to the data plane

The controller can write an `https` address and `forwardAuth.tls`; see
[TLS between the gateway and the data plane](../operations/gateway-tls.md#traefik).

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Nothing is inspected | the filter is missing from the route; `ExtensionRefMissing` in the status |
| 401 on large uploads | body above `maxBodySize`; raise `bodyLimits.maxBodyBytes` (and the matching `maxBodySize` follows) |
| 500 from Traefik | data plane unreachable or not Ready; for HTTP/3 GET and HEAD requests see the HTTP/3 limit above |
| Forward-auth calls answer 404 | the path names a middleware the data plane does not know (policy deleted or not yet pushed) |
| `X-Forwarded-*` problems (400) | an entry point that strips or rewrites `X-Forwarded-*`; the data plane counts these as `fastwaf_streams_total{result="bad_request"}` |
