# Traefik

Tested with Traefik 3.7 and its Gateway API provider. Traefik has no `ext_proc`; FastWAF uses its
`ForwardAuth` middleware.

!!! warning "Costs and limits"
    - ForwardAuth is **request-only**: no response inspection.
    - It is an extra HTTP call with a copy of the body. In measurements it cost about **three times** as much per
      request as `ext_proc` on the other gateways. Size the data plane accordingly.
    - Traefik answers **401** (not 413) when the body is larger than the middleware's `maxBodySize`. The generated
      middleware sets `maxBodySize` to the policy's `maxBodyBytes`.
    - Traefik cannot fail open when the data plane is unreachable (it answers 500), and it returns the 503 of a
      data-plane pod that has no snapshot yet. `failOpen` only applies to budget, overload and internal failures
      in a pod that has its snapshot.
    - No shadow mode: `shadow: true` runs inline in monitor mode. Tags (`x-fastwaf-tags`) are not forwarded to the backend in 0.1.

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
only where needed. The data plane reads the original request line from Traefik's `X-Forwarded-Method`,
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

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Nothing is inspected | the filter is missing from the route; `ExtensionRefMissing` in the status |
| 401 on large uploads | body above `maxBodySize`; raise `bodyLimits.maxBodyBytes` (and the matching `maxBodySize` follows) |
| 500 from Traefik | data plane unreachable or not Ready |
| Forward-auth calls answer 404 | the path names a middleware the data plane does not know (policy deleted or not yet pushed) |
| `X-Forwarded-*` problems (400) | an entry point that strips or rewrites `X-Forwarded-*`; the data plane counts these as `fastwaf_streams_total{result="bad_request"}` |
