# HTTP routes

`HTTP` and `HTTPS` listeners serve `HTTPRoute` and `GRPCRoute`. An `HTTPS` listener terminates TLS with the
certificates of its `certificateRefs`; for TLS `Passthrough` use a `TLS` listener, which may share the port.

## Every route has a WAF policy

The WAF policies of the routes travel in the same snapshot as the routes, so a proxy switches both at once and never
serves a route without its policy. When the policies of a Gateway are not available, or do not cover its current
routes yet, the controller publishes nothing for that Gateway: the proxies keep the last snapshot, and the Gateway
reports `Programmed=False` with reason `Pending` and a message that says what is missing. This holds for the whole
Gateway, its other listeners included.

## How a policy takes effect

A `FastWafPolicy` can target a Gateway, one listener of it (`sectionName`), an `HTTPRoute` or `GRPCRoute`, or one
named rule of a route (`sectionName`). The levels merge as described in [Policy merging](../concepts/merging.md).

The controller Deployment compiles the policies and publishes the Gateway; one leader does both. Policies and routes
are switched together, in one snapshot. A proxy therefore applies a new or changed policy at the same moment as the
routes of that snapshot.

The policy status counts the gateway proxies of each Gateway, not the pods of the shared data plane:

- `Programmed=True` when every Ready proxy has applied the policy;
- `Programmed=False` with reason `Pending` while some have not; the message gives the count, for example
  `1/2 gateway proxies`;
- `NoDataPlane` when the Gateway has no Ready proxy;
- `ApplyFailed` when a snapshot could not be published or applied.

With `controller.config.watchNamespaces`, the WAF controller reads only those namespaces. A Gateway with HTTP or HTTPS
listeners outside them is not published.

An installation that only has FastWAF's own Gateways needs no shared data plane: set `dataplane.enabled: false` in the
chart. The controller then writes no configuration for other gateways.

## Attachment

- A route without hostnames takes the hostname of the listener. Otherwise the hostnames are intersected; an empty
  intersection gives `NoMatchingListenerHostname`.
- An `HTTPRoute` and a `GRPCRoute` cannot share a hostname on one listener. The older route keeps it (then the first by
  namespace and name). The other is not served on that listener; when it is served on none, it gets `Accepted=False`
  with reason `Conflicted`.
- `allowedRoutes`, `ReferenceGrant` and the [budgets of a Gateway](security-model.md#budgets-of-one-gateway) apply as
  for the other route kinds. For HTTP routes `maxBackendRefsPerRoute` counts different Service ports, not references.

## What is served

| Part | Served |
|---|---|
| Matches | path `Exact` and `PathPrefix`, method, headers and query parameters `Exact`; gRPC service, method and headers `Exact` |
| Filters | `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestMirror`, and for `HTTPRoute` `RequestRedirect`, `URLRewrite` (host and path) and `CORS` |
| With a [`FastWafRoutePolicy`](reference/routepolicy.md) | authentication, compression, caching, WebSocket limits |
| Timeouts | `request` and `backendRequest` |
| Retry | `retry.attempts`, for failed connections only |
| Backends | Services with weights; `appProtocol` unset or `http` (HTTP/1.1, for gRPC HTTP/2), `kubernetes.io/h2c`, `kubernetes.io/ws`; `https` and `kubernetes.io/wss` only with a `BackendTLSPolicy` |

## What is not served

A rule that uses anything else is not served as if the field were absent. It stays in the route with matches that are
never narrower than written, and answers 500:

| Situation | Answer | Status |
|---|---|---|
| Some rules use an unsupported field or value | those rules answer 500, the others are served | `Accepted=True` and `PartiallyInvalid=True`, reason `UnsupportedValue`; the message starts with `Dropped Rule` and names the rule and the field |
| Every rule does | the route answers 500 | `Accepted=False`, reason `UnsupportedValue`; the listener does not count the route in `attachedRoutes` |
| A rule has both a redirect and a rewrite | 500 | the same, reason `IncompatibleFilters` |
| A backend reference is not valid | 500 for its share of the weight | `ResolvedRefs=False`, for example `BackendNotFound`, `RefNotPermitted`, `InvalidKind` or `UnsupportedProtocol` |
| The backend of a `RequestMirror` filter is not valid | the rule is served, without that copy | `ResolvedRefs=False`, the same reasons |
| A `FastWafRoutePolicy` of the rule cannot be applied | 500 | the route's `fastwaf.franshub.io/PolicyAttached=False`, and the policy's status |
| A rule has no backend with a weight above 0 | 500 | |

Among the unsupported parts are regular expression matches, `ExternalAuth` and `ExtensionRef` filters, `CORS` on a
`GRPCRoute`, filters on a single `backendRef`, `sessionPersistence`, `retry.codes` and `retry.backoff`.

## TLS to backends

A `BackendTLSPolicy` makes the proxy connect to a Service, or to one port of it with `sectionName`, over TLS and check
the certificate against the policy's CA, `hostname` and `subjectAltNames`.

- The CA comes from `ca.crt` of ConfigMaps in the policy's namespace, which must be in `gateway.namespaces`.
  `wellKnownCACertificates` is not supported (`Accepted=False`, reason `Invalid`).
- Of two policies for the same target, the older wins; the other reports `Conflicted`.
- A Service with a policy that cannot be used answers 500. It is never reached in cleartext.

The policy reports its conditions in `status.ancestors[]`, one entry per Gateway whose routes use it.
