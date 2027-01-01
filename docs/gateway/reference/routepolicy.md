# FastWafRoutePolicy reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1beta1` |
| Kind | `FastWafRoutePolicy` (plural `fastwafroutepolicies`, short name `fwrp`) |
| Scope | Namespaced |
| Categories | `fastwaf` |
| `kubectl get` columns | Accepted, Reason, Age |

`FastWafRoutePolicy` adds to the rules of an `HTTPRoute` or `GRPCRoute` what the Gateway API has no field for:
authentication, session affinity, compression, caching and limits for WebSocket messages. The WAF policy of a route is a separate object,
[`FastWafPolicy`](../../reference/fastwafpolicy.md), and applies as well.

## Targets

`targetRefs` lists 1 to 16 routes in the namespace of the policy. `sectionName` is the name of one rule.

- For each of `webSocket`, `compression`, `cache`, `sessionAffinity` and `authentication`, the policy of the rule counts,
  then the policy of the whole route. A policy of a rule can replace the authentication of the route, not remove it.
- Of two policies with the same target, the older counts and the other reports `Conflicted`. When the other one asks for
  authentication and the rule has none, the rule answers 500.
- A `GRPCRoute` supports only `authentication.jwt`.

A rule whose policy cannot be applied answers 500. It is never served without the authentication the policy asks for.

### Authentication for one path only

A policy with `sectionName` protects the requests that its rule matches, and no others. The proxy matches a path as the
Gateway API describes. It decodes `%XX`, removes dot segments and merges slashes first, and then compares exactly:

| Path of the request, with a rule for `/admin` and one for `/` | Rule |
|---|---|
| `/admin`, `/admin/users`, `//admin`, `/%61dmin`, `/shop/../admin` | `/admin` |
| `/Admin`, `/ADMIN/users`, `/admin;v=1`, `/admin.`, `/administrator` | `/` |

Some servers ignore letter case or what follows a `;`, and serve the second line like the first. The same goes for a rule
that matches a `method`: `delete` is not `DELETE`. So when the rule beside it leads to the same backend:

- Put the authentication on the whole route, with a policy without `sectionName`. This is the safe choice, because every
  spelling then needs it. A policy of a rule can replace that authentication, not remove it.
- If some paths have to stay open, put them in an `HTTPRoute` of their own that names exactly those paths, and
  protect the route with `/`. What nobody thought of then falls on the protected side.
- Let the backend check for itself who may use its administration.

## spec

| Field | Default | Description |
|---|---|---|
| `targetRefs[].kind`, `.name`, `.sectionName` | | `HTTPRoute` or `GRPCRoute`, its name, and optionally a rule |
| `webSocket.maxMessageBytes` | 1048576 | largest message, 125 to 16777216 |
| `webSocket.maxFrameBytes` | `maxMessageBytes` | largest frame |
| `compression.encodings` | `[br, gzip]` | the preferred one first |
| `compression.types` | text types, JSON, JavaScript, XML, SVG | media types, `text/*` for all of a kind |
| `compression.minBytes` | 1024 | smaller responses are sent as they are |
| `compression.sensitive` | false | also compresses responses that are private or set a cookie; their size can then tell about their content |
| `cache.keyHeaders` | | request headers whose values are part of the key |
| `cache.ignoreHeaders` | | request headers that never change the response |
| `authentication.jwt` | | see [below](#json-web-tokens) |
| `authentication.oidc` | | see [below](#login-with-openid-connect) |
| `authentication.basic` | | see [below](#user-name-and-password) |
| `authentication.external` | | see [below](#authentication-by-your-own-service) |
| `sessionAffinity` | | see [below](#session-affinity) |

`authentication` has one of the four.

`cache` needs a listener with a cache: `spec.http.cache` of a
[`FastWafListenerPolicy`](listenerpolicy.md#spechttpcache). Requests are authenticated and inspected before the cache is
asked. A response to a request with an `Authorization` header, a cookie or a verified token is kept only when its
`Cache-Control` allows that for every client.

## JSON Web Tokens

A request needs a token of one of the `issuers`; others get 401. With `optional: true` a request without a token
passes, and a token that is not valid is still refused.

| Field | Default | Description |
|---|---|---|
| `issuers[].issuer` | | exact value of `iss` |
| `issuers[].audiences` | | `aud` must have one of them |
| `issuers[].algorithms` | `[RS256, ES256]` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA` |
| `issuers[].jwks.inline` or `.url` | | the key set, or its `https` address |
| `issuers[].jwks.caCertificates` | public CAs | PEM certificates to trust for `url` |
| `issuers[].clockSkew` | `30s` | `0s` to `5m`, whole seconds |
| `tokenSources[].type`, `.name` | `Bearer` | `Bearer`, `Header` or `Cookie`, the last two with a name |
| `claimHeaders[].claim`, `.header` | | a claim for the backend; the client cannot set the header itself |
| `forwardToken` | false | whether the backend gets the token that was verified; tokens in the other `tokenSources` are removed |

## Login with OpenID Connect

A browser without a session is sent to the provider and comes back with one. The session is in an encrypted cookie that
browsers accept only over HTTPS, so the route must be on an `HTTPS` listener.

| Field | Default | Description |
|---|---|---|
| `issuer` | | issuer of the provider |
| `endpoints.authorization`, `.token`, `.jwks`, `.endSession` | discovered | endpoints of the provider |
| `caCertificates` | public CAs | PEM certificates to trust for the provider |
| `clientId` | | client id |
| `secretRef.name` | | Secret in the namespace of the policy, see below |
| `scopes` | | scopes besides `openid` |
| `algorithms` | `[RS256, ES256]` | algorithms of the ID token |
| `cookieName` | `fastwaf-session` | |
| `callbackPath`, `logoutPath` | `/oauth2/callback`, `/oauth2/logout` | |
| `afterLogoutUrl` | | where the browser goes after the logout |
| `sessionDuration` | `8h` | the time until the next login, `1m` to `720h`, whole seconds |
| `claimHeaders`, `forwardAccessToken` | | as for tokens; the access token goes in `Authorization` |

Register `https://<host><callbackPath>` at the provider. A rule of the route with the same login must match `GET` of both
paths without header or query conditions. A policy for the whole route with a rule for `/` always does.

The Secret has the type `fastwaf.franshub.io/oidc`, and its namespace must be in `gateway.namespaces`:

```sh
head -c 32 /dev/urandom > cookie-key
kubectl -n shop create secret generic shop-login --type=fastwaf.franshub.io/oidc \
  --from-file=client-secret=./client-secret --from-file=cookie-key=./cookie-key
```

Rules with the same `issuer`, `clientId` and Secret accept each other's sessions. Each of them accepts a session only for
its own `sessionDuration` since the login.

No backend gets the cookies of a login. The proxy also removes them from requests to the other rules, with or without
authentication, of every HTTP and HTTPS listener of the Gateway that serves the hostname.

The session is in the cookie alone, and the proxy keeps no list of them. A logout removes the cookie from the browser and
ends the session at the provider; a copy of the cookie works until the access token has to be renewed and the provider
refuses that, at the longest for `sessionDuration`. For sensitive applications choose a short one.

To change the cookie key without ending the sessions, keep the old one as `cookie-key-previous` for as long as
`sessionDuration`.

## User name and password

`authentication.basic` asks for a user name and a password and answers 401 without them. The password is in every
request, so use it on `HTTPS` listeners only.

| Field | Default | Description |
|---|---|---|
| `secretRef.name` | | Secret in the namespace of the policy, see below |
| `realm` | `Restricted` | shown by browsers |
| `userHeader` | | header the backend gets the user name in; the client cannot set it itself |
| `forwardCredentials` | false | whether the backend gets the `Authorization` header |

The Secret has the type `fastwaf.franshub.io/basic-auth`, at most 32 KiB, and its namespace must be in
`gateway.namespaces`. Its key `auth` has up to 1000 lines as `htpasswd` writes them. Use bcrypt with a cost of up to 14;
MD5 (`$apr1$`, `$1$`) is accepted for existing files, other formats are not:

```sh
htpasswd -B -c auth jane
kubectl -n shop create secret generic shop-users --type=fastwaf.franshub.io/basic-auth --from-file=auth=./auth
```

Checking a password takes time on purpose. When too many wait for that, the proxy answers 503 with `Retry-After`. To
limit how often a client may fail, use [login protection](../../guides/login-protection.md) or a rate limit. Every route with
`basic` that the internet can reach should have a rate limit for each client address: without it, one client that keeps
sending wrong passwords can make others wait for their first login, or get the 503. Users whose password was checked
recently are not affected.

## Authentication by your own service

`authentication.external` asks a Service about every request, as `auth_request` of nginx and forward-auth of Traefik do.
It works with oauth2-proxy, Authelia, Authentik and similar services.

| Field | Default | Description |
|---|---|---|
| `backendRef.name`, `.namespace`, `.port` | | the Service; in another namespace it needs a `ReferenceGrant` from `HTTPRoute` |
| `path` | `/` | path of the question |
| `requestHeaders` | | request headers the service gets besides those below |
| `responseHeaders` | | headers of its answer for the backend; the client cannot set them itself |
| `signInUrl` | | where a browser goes after a 401: a path of the same host, or a URL |
| `returnParameter` | `rd` | parameter of `signInUrl` with the address the browser wanted |
| `timeout` | `5s` | `1s` to `1m`, whole seconds |

The question is a `GET` without the body of the request. It has the headers `Authorization`, `Cookie`, `Accept`,
`User-Agent` and `X-Requested-With` of the request, and `X-Forwarded-For`, `-Proto`, `-Host`, `-Uri` and `-Method`,
`X-Original-URL`, `X-Original-Method` and `X-Auth-Request-Redirect`.

| Answer | What happens |
|---|---|
| 2xx | the request goes to the backend; cookies the service sets go to the browser |
| 401, with `signInUrl`, for a `GET` or `HEAD` that is not a WebSocket | the browser is sent to `signInUrl` |
| other 3xx and 4xx | the client gets that answer |
| anything else, or none in time | 503 |

The WAF inspects a request before the service is asked. A Service with a `BackendTLSPolicy` is asked over TLS.

When `signInUrl` is a path of the same host, serve it from another `HTTPRoute` that has no authentication. In the same
route it would ask for a login itself:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: oauth2-proxy
  namespace: shop
spec:
  parentRefs:
    - name: public
  hostnames: [shop.example.com]
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /oauth2
      backendRefs:
        - name: oauth2-proxy
          port: 4180
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRoutePolicy
metadata:
  name: shop-login
  namespace: shop
spec:
  targetRefs:
    - kind: HTTPRoute
      name: shop
  authentication:
    external:
      backendRef:
        name: oauth2-proxy
        port: 4180
      path: /oauth2/auth
      responseHeaders: [X-Auth-Request-User, X-Auth-Request-Email]
      signInUrl: /oauth2/start
```

## Session affinity

`sessionAffinity` keeps the requests of a client on one endpoint of the backend with a cookie. The backend does not see
the cookie. Its value names the endpoint in a form that is not meant for reading, but do not rely on it to hide how many
endpoints there are.

| Field | Default | Description |
|---|---|---|
| `cookieName` | `fastwaf-affinity-` and a suffix | rules of a route with the same backends share the default name |
| `maxAgeSeconds` | until the browser closes | 1 to 34560000 |
| `sameSite` | `Lax` | `Lax`, `Strict` or `None`; `None` needs HTTPS |

- When the endpoint is gone, not ready or cannot be reached, another one takes over and the client gets a new cookie.
  Keep state that must not be lost outside the pods.
- With several backends the session stays in the backend that got the first request, also when the weights change. A
  backend with the weight 0 gets no sessions.
- The proxies connect to the ready pods of the Service directly instead of its cluster address, to at most 1000 of them.

## Network access of the proxies

The proxies fetch key sets and talk to the provider themselves. They connect only to public addresses and to the ranges
in the chart value `gateway.tenancy.identityProviderCIDRs`, always over TLS. The NetworkPolicy of the Gateway opens the
ports in the URLs, and 443 for discovered endpoints. When a provider has endpoints on other ports, name them in
`endpoints`.

While keys cannot be fetched and none are known yet, requests with a token get 503.

## status

`status.ancestors[]` has one entry per Gateway whose routes the policy targets, with the conditions `Accepted` and
`ResolvedRefs`; see [Conditions and reasons](conditions.md). The route has `fastwaf.franshub.io/PolicyAttached`.

## Example

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRoutePolicy
metadata:
  name: shop-api
  namespace: shop
spec:
  targetRefs:
    - kind: HTTPRoute
      name: shop
      sectionName: api
  compression: {}
  authentication:
    jwt:
      issuers:
        - issuer: https://id.example.com
          audiences: [shop]
          jwks:
            url: https://id.example.com/keys
      claimHeaders:
        - claim: sub
          header: X-User
```
