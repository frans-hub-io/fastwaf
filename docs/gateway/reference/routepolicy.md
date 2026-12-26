# FastWafRoutePolicy reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1alpha1` |
| Kind | `FastWafRoutePolicy` (plural `fastwafroutepolicies`, short name `fwrp`) |
| Scope | Namespaced |
| Categories | `fastwaf` |
| `kubectl get` columns | Accepted, Reason, Age |

`FastWafRoutePolicy` adds to the rules of an `HTTPRoute` or `GRPCRoute` what the Gateway API has no field for:
authentication, compression, caching and limits for WebSocket messages. The WAF policy of a route is a separate object,
[`FastWafPolicy`](../../reference/fastwafpolicy.md), and applies as well.

## Targets

`targetRefs` lists 1 to 16 routes in the namespace of the policy. `sectionName` is the name of one rule.

- For each of `webSocket`, `compression`, `cache` and `authentication`, the policy of the rule counts, then the policy of
  the whole route. A policy of a rule can replace the authentication of the route, not remove it.
- Of two policies with the same target, the older counts and the other reports `Conflicted`. When the other one asks for
  authentication and the rule has none, the rule answers 500.
- A `GRPCRoute` supports only `authentication.jwt`.

A rule whose policy cannot be applied answers 500. It is never served without the authentication the policy asks for.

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
| `issuers[].clockSkewSeconds` | 30 | 0 to 300 |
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
| `sessionSeconds` | 28800 | 60 to 2592000 |
| `claimHeaders`, `forwardAccessToken` | | as for tokens; the access token goes in `Authorization` |

Register `https://<host><callbackPath>` at the provider. A rule of the route with the same login must match `GET` of both
paths without header or query conditions. A policy for the whole route with a rule for `/` always does.

The Secret has the type `fastwaf.franshub.io/oidc`, and its namespace must be in `gateway.namespaces`:

```sh
head -c 32 /dev/urandom > cookie-key
kubectl -n shop create secret generic shop-login --type=fastwaf.franshub.io/oidc \
  --from-file=client-secret=./client-secret --from-file=cookie-key=./cookie-key
```

To change the cookie key without ending the sessions, keep the old one as `cookie-key-previous` for as long as
`sessionSeconds`.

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
apiVersion: fastwaf.franshub.io/v1alpha1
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
