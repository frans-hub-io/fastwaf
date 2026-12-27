# Access to own data

Many API leaks need no attack payload: a signed-in user changes the number in `/invoices/1001` and reads the invoice of
somebody else. `accessControl` compares what a request asks for with the token of the caller, before the request reaches
the application.

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    callerIdentity:
      jwt:
        issuers:
          - issuer: https://id.example.com
            audiences: [orders]
            jwks:
              inline: |
                {"keys": [{"kty": "EC", "crv": "P-256", "kid": "2026-1",
                  "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                  "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}
    accessControl:
      rules:
        - name: own-account
          path: /api/users/{userId}/*
          require:
            - {claim: sub, path: userId}
          unless:
            - {claim: /realm_access/roles, values: [support]}
        - name: change-orders
          path: /api/orders/*
          methods: [POST, PUT, PATCH, DELETE]
          require:
            - {claim: scope, values: ["orders:write"]}
        - name: own-tenant
          path: /api/orders
          methods: [POST]
          require:
            - {claim: tenant, field: /order/tenantId, optional: true}
      enumeration:
        paths: ["/api/orders/{orderId}", "/api/invoices/{invoiceId}"]
        objects: 100
        period: 10m
        action: Block
```

## Who the caller is

`callerIdentity.jwt` says how FastWAF verifies the token, which stands in `header` (default `authorization`). Each entry
of `issuers` has:

- `issuer`: the exact claim `iss`. It chooses the entry, so the keys of one issuer never vouch for users of another;
- `audiences`: the claim `aud` must have one of them, so that a token for another application is not accepted here;
- `jwks`: the public keys, either `inline` or by `url`.

```yaml
issuers:
  - issuer: https://id.example.com
    audiences: [orders]
    jwks:
      url: https://id.example.com/.well-known/jwks.json
      refreshInterval: 10m
```

The controller reads the address every `refreshInterval` (default 5 minutes) with the same settings as
[remote specification sources](../concepts/remote-sources.md), and keeps the last good set when the address does not
answer. An address inside your network must be in the controller's `sources.remote.allowedCIDRs`; `caCertificates`
names its CA. Credentials for the address (`secretRef`) need FastWAF Enterprise. Supported keys are RSA (2048 bits and
more), P-256, P-384 and Ed25519. Encryption keys in the set are left out. A set with a private key is refused.

`FastWafRoutePolicy` describes [issuers](../gateway/reference/routepolicy.md) in the same form.

A request that a rule applies to and that has no valid token is answered with 401 and `WWW-Authenticate: Bearer`, so a
client can renew an expired token. Requests that no rule applies to need no token.

## Rules

Every rule for the path and method of a request applies, and each must be satisfied.

| Field | Meaning |
|---|---|
| `path` | the path without the query; `{name}` stands for one segment, `/*` at the end for the path itself and all below it. Letter case and a slash at the end make no difference |
| `methods` | default: all but `OPTIONS`. Leave it out unless a rule is about particular methods |
| `require` | conditions on the token; all must hold |
| `unless` | callers the rule does not restrict; one condition is enough |
| `action` | `Block` (default, 403) or `Log` |

A condition names a `claim`, or gives a JSON pointer such as `/realm_access/roles`, and what it must be equal to:

| Field | The claim must be equal to |
|---|---|
| `values` | one of these values; the claims `scope` and `scp` are read as lists with spaces |
| `path` | the segment `{name}` of the path |
| `field` | the field of the query or the body: a JSON pointer, or `/` and a form name. It is read whatever the `Content-Type` says |
| `header` | the header |

A claim with a list needs one item that is equal. Values are compared exactly, letter case included. When a field is there
several times, each value must be equal. A request without the field or header is refused unless `optional` is `true`, and a
body that FastWAF cannot read is refused, as is one with an object or list of objects as the value. A form can name a nested
field as `order[tenantId]`, `order.tenantId` or `order/tenantId`.

A Gateway owner who sets rules in `overrides` sets `callerIdentity` there too: see [Merging](../concepts/merging.md).

## Asking for many objects

`enumeration` limits how many different objects one caller asks for in a `period` (default 10 minutes). An object is what
the `{name}` segments of a path hold. The caller is the subject of a valid token, else the client address. An object that
the caller already had in the period stays reachable; one more gives the `action`: `Log`, `Tag`, `Score`, or `Block`, which
answers 429 with `Retry-After`. It works without rules and without `callerIdentity`.

Every pod counts on its own.

## What it does not know

FastWAF knows the token and the request, not the data of the application. When the identifier in the path does not occur in
the token, such as an order number, a rule cannot tell whose order it is: use `enumeration`, and let the application check
the owner.

Start with `action: Log`, look at the findings `access-control.<name>` in the [audit log](../reference/audit-log.md) or
with [`fastwaf watch`](../operations/watch.md), then change to `Block`. A static `Allow` rule does not switch access rules
off.
