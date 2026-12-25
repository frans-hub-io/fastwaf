# Rate limits per user or API key (Enterprise)

A limit can count per user of a signed token (`key: jwtClaim`) or per API key (`key: apiKey`) instead of per client
address. The license feature is `ratelimit.identityKeys`.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    rateLimits:
      - name: per-user
        key: jwtClaim
        requests: 100
        period: 1m
        identity:
          jwt:
            claim: sub
            issuers: ["https://id.example.com"]
            audiences: [orders]
            jwks:
              inline: |
                {"keys": [{"kty": "EC", "crv": "P-256", "kid": "2026-1",
                  "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                  "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}
      - name: per-key
        key: apiKey
        requests: 1000
        period: 1m
        identity:
          apiKey: {header: X-Api-Key}
          fallbackKey: clientIP
```

## Tokens

FastWAF verifies the signature, the validity period and, when they are set, the issuer and the audience before it uses
the claim. A request without a valid token counts under `fallbackKey`: `clientIP` (default), `route` or
`clientIPAndRoute`. FastWAF does not reject the request because of its token; your application still does that.

Set `audiences` when your identity provider issues tokens for several applications with the same keys. Without it, a token
for another application also counts towards the limit of its user, even when the application or a `FastWafRoutePolicy`
refuses the request.

Give the public keys in one of two forms:

- `jwks.inline`: the key set as JSON;
- `jwks.url`: the address of your identity provider's key set. The controller reads it every `refreshInterval`
  (default 5 minutes) with the same settings as [remote specification sources](../concepts/remote-sources.md), and keeps
  the last good set when the address does not answer.

```yaml
jwks:
  url: {url: https://id.example.com/.well-known/jwks.json}
  refreshInterval: 10m
```

Supported keys are RSA (2048 bits and more), P-256, P-384 and Ed25519. Encryption keys in the set are left out. A set
with a private key is refused.

## API keys

`apiKey` names a `header` or a `query` parameter. FastWAF does not know which keys are valid, so keep a limit per
client address next to it. Counters use a hash of the key, never the key itself.
