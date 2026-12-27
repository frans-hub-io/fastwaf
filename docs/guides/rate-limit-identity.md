# Rate limits per user or API key

A limit can count per user of a signed token (`key: jwtClaim`) or per API key (`key: apiKey`) instead of per client
address.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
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
    rateLimits:
      - name: per-user
        key: jwtClaim
        requests: 100
        period: 1m
        identity: {claim: sub}
      - name: per-key
        key: apiKey
        requests: 1000
        period: 1m
        identity:
          apiKey: {header: X-Api-Key}
          fallbackKey: clientIP
```

## Tokens

The key `jwtClaim` counts per value of a claim (default `sub`) in the token that
[`callerIdentity`](access-control.md#who-the-caller-is) verifies, so the policy needs `callerIdentity`. A nested claim is
a JSON pointer, such as `/org/id`. A request without a valid token counts under `fallbackKey`: `clientIP` (default),
`route` or `clientIPAndRoute`. FastWAF does not reject the request because of its token; your application, a
`FastWafRoutePolicy` or `accessControl` does that.

## API keys

`apiKey` names a `header` or a `query` parameter. FastWAF does not know which keys are valid, so keep a limit per
client address next to it. Counters use a hash of the key, never the key itself.
