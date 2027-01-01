# Shared rate limits (Enterprise)

By default each data-plane pod counts on its own. With `distributed: true` a limit counts over all pods in a Valkey
(or Redis) server that you run. The license feature is `ratelimit.distributed`.

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    rateLimits:
      - {name: login, key: ClientIP, requests: 20, period: 1m, distributed: true}
```

The same field in [`protocols.ai.llm.tokenBudgets`](ai-traffic.md#token-budgets) counts LLM tokens over all pods. Pods exchange
their numbers in the background, so a budget can be exceeded by what is used within about a second.

## Connect the server

Set the server in the Helm values. Password, CA certificate and key come from Secrets in the release namespace:

```yaml
dataplane:
  distributedRateLimits:
    enabled: true
    url: rediss://valkey.example.com:6379
    username: fastwaf
    passwordSecret: {name: fastwaf-valkey, key: password}
    caSecret: {name: fastwaf-valkey, key: ca.crt}
    keySecret: {name: fastwaf-valkey, key: hash-key}
```

`keySecret` holds at least 32 random bytes. FastWAF stores only hashes of client addresses and identities made with it,
so every pod needs the same value.

With `networkPolicy.enabled`, also allow the connection:

```yaml
networkPolicy:
  valkeyEgress:
    - to: [{ipBlock: {cidr: 198.51.100.20/32}}]
      ports: [{port: 6379, protocol: TCP}]
```

The values apply to the shared data plane and to the proxies of FastWAF's own Gateways, also with
`dataplane.enabled: false`. Without them `distributed: true` counts per pod and the policy status has a warning.

The counter server decides shared limits: whoever can write to it can let requests through or have them refused. Protect it
like the data plane: only the data-plane pods reach it, with TLS and a password of its own.

## When the server does not answer

Each pod waits at most `timeoutMillis` (default 20) and then counts on its own until the server answers again. Requests
are not refused because the server is down. An answer that is too long, or that the limit cannot have, such as a wait longer
than its period and burst, counts as no answer.

After failures a pod reads the password and the CA certificate again, so a rotated Secret needs no restart. Keep the old
password valid on the server for a few minutes, until the new Secret has reached every pod.
