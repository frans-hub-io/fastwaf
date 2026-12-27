# Adaptive layer-7 protection

FastWAF learns the normal request rate and response time of each route. When the rate rises far above it and the backend
shows distress at the same time (slow, failing or missing responses), FastWAF sheds the excess.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    ddosProtection:
      action: Log
      minRequestsPerSecond: 100
      ratePercent: 300
      latencyPercent: 300
      learningPeriod: 10m
```

## How it works

1. For `learningPeriod` of normal traffic FastWAF only learns.
2. A route is judged above `minRequestsPerSecond`. A rate over `ratePercent` of the normal rate counts as high; a
   response time over `latencyPercent` of the normal one counts as distress.
3. While both last, FastWAF first limits the clients that send the most, then the route as a whole.
4. A refused request gets `429` with `Retry-After: <seconds>`, set with `retryAfter` (default `10s`).
5. When the rate is normal again, FastWAF steps back.

A sale or a campaign raises the rate, but as long as the backend answers well nothing is refused.

Start with `action: Log`, which records what would be refused. Switch to `action: Block` when the findings look right.

Requests that other checks refuse do not count as missing responses. During a flood from very many addresses, clients can
share a counter, so a normal client may get `429` as well until the flood ends.

Each data-plane pod learns and decides on its own share of the traffic. A new pod learns first, so
`minRequestsPerSecond` is per pod.

## Gateways

FastWAF needs the response status and time. Traefik asks FastWAF only about requests: there the policy has
`Programmed=False` with reason `FieldUnsupported`, and its other settings keep working.
