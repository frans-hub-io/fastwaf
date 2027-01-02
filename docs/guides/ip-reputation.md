# IP reputation

A policy can act on clients whose address is on a list, with an action per category.

```yaml
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    ipReputation:
      ruleSetRefs:
        - {name: partners-and-scanners}
      categories:
        scanner: {action: Block}
        hosting: {action: Score, score: 2}
        partner: {action: Tag, tag: partner}
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRuleSet
metadata: {name: partners-and-scanners, namespace: shop}
spec:
  type: IPReputation
  addresses:
    scanner: [198.51.100.0/25, 203.0.113.7]
    hosting: ["2001:db8:10::/48"]
    partner: [203.0.113.128/28]
```

## Lists

A `FastWafRuleSet` of type `IPReputation` holds IPv4 and IPv6 addresses and networks by category. One object holds as
much as the Kubernetes API accepts (about 50,000 addresses); name several objects for more. Their categories are joined.
A list in another namespace needs a `ReferenceGrant`.

`ruleSetRefs` also accepts the `ip-reputation` rule set that the [rule feed](../operations/rule-feed.md#ip-reputation) installs (Enterprise) in the FastWAF namespace.
Its category is `ip-reputation`; addresses that the feed still observes are in `ip-reputation.staged`.

## Actions

| `action` | Effect |
|---|---|
| `Log` | a finding in the audit log |
| `Tag` | a finding, and `tag` in the request header `X-Fastwaf-Tags` for your application |
| `Score` | adds `score` points to the anomaly score |
| `Block` | refuses the request |

Categories without an entry are ignored. A category that no list has gives a warning in the policy status.

The check uses the client address that FastWAF resolved; see [Client IP](../concepts/client-ip.md) before you use
`Block` behind a load balancer.
