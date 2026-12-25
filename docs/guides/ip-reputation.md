# IP reputation (Enterprise)

A policy can act on clients whose address is on a list, with an action per category. The license feature is
`feeds.ipReputation`.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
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
        scanner: {action: block}
        hosting: {action: score, score: 2}
        partner: {action: tag, tag: partner}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafRuleSet
metadata: {name: partners-and-scanners, namespace: shop}
spec:
  type: ipReputation
  addresses:
    scanner: [198.51.100.0/25, 203.0.113.7]
    hosting: ["2001:db8:10::/48"]
    partner: [203.0.113.128/28]
```

## Lists

A `FastWafRuleSet` of type `ipReputation` holds IPv4 and IPv6 addresses and networks by category. One object holds as
much as the Kubernetes API accepts (about 50,000 addresses); name several objects for more. Their categories are joined.
A list in another namespace needs a `ReferenceGrant`.

`ruleSetRefs` also accepts the `ip-reputation` rule set that the Enterprise rule feed installs in the FastWAF namespace.
Its category is `ip-reputation`; addresses that the feed still observes are in `ip-reputation.staged`.

## Actions

| `action` | Effect |
|---|---|
| `log` | a finding in the audit log |
| `tag` | a finding, and `tag` in the request header `X-Fastwaf-Tags` for your application |
| `score` | adds `score` points to the anomaly score |
| `block` | refuses the request |

Categories without an entry are ignored. A category that no list has gives a warning in the policy status.

The check uses the client address that FastWAF resolved; see [Client IP](../concepts/client-ip.md) before you use
`block` behind a load balancer.
