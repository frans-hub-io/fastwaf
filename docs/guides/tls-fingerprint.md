# TLS fingerprint rules

Programs differ in how they open a TLS connection: which cipher suites, extensions and signature algorithms they offer. The
[JA4](https://github.com/FoxIO-LLC/ja4) fingerprint sums this up in 36 characters, such as
`t13d1516h2_8daaf6152771_e5627efa2ab1`. It stays the same when a client changes its address or its `User-Agent`, so a
policy can recognise a tool by it.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    tlsFingerprint:
      rules:
        - {name: scraper, ja4: [t13d1516h2_8daaf6152771_e5627efa2ab1], action: Block}
        - {name: no-server-name, ja4: ["t13i*", "t12i*"], action: Score, score: 3}
```

## Where it works

[FastWAF's own gateway](../gateway/index.md) computes the fingerprint where it terminates TLS over TCP. Other
gateways do not hand the handshake over. A client without a fingerprint counts as `none`:

- every client behind another gateway; the policy then has the condition `Programmed` with the reason `FieldUnsupported`;
- plain HTTP and HTTP/3;
- a load balancer in front that terminates TLS: the fingerprint is then the one of the load balancer.

## Rules

A rule has either `ja4` or `notJa4`. Every rule that matches acts.

| Field | Matches |
|---|---|
| `ja4` | clients with one of these fingerprints |
| `notJa4` | clients with none of these fingerprints, and clients without a fingerprint unless `none` is listed |

An entry is a whole fingerprint, the beginning of one followed by `*`, or `none`. `action` is `Log`, `Tag`, `Score` or
`Block`, as for [IP reputation](ip-reputation.md#actions).

## Finding fingerprints

The [audit log](../reference/audit-log.md) has the fingerprint as `request.clientJa4`, and `fastwaf watch -o json` as `ja4`,
also without a rule.

A fingerprint names a TLS library and its settings, not a person or a program: every user of one browser version shares it,
it changes with browser updates, and a program can copy the one of a browser. Start with `Log`, prefer `Score` together with
other signs, and keep `Block` for fingerprints that only an unwanted tool has. For an API with known clients, `notJa4` with
their fingerprints finds everything else.
