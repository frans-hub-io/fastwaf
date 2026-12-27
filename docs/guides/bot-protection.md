# Bot protection

`botProtection` is an ordered list of rules for automated clients. The first rule that matches a request acts, and
later rules are not looked at. A browser can be asked to prove itself with a short calculation; no other service takes
part in it and nobody has to solve a picture.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata:
  name: bot-protection
  namespace: shop
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: shop
  defaults:
    botProtection:
      challenge:
        difficulty: 17
        validity: 1h
      rules:
        - name: own-monitoring
          userAgents: ["OurMonitor/"]
          paths: ["/health"]
          action: allow
        - name: api-tools
          paths: ["/api/*"]
          signs: [tool]
          action: tag
          tag: tool
        - name: tools
          signs: [noUserAgent, tool]
          action: block
        - name: fake-browsers
          signs: [fakeBrowser]
          action: challenge
        - name: login-page
          paths: ["/login"]
          action: challenge
```

## Conditions

A rule matches when all its conditions do. A rule without conditions matches every request.

| Field | Matches |
|---|---|
| `paths` | [path patterns](../concepts/path-patterns.md). Letter case makes no difference, except for `allow`, which also needs a path that every server reads the same way |
| `methods` | the method |
| `userAgents` | the `User-Agent` contains the text, in any case |
| `asns` | the autonomous system of the client; needs the network database of [country and network rules](geo.md) |
| `signs` | the request shows one of the signs below |

| Sign | Meaning |
|---|---|
| `noUserAgent` | no `User-Agent` |
| `tool` | the `User-Agent` of an HTTP library or an automation tool, such as `curl` or `python-requests` |
| `crawler` | the `User-Agent` of a crawler |
| `fakeBrowser` | the `User-Agent` of a browser, but without headers that current browsers send |

The `User-Agent` is what the client says about itself. To let a search engine through, combine `userAgents` with
`asns`, so that the name alone is not enough. For clients that copy the headers of a browser, add
[TLS fingerprint rules](tls-fingerprint.md) and [rate limits](rate-limit-identity.md).

## Actions

| Action | Effect |
|---|---|
| `allow` | skips the rules after it; all other protection still applies |
| `log` | only records a finding |
| `tag` | adds `tag` to the `X-Fastwaf-Tags` header of the forwarded request |
| `score` | adds `score` to the anomaly score |
| `challenge` | answers 403 with a page in which a browser proves itself |
| `block` | refuses the request |

Refused requests have the reason `bot_protection` and the rule id `bot-protection.<name>` in the audit log and in
`fastwaf watch`.

## The challenge

The page runs a script that searches for a number, keeps the result in the cookie `fw_ch` and loads the address again.
`difficulty` is the work in bits: each one more doubles it. The default 17 takes well under a second on a laptop and
longer on an old phone. The cookie counts for `validity`, for one client address (a /64 for IPv6), one `User-Agent` and
one host name; a client that changes its network is asked again.

- The page is for browsers that open a document: `GET` with `Accept: text/html`. Other requests without the cookie get
  the usual block response, so put the challenge on pages, not on an API for programs or on webhooks.
- The browser needs JavaScript and cookies. The page carries its own script; a `Content-Security-Policy` that a proxy in
  front of the gateway adds must allow it.
- The challenge makes automation more expensive. A program that drives a real browser can solve it, so keep
  [login protection](login-protection.md) and rate limits on.

All pods must sign with the same key. The chart makes one in the Secret `fastwaf-challenge` and keeps it on upgrades.
Tools that only render the chart, such as Argo CD, cannot see the existing Secret and would make a new key each time:
create your own and set `challenge.existingSecret`.

```bash
kubectl -n fastwaf-system create secret generic my-challenge-key \
  --from-literal=key="$(openssl rand -hex 32)"
```

To change the key, put the new one on the first line and keep the old one on the second until `validity` has passed,
then restart the pods.

## Roll it out

1. Set all rules to `log` and look at the findings for a few days.
2. Add `allow` rules for your own monitoring and partners.
3. Switch the rules to `challenge` or `block` one by one.
