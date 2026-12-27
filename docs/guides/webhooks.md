# Signed webhooks

Payment providers, code hosts and messengers sign the requests they send you. `webhooks` checks that signature at the
edge: a request that the sender did not sign, that is too old or that was already delivered does not reach the backend.

## Mount the secrets

Put the signing secrets that the senders gave you into a Secret in the namespace of the FastWAF installation, and name it
in the Helm values. The data-plane and gateway proxy pods mount it read-only:

```sh
kubectl -n fastwaf-system create secret generic shop-webhooks \
  --from-file=stripe=./stripe-secret --from-file=github=./github-secret
```

```yaml
webhooks:
  secrets: [shop-webhooks]
```

The secret never appears in a policy or a status. A policy that names a Secret the chart does not mount gets a warning,
and its endpoint accepts nothing. Every policy may name every mounted Secret, so mount only those of senders whose endpoints
the authors of policies may set up.

## Name the endpoints

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: hooks, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: hooks}
  defaults:
    webhooks:
      endpoints:
        - name: payments
          paths: ["/hooks/stripe"]
          sender: Stripe
          mountedSecret: {name: shop-webhooks, keys: [stripe]}
        - name: code
          paths: ["/hooks/github"]
          sender: GitHub
          mountedSecret: {name: shop-webhooks, keys: [github]}
```

| `sender` | Signature | Signs the time |
|---|---|---|
| `GitHub` | `X-Hub-Signature-256` | no |
| `Shopify` | `X-Shopify-Hmac-Sha256` | no |
| `Slack` | `X-Slack-Signature` | yes |
| `Standard` | [Standard Webhooks](https://www.standardwebhooks.com/) with a shared secret (`webhook-signature`, or `svix-signature`) | yes |
| `Stripe` | `Stripe-Signature` | yes |
| `Custom` | an HMAC in a header, see below | with `timestampHeader` |

Every request to a path of an endpoint needs a signature, whatever its method. `paths` are [path patterns](../concepts/path-patterns.md).

### Other senders

`custom` describes an HMAC of the body, or of a text and the body:

```yaml
sender: custom
custom:
  header: X-Signature
  prefix: "sha256="
  encoding: hex
  hash: SHA256
  timestampHeader: X-Timestamp
  signed: "{timestamp}.{body}"
```

Only `header` is required. Without the others the whole header is the signature of the body in hexadecimal with SHA-256.

## Time and replay

`tolerance` (5 minutes by default, up to `24h`) does two things:

- A signed time may be off by that much, in both directions.
- A delivery is remembered for that long, and the same one is refused with 403. For senders that sign the time it is
  remembered for twice as long, until its time is over in any case.

A delivery that the backend answers with a status of 400 or above, or not at all, is forgotten, so the sender can repeat
it. GitHub and Shopify repeat a delivery with the same signature: when you send one again by hand within the tolerance
after it succeeded, it is refused.

Each pod remembers what it saw. With several pods a copy can pass once per pod, so a handler that must not run twice still
has to check the id of the event.

## Change a secret

Name both keys, the new one and the old one, while the sender changes over:

```yaml
secret: {name: shop-webhooks, keys: [stripe-new, stripe]}
```

Either may have signed. The pods read the mounted Secret every 30 seconds; Kubernetes takes up to a minute or two to update
it in the pods.

## What a refused sender sees

| Situation | Answer | Code in the audit log |
|---|---|---|
| no signature, a wrong one, or several | 401 | `webhook.signature` |
| the signed time is too far off | 401 | `webhook.timestamp` |
| the body is larger than `bodyLimits.maxBodyBytes` with `oversizeAction: AllowUninspected`, or the gateway did not send all of it | 401 | `webhook.body` |
| none of the keys is mounted or usable | 401 | `webhook.secret` |
| the same delivery again | 403 | `webhook.replay` |

`action: Log` records a finding `webhooks.<name>` instead. In the policy mode `Monitor` nothing is refused either.

Behind [Traefik](../gateways/traefik.md) and other gateways that do not pass responses to FastWAF, signatures and times
are checked, but deliveries are not remembered. The status of the policy says so.

Signed requests go through all other checks of the policy; when a [bot rule](bot-protection.md) or a rate limit stops a
sender, exempt it there.
