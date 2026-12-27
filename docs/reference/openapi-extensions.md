# OpenAPI extensions

FastWAF reads five `x-fastwaf-*` extensions from the OpenAPI documents of a policy (Swagger 2.0, OpenAPI 3.0 and 3.1).
They tune the [positive model](../concepts/positive-model.md) per operation or per field without changing the policy.

| Extension | Where | Value | Effect |
|---|---|---|---|
| `x-fastwaf-mode` | path item, operation | `Monitor`, `EnforceKnown`, `Strict` | policy mode for the operation's requests |
| `x-fastwaf-max-body` | path item, operation | bytes, 1 to 16Mi: an integer or a quantity (`64Ki`, `2Mi`, `500k`) | body limit of the operation, instead of `bodyLimits.maxBodyBytes` |
| `x-fastwaf-rate-limit` | path item, operation | the `name` of a `rateLimits` entry (1 to 63 characters) | a rate limit of the operation's own |
| `x-fastwaf-skip-signatures` | path item, operation, parameter, schema | `true` or `false` | signatures do not inspect the operation or the value |
| `x-fastwaf-sensitive` | path item, operation, parameter, schema | `true` or `false` | findings in the operation or the value keep no payload snippet |

- An extension on a path item applies to each operation of the path item; the operation's own value wins.
- "Schema" is any schema object: a property, an array's `items`, a parameter's `schema`, a request body schema, also
  next to `$ref`. The flag covers the value and everything below it.
- Nothing applies at the document root.
- An unknown `x-fastwaf-*` name is a `spec.unknownExtension` warning; a known name in the wrong place or with an invalid
  value is a `spec.extensionInvalid` warning. Both are ignored and listed in the policy's `status.warnings`.

## JSON Schema

[`openapi-extensions.schema.json`](openapi-extensions.schema.json) (JSON Schema 2020-12) describes every extension and
where it may appear: validate a path item or operation object against `#/$defs/operation`, a parameter or schema object
against `#/$defs/value`, and the document root against `#/$defs/document`. Unknown `x-fastwaf-*` names fail validation,
so a linter catches a typo before the controller warns about it.

## x-fastwaf-mode

```yaml
paths:
  /legacy/search:
    get:
      operationId: legacySearch
      x-fastwaf-mode: Monitor
```

After route matching, the operation's mode replaces the policy mode for that request (see
[Modes](../concepts/positive-model.md#modes)): `Monitor` logs what would be blocked, `Strict` also treats undeclared query
parameters as violations. Steps before route matching (static rules, virtual patches on the
headers, protocol checks, header limits and the policy's `rateLimits`) follow the policy mode. A policy in the mode `Shadow` stays
in it.

## x-fastwaf-max-body

```yaml
paths:
  /reports:
    post:
      operationId: uploadReport
      x-fastwaf-max-body: 8Mi
```

The largest body the operation accepts, in place of `bodyLimits.maxBodyBytes`; a larger body is handled like any
oversize body (`bodyLimits.oversizeAction`, 413 by default). Suffixes `k`, `M`, `G` are powers of 1000, `Ki`, `Mi`, `Gi`
powers of 1024. The gateway's own body buffer still applies: raise `bodyLimits.maxBodyBytes` when an operation needs
more than the policy allows.

## x-fastwaf-rate-limit

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
spec:
  defaults:
    rateLimits:
      - {name: login, key: ClientIP, requests: 5, period: 1m}
      - {name: per-client, key: ClientIP, requests: 100}
```

```yaml
paths:
  /login:
    post:
      operationId: login
      x-fastwaf-rate-limit: login
```

The extension names an entry of the policy's `rateLimits`. That entry then counts only the requests of the operations
that name it, each operation on its own, under the entry's `key` (for `ClientIP`: each client per operation); it no
longer counts other requests. The other entries keep applying to every request.

- **Order.** The policy's limits run first, before route matching ([Rate limits](../concepts/pipeline.md#rate-limits));
  the operation's limit runs right after the request is matched to the operation. The first limit that refuses the
  request decides it, and a limit after it does not count the request. A static `Allow` does not skip it.
- **Outcome.** The same as a policy limit: reason `rate_limited`, 429 with `Retry-After`, the audit event's `hardContext`
  with kind `rateLimit` and the entry's `name`, `fastwaf_rate_limited_total` with that `limit` label. The operation's
  `x-fastwaf-mode` applies: in `Monitor` the request passes and is logged with `wouldBe: block`.
- **Memory.** One key table per entry, shared by the operations that name it, within `rateLimits.maxKeysPerLimit` and
  the pod's `rateLimits.maxKeys` budget ([sizing](../operations/sizing.md#rate-limits-and-replicas)).
- **Unknown name.** When the effective policy (merged with Gateway and listener policies) has no entry of that name, the
  operation has no limit of its own and the policy reports `policy.rateLimitUnknown` in `status.warnings`.

## x-fastwaf-skip-signatures

```yaml
components:
  schemas:
    Article:
      type: object
      properties:
        title: {type: string, maxLength: 200}
        body:
          type: string
          description: Markdown that may quote code
          x-fastwaf-skip-signatures: true
```

Signatures (the CRS rules and the built-in detectors) do not inspect the marked place:

- **On an operation or path item:** none of the operation's request fields and bodies.
- **On a property or another schema:** that value and everything below it (nested properties, array items, member
  names). The member name of the marked property itself is still inspected. The mark applies where the schema always
  applies, reached through `properties`, `items` and `allOf`; a schema inside one branch of `anyOf` or `oneOf` does not
  turn signatures off.
- **On a query, header or cookie parameter:** the parameter's decoded value. The raw request target (rule targets
  `uri.raw` and `query.raw`) is still inspected.
- **On a path parameter:** no effect (`spec.extensionInvalid` warning): signatures inspect the request path as a whole.

Schema validation, protocol checks, limits and virtual patches still apply to the marked values, so a marked integer
field still rejects text. The policy's `status.warnings` counts the places (`spec.skipSignatures`). Each mark removes
protection from a field: prefer `enum`, `format` or an anchored `pattern`, which [type-aware
scanning](../concepts/positive-model.md#type-aware-scanning) already exempts, or an
[exclusion](../operations/tuning-exclusions.md) for one rule.

## x-fastwaf-sensitive

```yaml
components:
  schemas:
    Payment:
      type: object
      properties:
        cardNumber: {type: string, x-fastwaf-sensitive: true}
```

Findings in a marked value (or in any field of a marked operation) keep no payload snippet, so encrypted payload
capture (Enterprise, `payloadCapture`) never holds bytes of that field. The field is inspected as usual. Audit events
never carry request values in any edition (see [Safe request context](audit-log.md#safe-request-context)).
