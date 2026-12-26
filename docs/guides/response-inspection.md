# Response inspection

FastWAF can check what your application sends back: against its OpenAPI document, for data that must not leave, and
for error details such as stack traces.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    openapi:
      sources:
        - name: orders
          apiSpecRef: {name: orders}
    responseInspection:
      bodyMode: buffered
      maxBodyBytes: 1Mi
      validation:
        body: log
        undocumentedStatus: log
      dlp:
        rules:
          - {name: cards, detect: cardNumber, action: mask, keepLast: 4}
          - {name: keys, detect: secrets, action: block}
          - name: staff-id
            pattern: {regex: "EMP-[0-9]{6}", maxLength: 10}
            action: mask
        leaks: {action: replace}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafApiSpec
metadata: {name: orders, namespace: shop}
spec:
  document: |
    openapi: 3.1.0
    info: {title: Orders, version: "1"}
    paths:
      /orders:
        get:
          operationId: listOrders
          responses:
            "200":
              description: Orders
              content:
                application/json:
                  schema:
                    type: array
                    items: {type: object, required: [id], properties: {id: {type: string}}}
```

## Buffered or streamed

`bodyMode` is required, because it decides what a finding can still do.

| | `buffered` | `streamed` |
|---|---|---|
| Delivery | the response waits until its whole body is inspected | every part is sent on after its inspection |
| `block`, `replace` | the client gets a different response | once a part is sent, the response can only be broken off |
| Size | `maxBodyBytes`; `oversizeAction` decides about longer bodies | no limit |
| Use it for | JSON APIs | downloads, server-sent events |

Only text types (JSON, XML, HTML, plain text and similar) are inspected. `contentTypes` replaces that list.

## Validation

`validation` compares responses with the documented responses of the operation the request matched. Each check has its
own action, `log` by default: `undocumentedStatus`, `contentType` and `body`. The policy needs an OpenAPI document;
without one the policy status has a warning and validation does nothing.

A body that is too deep to compare counts as a finding of `body`. In findings, names that the document does not have
appear as `*`.

Start with `log`, correct the document or the application, then switch to `block`.

## Data-loss prevention

A rule has a name and either a built-in detector or a pattern:

- `detect: cardNumber`: payment card numbers with a valid check digit;
- `detect: secrets`: private keys and access keys of common providers;
- `detect: signedTokens`: JSON web tokens. Sign-in endpoints return them on purpose, so do not use it there;
- `pattern`: your own regular expression, with the longest match it may have (`maxLength`, at most 4096).

`action` is `log`, `mask` (the match is overwritten with `*`, `keepLast` characters stay readable) or `block`.
Findings carry the rule name `dlp.<name>`; the matched data is never written to the audit log.

`leaks` looks for stack traces and database errors in responses with a status of 400 and above. `replace` sends a
generic body and keeps the status. `anyStatus: true` looks at every response.

## Gateways

Envoy Gateway, kgateway, Istio and FastWAF's own gateway pass responses to FastWAF. Traefik asks FastWAF only about
requests: the policy then has `Programmed=False` with reason `FieldUnsupported`, and its request checks keep working.
