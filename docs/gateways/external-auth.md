# Gateway API ExternalAuth

!!! note "Preview"
    The `ExternalAuth` filter is a Gateway API feature; support in gateways varies, and path semantics are not yet
    verified for every implementation. Use the gateway-specific pages where they exist.

Gateways that implement the `ExternalAuth` HTTP filter can call the FastWAF forward-auth endpoint directly, without
any generated glue. You write the filter yourself:

```yaml
filters:
  - type: ExternalAuth
    externalAuth:
      protocol: HTTP
      backendRef: {name: fastwaf-dataplane, namespace: fastwaf-system, port: 8081}
      http: {path: /v1/check/shop/fastwaf-orders-api}
      forwardBody: {maxSize: 1048576}
```

- The path prefix `/v1/check/<namespace>/<policy-glue-name>` selects the policy binding. The controller registers
  a binding for each `FastWafPolicy` target, so the path works without generated objects.
- The original request line comes from the path suffix appended by the gateway (the method of the call and the
  original path and query). A client-sent `X-Forwarded-Uri` is never used for this kind of binding.
- Request-only: no response inspection and no streaming bodies. Keep `forwardBody.maxSize` at least as large
  as the policy's `maxBodyBytes`.
- A cross-namespace `backendRef` needs a `ReferenceGrant` in `fastwaf-system`.

## Forward-auth contract

| Item | Behaviour |
|---|---|
| Endpoint | `ANY /v1/check/{namespace}/{name}` and `ANY /v1/check/{namespace}/{name}/{*original}` on port 8081 |
| Allow or log | `200`, empty body |
| Block | the policy status and the problem body, returned to the client by the gateway |
| Internal failure | `failClosed`: 503 problem; `failOpen`: 200 |
| Unknown path | 404 (a misconfiguration; unmapped requests do not fall back to the baseline here) |
| Body | as received, up to `http.maxBodyBytes` (16 MiB) |
