# Request id

FastWAF follows the model that large edge networks use for their ray ids: **one id per request, visible to the
client, and present in every log**. A block is a 4xx that tells the client its request id and nothing else.

## One id everywhere

| Hop | What happens |
|---|---|
| Gateway | generates `x-request-id` and ignores client-supplied values at the edge (the generated glue configures this where the gateway needs it) |
| FastWAF | adopts the gateway's id if it is 1 to 64 characters of `[A-Za-z0-9-_]`; otherwise generates one (26 characters, base32, 128 random bits). It sets `x-request-id` towards the backend when it generated the id |
| Client | every response carries `x-request-id`: blocks carry it from FastWAF; allowed responses carry it through a late response header written by the glue (Envoy Gateway). On Traefik only blocks and the backend's own echo carry it |
| Gateway-generated errors | for gateway-local 500, 502, 503 and 504 the glue replaces the body with a generic problem document that has the request id; the status is kept (Envoy Gateway) |
| Audit log and dashboards | `requestId` is the search key; `gatewayRequestId` records the id the gateway had |

Backend responses, including 5xx, pass through unchanged. FastWAF does not turn errors into 200 responses.

## Where the id appears, per gateway

Measured on the four supported gateways (kind lab, one run per gateway):

| Where | Envoy Gateway | kgateway | Istio | Traefik |
|---|---|---|---|---|
| Blocked response: header and body carry FastWAF's id | yes | yes | yes | yes |
| Client-sent `x-request-id` is not adopted at the edge | yes | yes | yes | yes |
| Same id in the block body, the response header and the audit event | yes | yes | yes | yes |
| Allowed response carries `x-request-id` | yes, the id the backend saw | no | no | no |
| Gateway-local 500, 502, 503, 504 carry the id (header and body) | yes | no | no | no |

"No" means the gateway does not add the header to that response by itself and FastWAF has no hook there: the backend's
own `x-request-id` echo, if any, is all a client gets. The id is still in the audit event (`requestId`,
`gatewayRequestId`), so a request that was allowed can be found by the id the gateway logged. The id in a gateway
access log was not verified in the lab.

Access logs: the id that FastWAF adopts is the one the gateway put in `x-request-id`, so a gateway access log that
prints `%REQ(X-REQUEST-ID)%` (Envoy-based gateways) shows the same value as `gatewayRequestId` in the audit event. Add
the field to the access log format of the gateway you run; FastWAF does not change access logs.

### Adding the id to responses yourself

These settings belong to the gateway, are written by you, and are not generated or tested by FastWAF.

- **Envoy Gateway:** nothing to do, the generated `ClientTrafficPolicy` sets `headers.requestID: Generate` and a late
  response header. Keep both when you write your own `ClientTrafficPolicy`.
- **kgateway 2.5:** the `ListenerPolicy` has `spec.default.httpSettings.generateRequestId`,
  `preserveExternalRequestId` and `uuidRequestIdConfig`, and `localReplies.mappers[].headers`, which can add or set
  headers on gateway-local replies. It has no equivalent of Envoy's `always_set_request_id_in_response`, so the id on
  allowed responses cannot be added through the kgateway API in 0.1.
- **Istio 1.32:** an `EnvoyFilter` that merges `always_set_request_id_in_response: true` into the
  `HttpConnectionManager` of the gateway (see the filter in [Gateway hardening](../operations/gateway-hardening.md#istio))
  makes Envoy add the id to every response, including gateway-local errors. Envoy documents the field in the
  `HttpConnectionManager` reference.
- **Traefik 3.7:** Traefik does not generate a request id. Allowed responses carry one only if the backend sets it.

## What a client sees

API clients (`Accept` without `text/html`):

```
HTTP/1.1 403 Forbidden
content-type: application/problem+json
cache-control: no-store
x-request-id: 4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18

{"type":"about:blank","title":"Forbidden","status":403,"requestId":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"}
```

Browsers (`Accept: text/html`) get a minimal page: "Access denied. This request was blocked by the site's
security policy." with the request id. Neither names the rule, the field or the product.

Titles per status: 400 Bad Request, 403 Forbidden, 413 Payload Too Large, 429 Too Many Requests (with
`Retry-After`), 431 Request Header Fields Too Large, 503 Service Unavailable.

Why 4xx and no rule details? Rule text in a response helps an attacker tune an evasion; a 200 "block page" hides
failures from API clients, caches, retries and monitoring.

## Custom block response

```yaml
spec:
  defaults:
    blockResponse:
      status: 403                  # 400 to 499 only
      contentType: JSON            # json, html or text
      body: '{"error":"blocked","id":"{requestId}"}'
```

The body may be up to 8 KiB and may use two placeholders, `{requestId}` and `{status}`; any other `{...}` is
rejected. A body requires a content type.

## Headers FastWAF adds and removes

- Inbound request headers starting with `x-fastwaf-` are always removed, so a client cannot inject them. A name with
  `_` for `-` counts as the same one, because some backends cannot tell them apart.
- Headers that tell the original path, method or host of a request or the path prefix that a proxy removed
  (`x-original-url`, `x-original-uri`, `x-original-method`, `x-original-host`, `x-rewrite-url`, `x-http-host-override`,
  `x-host`, `x-script-name`, `script-name`, `path-info`) are removed as well, unless the request comes from a
  [trusted proxy](client-ip.md). On Traefik the middleware removes `x-original-url`, `x-original-uri`, `x-rewrite-url`,
  `x-host`, `x-script-name`, `script-name` and `path-info` from every request, also from one of a trusted proxy. A
  Traefik middleware that sets one of them for the backend has to run after that of FastWAF.
- `x-fastwaf-tags` carries the tags of matching static `Tag` rules to the backend, comma-separated (for example
  `office,trusted`), on every request that is not blocked. Envoy Gateway, kgateway and Istio set it through ext_proc or
  ext_authz; on Traefik the generated middleware copies it from the answer (`authResponseHeaders`) and removes
  client-sent `X-Fastwaf-*` headers. With Gateway API `ExternalAuth` see
  [Forward-auth contract](../gateways/external-auth.md#forward-auth-contract).
- ext_proc responses carry `details: fastwaf_<reason>` (visible in gateway access logs) and dynamic metadata
  under `fastwaf.franshub.io` (`requestId`, `action`, `reason`, `score`).
- FastWAF never modifies `:path`, `:authority` or `host`.

## Finding a request

```sh
# every data-plane pod
kubectl -n fastwaf-system logs -l app.kubernetes.io/component=dataplane --tail=-1 --prefix \
  | grep '"requestId":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"'
```

In a log system, filter on the JSON field `fields.requestId`. The bundled Grafana dashboard shows metrics only;
searching by request id needs the audit log in a log store.
