# Audit log

The data plane writes one JSON line to stdout for every **non-allow** decision and for a sampled share of
allows (`audit.allowSamplePermille`, default 0). The log target is `audit`. Controller events use the same envelope.

## Example

```json
{"timestamp": "2026-12-12T10:00:00.123Z", "level": "INFO", "target": "audit", "fields": {
  "schema": 1, "event": "fastwaf.decision",
  "requestId": "k3vq7m2h5xw4n6p7r2t5y7z3ab", "gatewayRequestId": "8c1e3f", "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
  "adapter": "ext_proc", "gateway": "envoy-gateway",
  "binding": {"kind": "route", "ref": "httproute/shop/orders/rule/0"},
  "policy": {"name": "shop/orders-api", "digest": "sha256:9f2c...",
             "origins": [{"name": "shop/shop-baseline", "generation": 3}, {"name": "shop/orders-api", "generation": 4}],
             "snapshot": {"epoch": 7, "sequence": 1532}},
  "request": {"method": "POST", "host": "api.example.com", "path": "/api/orders", "route": "/orders",
              "operationId": "createOrder", "clientIp": "203.0.113.10", "clientIpSource": "xff[1]", "contentType": "application/json",
              "bodyBytes": 1834, "queryNames": ["dryRun"]},
  "decision": {"action": "block", "enforcement": "enforced", "wouldBe": null, "status": 403,
               "reason": "signature_score", "score": 10, "threshold": 5, "mode": "enforce-known"},
  "findings": [
    {"kind": "signature", "rule": "942100", "family": "sqli", "paranoia": 1, "score": 5, "counted": true,
     "location": "body", "field": "/comment", "transforms": ["urlDecodeUni"]},
    {"kind": "openapi", "class": "bodySchema", "keyword": "maxLength", "location": "body", "field": "/name",
     "score": 5, "counted": true}],
  "durationMicros": 412}}
```

## Fields

| Field | Description |
|---|---|
| `schema` | audit schema version (1) |
| `event` | `fastwaf.decision`; controller events: `fastwaf.policy.accepted`, `fastwaf.policy.rejected`, `fastwaf.snapshot.published`, `fastwaf.dataplane.applied`, `fastwaf.license.state` |
| `requestId` | the [request id](../concepts/request-id.md); the search key |
| `gatewayRequestId`, `traceId` | the id the gateway had, and the W3C trace id when present |
| `adapter`, `gateway` | how the request arrived (`ext_proc`, `ext_authz`, `forward_auth`; `envoy-gateway`, `kgateway`, `istio`, `traefik`, ...) |
| `binding` | `kind` (`route`, `glue`, `unmapped`) and `ref` |
| `policy` | effective policy name, digest, the contributing policies with their generations, and the snapshot (epoch, sequence) |
| `request` | method, host, normalized path without query (at most 256 bytes), matched route and operation id, client address (`clientIp`) and how it was found (`clientIpSource`, see below), content type, body size, query parameter **names** |
| `decision.action` | `allow`, `log`, `block` (or `tag`) |
| `decision.enforcement` | `enforced`, `monitor`, `shadow` |
| `decision.wouldBe` | `block` when monitor or shadow mode suppressed a block |
| `decision.status`, `reason`, `score`, `threshold`, `mode` | the verdict |
| `hard` | only when a hard rule with context decided the request: see [Hard-rule context](#hard-rule-context) |
| `findings[]` | `kind` (`signature`, `openapi`, `detector`, `normalization`), `rule`, `family`, `paranoia`, `class`, `keyword`, `score`, `counted`, `location` (`method`, `path`, `query`, `header`, `cookie`, `body`, `clientIp`), `field`, `transforms`, `excludedBy` (the exclusion comment) |
| `durationMicros` | WAF time for the request |
| `notes[]` | only when present: conditions that did not change the decision, `code` and `ruleId`; `rule.backtrackLimit` means a backtracking rule hit its backtrack limit and counted as no match; `failureMode.gateway` means the data plane had no snapshot and left the request to the gateway's own fail mode (`noSnapshotAction: gateway`), so the outcome is in the gateway's access log under the same request id. The rule id is `ruleId`, not `rule`, so log scrapers that read fired rules from `"rule":"<id>"` do not count notes |
| `ftwMarker` | only in test mode, see [CRS conformance harness](../operations/crs-ftw.md) |

## Client address and its source

`request.clientIp` is the address FastWAF resolved for the request, the same one the rate limits, the CIDR rules and the
decision stream use. `request.clientIpSource` says how it was found. Both are omitted when the gateway reported no
peer address.

| `clientIpSource` | Meaning |
|---|---|
| `peer` | the gateway's peer address; no header was used |
| `proxy-protocol` | the peer address taken from PROXY protocol (`clientIp.proxyProtocol: true`) |
| `gateway` | the gateway replaced the address with its own client IP detection |
| `xff[n]`, `forwarded[n]` | from `X-Forwarded-For` or `Forwarded`, `n` hops left of the peer (`n` is 1 or more) |
| `<header name>` | from a single-value header, for example `x-real-ip` or `cf-connecting-ip` |

If `clientIp` is a load balancer address and the source is `peer`, see [Client IP](../concepts/client-ip.md).

## What is never logged

Values: no query values, header values, cookies, bodies or matched text. The path is normalized and truncated.
Only names, locations and rule ids are recorded. Logging of matched snippets is not available in 0.1.

## Searching

```sh
kubectl -n fastwaf-system logs deployment/fastwaf-dataplane | grep '"requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab"'
```

Loki: `{namespace="fastwaf-system", container="dataplane"} |= "k3vq7m2h5xw4n6p7r2t5y7z3ab" | json | target="audit" |
fields_requestId="k3vq7m2h5xw4n6p7r2t5y7z3ab"` (adapt the stream selector to your labels). Elasticsearch: a `term`
query on `fields.requestId` with `target: audit`. The Grafana dashboard has a **Find request** panel. See
[Find a request](../operations/observability.md#find-a-request) for the full queries.

## Hard-rule context

`hard` describes the hard rule that decided the request, tagged by `kind`. It is present for local rate limits
(`rateLimit`), also when monitor or shadow mode let the request through.

```json
"hard": {"kind": "rateLimit", "name": "per-client", "limit": 100, "windowSeconds": 1.0, "burst": 200,
         "key": "clientIP", "observed": 214, "retryAfterSeconds": 1, "scope": "pod"}
```

| Field | Description |
|---|---|
| `name` | `rateLimits[].name`; the rule catalog card is `rateLimits.*` |
| `limit`, `windowSeconds`, `burst` | the limit's `requests`, `period` in seconds and `burst` |
| `key` | `clientIP`, `route` or `clientIPAndRoute` |
| `keyValue` | the binding reference for `route` and `clientIPAndRoute` keys; omitted for `clientIP` (the client is `request.clientIp`) |
| `observed` | requests counted for the key in the current period in this pod, this one included |
| `retryAfterSeconds` | the `Retry-After` value sent with the 429 |
| `scope` | `pod`: the count is this data-plane pod's own (see [Rate limits and replicas](../operations/sizing.md#rate-limits-and-replicas)) |
