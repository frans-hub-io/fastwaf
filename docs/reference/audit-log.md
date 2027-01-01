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
| `request` | method, host, normalized path without query (at most 256 bytes), matched route and operation id, client address (`clientIp`) and how it was found (`clientIpSource`, see below), its country and autonomous system (`clientCountry`, `clientAsn`, only with an [address database](../guides/geo.md#databases)), its TLS fingerprint (`clientJa4`, only on [FastWAF's own gateway](../guides/tls-fingerprint.md)), content type, body size, query parameter **names** |
| `decision.action` | `allow`, `log`, `block`, or `tag` (allowed and tagged by a static `tag` rule, logged like `log`) |
| `decision.tags` | only when present: the tags sent to the backend in `x-fastwaf-tags` |
| `decision.enforcement` | `enforced`, `monitor`, `shadow` |
| `decision.wouldBe` | `block` when monitor or shadow mode suppressed a block |
| `decision.status`, `reason`, `score`, `threshold`, `mode` | the verdict |
| `decidedBy`, `trace` | the pipeline step that decided and a compact per-step trace: see [Decision trace](#decision-trace) |
| `hardContext` | only when a hard rule decided the request: see [Hard-rule context](#hard-rule-context) |
| `findings[]` | `kind` (`signature`, `openapi`, `detector`, `normalization`), `rule`, `family`, `paranoia`, `class`, `keyword`, `score`, `counted`, `location` (`method`, `path`, `query`, `header`, `cookie`, `body`, `clientIp`), `field`, `transforms`, `excludedBy`, `severity`, `aboveBlockingParanoia` (only when true), `match` (see [Match metadata](#match-metadata)) |
| `findings[].keyword` | the schema keyword of an `openapi` finding, for example `maxLength`. On a `signature` finding `undeclaredFile` means that the rule matched only text inside a body that is one whole file of a type the policy does not list; it counts only in `Strict`, and a virtual patch acts there as everywhere. See [Binary uploads](../concepts/pipeline.md#binary-uploads) |
| `findings[].counted` | `false` for findings that never add to the score: signature rules above `blockingParanoia`, virtual patch matches (they block or log on their own) and plain detector matches, and outside `Strict` the findings with the keyword `undeclaredFile`. It does not reflect exclusions: an excluded finding keeps its `score` and usually `counted: true` |
| `findings[].excludedBy` | only when an exclusion suppressed the finding: `exclusions/<name>`, the exclusion of that name in the effective policy named in `policy.name`. The finding stays in the event, with its rule score, but adds nothing to `decision.score`. A finding adds to the score only when `counted` is true and `excludedBy` is absent. See [Tuning false positives](../operations/tuning-exclusions.md#an-exclusion) |
| `request.headers`, `headerNames`, `cookieNames`, `bodyNames`, `sizes` | the safe request context: see [Safe request context](#safe-request-context) |
| `ruleSets` | name and version of the rule sets the request ran on |
| `detailTruncated` | only when true: optional detail was dropped to keep the event under 8 KiB |
| `durationMicros` | WAF time for the request |
| `notes[]` | only when present: conditions that did not change the decision, `code` and `ruleId`; `rule.backtrackLimit` means a backtracking rule hit its backtrack limit and counted as no match; `failureMode.gateway` means the data plane had no snapshot and left the request to the gateway's own fail mode (`noSnapshotAction: gateway`), so the outcome is in the gateway's access log under the same request id; `body.notDelivered` means the request headers announce a body that the gateway did not send although the policy inspects bodies, so the decision rests on the request line and headers. The rule id is `ruleId`, not `rule`, so log scrapers that read fired rules from `"rule":"<id>"` do not count notes |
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

Values: no query values, cookies, bodies or matched text, and no header values outside the fixed allowlist of
[Safe request context](#safe-request-context). The path is normalized and truncated. Logging of matched snippets is
not available in 0.1.

## Decision trace

`trace` has one entry per pipeline step, in order: `rt` route, `bd` binding, `po` policy, `st` static rules, `vp`
virtual patches, `lm` protocol checks, header, body and parser limits and rate limits, `pm` positive model, `sg`
signatures, `sc` score, `dc` decision. An entry is `<step>:<outcome>[<findings>|:<skip>]` with the outcome `p`
(ran, nothing found), `h` (findings, or for `dc` the verdict was applied), `d` (this step decided), `s` (skipped,
with a reason such as `decided_earlier`, `static_allow`, `no_spec`, `no_operation`, `no_rules`, `unmapped`) or `e`
(the failure mode applied in this step). Exactly one entry is `d` or `e`; `decidedBy` names it.

```json
"decidedBy": "sc",
"trace": ["rt:p", "bd:p", "po:p", "st:s:no_rules", "vp:s:no_rules", "lm:p", "pm:s:no_spec", "sg:h2", "sc:d", "dc:h"]
```

## Match metadata

At most eight findings, the highest-scoring first, carry `match`: the rule's side of the match, never request bytes.

| Field | Description |
|---|---|
| `variable` | the rule target that matched, for example `query.values` or `headers.values:user-agent` |
| `operator` | `rx`, `pm`, `contains`, `beginsWith`, `endsWith`, `eq`, `detect`, `ipMatch`, `lengthGt`, `allOf` |
| `phrase` | `pm` and `contains`: the entry of the rule's own list that matched (at most 64 bytes) |
| `fingerprint` | `detect: sqli`: the libinjection fingerprint, for example `s&sos` |
| `xss` | `detect: xss`: `context` (where the tokenizer started), `trigger` (`tag`, `attribute`, `url`, `style`, ...) and `entry`, the detector's own blacklist entry (`script`, `onerror`, `javascript:`) |
| `offset`, `length` | byte position of the match in the inspected (transformed) value |
| `valueLength` | length of the inspected value after the transforms |
| `transformsChanged` | bit *i* set when `transforms[i]` changed the value |

## Safe request context

`request.headers` holds a fixed allowlist, normalised: `userAgent` (at most 256 bytes, control characters replaced),
`referer` (`scheme://host[:port]/path`, without user information, query or fragment, path at most 128 bytes),
`contentType` (without the `boundary` parameter), `origin`, `accept`, `contentLength` and `xffHops` (the number of
`X-Forwarded-For` entries; the addresses are not kept). Nothing else: no `authorization`, `cookie`, API key or custom
header values. When an injection rule (`sqli`, `xss`, `rce`, `lfi`, `rfi`, `php`, `java`) matched in the User-Agent or
Referer, its value is left out and listed in `withheld` (`{"header": "user-agent", "reason": "matched"}`); a scanner
rule match keeps the User-Agent.

`headerNames` (lowercased, at most 64), `cookieNames` (at most 32) and `bodyNames` (JSON pointers or form field names,
at most 64) hold names only; long names are cut with `…`. `sizes` has `pathBytes`, `queryBytes`, `headerBytes`,
`headerCount`, `bodyBytes` and `declaredBodyBytes`. When an event would exceed 8 KiB, the cookie names, the header
and body names beyond 16 and then other optional detail are dropped, and `detailTruncated` is set.

## Searching

```sh
kubectl -n fastwaf-system logs -l app.kubernetes.io/component=dataplane --tail=-1 --prefix \
  | grep '"requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab"'
```

Loki: `{namespace="fastwaf-system", container="dataplane"} |= "k3vq7m2h5xw4n6p7r2t5y7z3ab" | json | target="audit" |
fields_requestId="k3vq7m2h5xw4n6p7r2t5y7z3ab"` (adapt the stream selector to your labels). Elasticsearch: a `term`
query on `fields.requestId` with `target: audit`. The Grafana dashboard has a **Find request** panel. See
[Find a request](../operations/observability.md#find-a-request) for the full queries.

## Hard-rule context

`hardContext` describes the hard rule that decided the request, tagged by `kind`, also when monitor or shadow mode
let the request through: `rateLimit`, `static` (rule name, `match` with the rule's own CIDR, method or path, or the
header name only, and the rule's comment), `bodyLimit`, `headerLimit` and `parserLimit` (`setting`, `limit`, `actual`,
`atLeast` when `actual` is a lower bound; body limits add `measuredBy` and `action`, header limits the header name),
`protocol` (`check` and a fixed `detail`), `parse` (`parser` and the error code), `virtualPatch` (patch and rule) and
`failure` (`failureMode`, CPU budget and time spent, and `rule` when a rule with `engine: backtrack` ended the
inspection: the field was too long for its pattern, or the time was over during its search).

```json
"hardContext": {"kind": "rateLimit", "name": "per-client", "limit": 100, "windowSeconds": 1.0, "burst": 200,
                "key": "clientIP", "observed": 214, "retryAfterSeconds": 1, "scope": "pod"}
```

The rate-limit fields:

| Field | Description |
|---|---|
| `name` | `rateLimits[].name`; the rule catalog card is `rateLimits.*` |
| `limit`, `windowSeconds`, `burst` | the limit's `requests`, `period` in seconds and `burst` |
| `key` | `clientIP`, `route` or `clientIPAndRoute` |
| `keyValue` | the binding reference for `route` and `clientIPAndRoute` keys; omitted for `clientIP` (the client is `request.clientIp`) |
| `observed` | requests counted for the key in the current period in this pod, this one included |
| `retryAfterSeconds` | the `Retry-After` value sent with the 429 |
| `scope` | `pod`: the count is this data-plane pod's own (see [Rate limits and replicas](../operations/sizing.md#rate-limits-and-replicas)) |
