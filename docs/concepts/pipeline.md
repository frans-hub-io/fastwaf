# Request pipeline

The data plane runs each request through the same ordered steps. A hard failure ends the request at once; scored
findings are added up and decided at the end.

| Step | Phase | What happens | Outcome |
|---|---|---|---|
| 0 | headers | Parse the path and query; normalize the path; parse cookies; collect protocol facts | facts; hard errors with strict normalization |
| 1 | headers | Static rules: deny (CIDR, method, path, header) blocks; allow skips steps 4 to 7; tag adds tags for the backend | `static_deny`, or inspection skipped |
| 2 | headers | Virtual patches and [CVE rule packs](cve-packs.md), before routing; not skipped by a static `Allow`; a pack rule with a `scope` runs only on matching requests | `virtual_patch` |
| 3 | headers | Protocol checks, header limits, then [local rate limits](#rate-limits) | hard reasons; `rate_limited` |
| 4 | headers | Route match against the OpenAPI model; validate path, query, header and cookie parameters and security presence | violations (scored) |
| 5 | headers | Signatures on header-side free-text fields | findings (scored) |
| 5a | headers | Early blocking, if enabled and the score already reaches the threshold | block |
| 6 | body | Body limits, decompression, content-type check; streaming parse and schema validation | hard errors or violations |
| 7 | body | Signatures on free-text body fields; body-level detectors | findings (scored) |
| 8 | end | Exclusions suppress findings (kept in the log with `excludedBy`). One that names `fields` is applied while the rules of steps 5 and 7 run, so a rule still looks at the other fields | |
| 9 | end | Anomaly score is the sum of counted findings and violation scores; decision per mode | verdict |

A request whose headers end the stream (no body) is decided after step 5. A policy without body inspection also
decides after step 5. Body presence comes from the gateway's end-of-stream flag, never from `Content-Length` or
`Transfer-Encoding`, so HTTP/2 and HTTP/3 bodies without a length are handled.

!!! note "Static allow is limited"
    A static `Allow` rule skips route validation and signatures, but never the protocol checks or the limits. It
    never applies to a path that servers can resolve in more than one way (see [Normalization](#normalization)).

A static `Tag` rule changes nothing in the inspection: when the request is not blocked, the decision is `tag` (logged
like `log`) and the tags of every matching `Tag` rule, without duplicates, go to the backend in `x-fastwaf-tags` (see
[Request id](request-id.md#headers-fastwaf-adds-and-removes)). In `Monitor` or `Shadow` mode a request that would be
blocked keeps the decision `log` and is tagged as well. Like `Allow`, a `Tag` rule does not apply to a path that
servers can resolve in more than one way.

```yaml
staticRules:
  - name: office
    action: Tag
    comment: requests from the office network
    tags: [office]
    match:
      sourceCIDRs: [203.0.113.0/24]
```

## Normalization

FastWAF normalizes the path itself, independent of the gateway's settings: it decodes `%XX` once, removes dot
segments, merges repeated slashes and keeps case. `%2F` is never turned into a separator. With
`normalization.strict: true` (the default in `Strict` mode) double encoding, overlong or invalid UTF-8,
NUL, backslash and encoded slash are blocked (`path_normalization`); otherwise they are scored findings.

Some servers strip `;` path parameters from each segment before they resolve dot segments, or treat `\` as a
separator. A `.` or `..` segment followed by `;` parameters (`..;`, also written `..%3B`) is a finding in every
mode (blocked with strict normalization). For static rules, a path with a `;` in a segment, a backslash or an
encoded slash is ambiguous: `Allow` rules do not apply to it, and `Block` rules match the normalized path
and the ways such servers resolve it.

Relaxations that follow from the path apply only when the path as sent is already in its normalized form, so that
a gateway or backend that normalizes differently cannot route the request to a handler other than the one the
relaxation was written for. When FastWAF had to remove dot segments (literal or percent-encoded, such as
`/a/%2e%2e/b`) or merge repeated slashes, or the path is ambiguous as above, static `Allow` and `tag` rules do not
apply, and the matched operation keeps its validation but not its relaxations: `x-fastwaf-mode: Monitor`,
`x-fastwaf-skip-signatures` and an `x-fastwaf-max-body` above the policy's `maxBodyBytes` are ignored for that
request. Gateways that normalize the path before routing (Envoy Gateway does by default) send the normalized form,
so this only changes requests the gateway passes on unnormalized.

Query strings split on `&` only; names and values are decoded once; duplicates are kept; the number of arguments
is limited by `limits.maxArgs`.

## Protocol checks

These are hard failures (`protocol_violation`, 400): more than one `content-length`; `content-length` together
with `transfer-encoding`; `host` and `:authority` both present and different; header names outside the RFC 9110
token set; values with CR, LF or NUL; more than one `content-type`; a `transfer-encoding` other than `chunked`.

The content type decides the parser. A body that does not parse as its declared type is a `parse_error` (400), never
silently allowed. A body of a type without a parser, or without a type, is inspected as JSON when it is JSON and as text
otherwise ([request bodies](#request-bodies)).

## Rate limits

`rateLimits` run at step 3, after the protocol checks and header limits and before route matching, parameter
validation and signatures, so refusing a client that is over its limit costs almost nothing. A static `Allow` does not
skip them. A request that fails a protocol check or a header limit is not counted.

- **Algorithm.** A token bucket per key (GCRA): a key may send `burst` requests at once (default: `requests`), and the
  bucket refills at `requests` per `period` (default `1s`). A refused request does not use a token, so a client that
  keeps sending while limited gets through again at the configured rate.
- **Keys** (Community): `ClientIP` is the [resolved client address](client-ip.md), never a client-sent header that the
  data plane does not trust; `Route` is the binding the request resolved to, the audit event's `binding.ref`: an HTTPRoute or
  GRPCRoute rule on Envoy Gateway, and on Istio when the route's policy differs from its Gateway's; otherwise the glue
  object (kgateway `TrafficPolicy`, Istio `EnvoyFilter`, Traefik
  `Middleware`, the `ExternalAuth` or ext_authz binding), which may cover several routes; `ClientIPAndRoute` is both. In a
  `ClientIP` or `ClientIPAndRoute` limit, all requests without a client address share one key, so they are limited together
  (`fastwaf_rate_limit_no_client_total` counts them). IPv6 clients count by their /64 prefix; an IPv6 address that carries an
  IPv4 address (IPv4-mapped or -compatible, NAT64 `64:ff9b::/96` and `64:ff9b:1::/96`, 6to4, Teredo) counts as that IPv4
  address. `JWTClaim` and `APIKey` count per user or API key, see
  [Rate limits per user or API key](../guides/rate-limit-identity.md).
- **Scope.** Limits count per effective policy: routes whose effective policy differs (another policy merged on top)
  count separately, even for a `ClientIP` limit inherited from the Gateway. They count per data-plane pod: see
  [Rate limits and replicas](../operations/sizing.md#rate-limits-and-replicas).
- **Order.** Limits keyed by the client (`ClientIPAndRoute`, `ClientIP`) are checked before `Route` limits, each group
  in policy order. The first limit that refuses the request decides it, and the limits after it do not count it, so
  one client over its own limit does not use up a route's shared budget.
- **Per operation.** A limit that an OpenAPI operation names in `x-fastwaf-rate-limit` counts only the requests of the
  operations that name it, each operation on its own, and is checked right after route matching instead of at step 3;
  see [OpenAPI extensions](../reference/openapi-extensions.md#x-fastwaf-rate-limit).
- **Outcome.** Reason `rate_limited`: 429 with `Retry-After`, the seconds until the key may send again, rounded up.
  The block body follows `blockResponse` (a custom template gets `{status}` 429). In `Monitor` mode or `Shadow` mode
  the request passes and is logged with `wouldBe: block`; it still counts, so the log shows what enforcement would
  do. The audit event carries the limit in `hardContext` (see [Audit log](../reference/audit-log.md#hard-rule-context)),
  and `fastwaf_rate_limited_total` counts refusals by policy, limit and binding.
- **State.** Counters live in the pod's memory. A pod restart starts them from zero, and so does a change to the
  policy (any change gives a new effective policy); an unchanged policy keeps its counters across snapshot updates.
  Each limit keeps at most 65,536 keys per pod; when the table is full the keys not seen for the longest time go
  first, and an evicted key that was still counting starts again with a full burst
  (`fastwaf_rate_limit_evictions_total`).

Concurrency and body size: FastWAF has no per-route limit on requests in flight; the data plane bounds its own
concurrent evaluations (`evaluation.maxConcurrent`) and sheds the rest under the failure mode, and connection and
in-flight limits belong to the gateway (Envoy circuit breakers, Envoy Gateway `BackendTrafficPolicy.circuitBreaker`).
Body size is limited per policy (`bodyLimits.maxBodyBytes`) and per operation (`x-fastwaf-max-body`).

## Request bodies

"Strict parsing" below means `Strict` mode or `normalization.strict: true`.

| Body | Behaviour |
|---|---|
| `Content-Type` that does not parse | the type and its `charset` and `boundary` are read leniently (the leading `type/subtype`, the first occurrence of each parameter) and the body is parsed with them; the header itself is a finding `body.contentTypeInvalid` (score 5), a `parse_error` in strict parsing |
| type outside the allowed list | when no OpenAPI operation declares the body's media types, the type must match the policy's allowed list: `bodyLimits.allowedContentTypes`, at most 32 media ranges (`type/subtype`, `type/*`, `type/*+suffix` such as `application/*+json`, or `*/*`) that replace the default list as a whole (default: form, multipart, JSON, `+json` and `x-amz-json`, XML and `+xml`, SOAP, gRPC, NDJSON, `text/plain`); otherwise it is a finding `body.contentTypeNotAllowed` (score 3, reason `content_type_mismatch`), 415 in strict parsing. The default list accepts the gRPC types on a `GRPCRoute` and where `protocols.grpc` reads the messages; on an `HTTPRoute` they score 3 (no 415 in strict parsing). Operations that declare body types use the `contentType` violation instead |
| JSON without a JSON type | a body (after decompression) of a type without a parser of its own, or without a `Content-Type`, that is one JSON object or array, parses within `limits.json` and has no duplicate keys or keys equal under case folding is inspected as JSON: its members become body fields and names as for `application/json`. For text types `body.raw` still holds the whole body. A byte order mark, UTF-16, UTF-32, invalid UTF-8 and control bytes do not prevent this; when the bytes or the `charset` leave room for another reading, the body is inspected as free text too. Every other body (not JSON, a JSON scalar, a JSON limit, a duplicate or case-variant key) is inspected as free text, and when it begins like a JSON object or array, each string in it is inspected on its own too (not in plain text with one JSON document on each line, as telemetry is sent: that is one text); this check never produces a `parse_error`, `limit_exceeded` or a JSON finding by itself. `application/x-amz-json-*` is a JSON type: it is parsed like `application/json` |
| NDJSON (`application/x-ndjson`, `application/ndjson`, `application/jsonl`) | each non-blank line is a JSON document inspected under `limits.json`, so its members and names are body fields at `/<line>/<member>`, where `<line>` counts the non-blank lines from 0 (`/0/message`); `\r\n` and `\n` end a line. JSON string escapes are decoded, so `\u001b` in a log line is the control character and not the text `\u001b` that rule 920540 matches. Body schemas are not applied to NDJSON bodies. `limits.json.maxArrayLength` also caps the number of lines (`limit_exceeded`), and one line may be at most 1 MiB (`limit_exceeded`, `ndjson.lineTooLong`). A duplicate key or a JSON limit in a line is a hard error as in a JSON body. A line that is not valid JSON is the finding `ndjson.invalidLine` (score 3, once per body; a `parse_error` in strict parsing) and is inspected as free text at `/<line>`, which counts in every mode; a last line cut by a truncated body is not an issue. Case-variant keys follow `limits.json.caseVariantKeys` |
| no structured parser | the text of the body is inspected as free text. Control bytes and invalid UTF-8 do not end it: the text is read once without them and once with a space in their place. Text types are also read as sent. A body above 256 KiB is read once: a text type as sent, another type without these bytes. Values of form fields (`name=value`, separated by `&`) are inspected decoded too, whatever the type. A body that looks like binary data is inspected to its end too, but in parts, because in such data chance looks like an attack: the text at its start, the value of each form field, and each run of text that is too long for chance; the more runs the data has, the longer a run must be. When the whole body is one file of a known format (ZIP and Office files, PDF, PNG, JPEG, GIF, WebP, WAV, AVI, programs, fonts, WebAssembly), findings that come only from the text inside the file are recorded with score 0 in `EnforceKnown` and count in `Strict`. The text at its start and form fields with a plain name, such as `user_id` or `items[0]`, count in every mode (here `;` separates fields too), and virtual patches act in the file as in every other part of the request. Of a Protocol Buffers message, alone or in gRPC frames, each string is inspected on its own, like the values of a JSON object, each field with bytes like a body, and text that goes over the border of a field. See [Binary uploads](#binary-uploads). When the operation's schema for the type is `format: binary`, the body is not scanned; this also holds when the request type is structured (JSON, form, multipart, NDJSON) and the schema comes from a `*/*` or `application/octet-stream` entry ([opaque binary bodies](positive-model.md#opaque-binary-bodies)) |
| multipart file parts | a part is a file part when it has a non-empty `filename` and, if `filename*` is also present, that decodes to a non-empty name; file contents are not inspected (file names and part headers are). A part with other file name parameters (only `filename*`, an empty `filename`, an empty or malformed `filename*`) is still a file part for the schema, and its text is also inspected as the field's value: it counts in every mode, also when the content is a whole file |
| XML encodings | UTF-8, UTF-16 (byte order mark, byte pattern, `charset` or the XML declaration) and ISO-8859-1 are decoded before parsing. Other ASCII-compatible encodings are a parse issue (score 3, `parse_error` in strict parsing) and the body is parsed with markup and ASCII text intact. Encodings that are not ASCII-compatible (UTF-7, UTF-32, EBCDIC) are a `parse_error` |
| XML `DOCTYPE` | only a root element name is accepted. A `DOCTYPE` with an external identifier (`SYSTEM`, `PUBLIC`) or an internal subset is a `parse_error` in every mode (`xml.doctype`, `xml.entityDeclaration`), so external entities and external DTDs are never in play. An ill-formed document is a parse issue (score 3, `parse_error` in strict parsing) and the body is then inspected as raw text |
| JSON keys | duplicate keys are a `parse_error`. Keys of one object that are equal under case folding (`role`, `Role`) are a finding `json.caseVariantKey` (score 3) and a `parse_error` in strict parsing; `limits.json.caseVariantKeys` (`Ignore`, `Score`, `Block`) overrides the default (`reject` in `Strict` mode, `score` otherwise) |

### Binary uploads

A client chooses the bytes and the `Content-Type` of a body, so they do not limit the inspection to its start. You can do
that, where your application really takes files as the whole body:

- List the type in `bodyLimits.allowedContentTypes`, for example `image/*` or `application/x-protobuf`, next to the other
  types you accept. The type then adds no score, and when the body looks like binary data only the text at its start is
  inspected; of a Protocol Buffers message each string. `*/*` and `application/*` do not count as such a list, and
  text types are always inspected as a whole. gRPC types on a `GRPCRoute` need no entry.
- Or declare the body in the OpenAPI specification with `format: binary`: it is then not scanned
  ([opaque binary bodies](positive-model.md#opaque-binary-bodies)).

Do this for routes whose application stores or forwards the bytes, and not where it reads the body as JSON, a form or text
whatever its type.

Without it all text of the body is inspected, and honest files have text that looks like an attack: file names in an
archive, messages in a program, metadata in an image. What happens with findings that come only from the text inside a
file depends on the mode:

| The body | `EnforceKnown` | `Strict` |
|---|---|---|
| one whole file of a known format | recorded: decision `log`, findings with score 0 and the keyword `undeclaredFile` | count, so the request can be refused (a `Content-Type` that is not listed is refused there anyway) |
| other data, also a file of another format, or one that is cut or has something after it | count | count |

`Monitor` and `Shadow` record them as `EnforceKnown` does. This also holds for a file without a `Content-Type`. Before you
switch to `Strict`, look for the keyword `undeclaredFile` in the audit log and list the types you find. Use `Strict` where
no route takes files as the whole body. Where an application reads request bodies as text whatever their type, use `Strict`
or require a `Content-Type`.

The table is about signatures. Virtual patches, your own and those of [CVE rule packs](cve-packs.md), act inside a file as
everywhere: a patch with the action `Block` that matches there refuses the request in `EnforceKnown` and `Strict`.

Outside `Strict` the text inside a file gets at most half of what is left of `timeouts.requestCpuBudget`, virtual patches
first. A file that needs more is not refused for it: the audit log has the finding `body.undeclaredFileUnfinished` with
score 0.

In `multipart/form-data` the content of a file part is not inspected. A part whose file name is missing in `filename`, or is
only in `filename*`, is inspected as a field, so a file sent in this way can be refused in every mode.

## Reasons

Every decision carries a reason. The same names are the `reason` label of the metrics.

| Reason | Kind | Default status |
|---|---|---|
| `static_deny` | hard | policy block status (403) |
| `virtual_patch` | hard (action `Block`), log (action `Log`) | 403 |
| `protocol_violation` | hard | 400 |
| `path_normalization` | hard in strict normalization, otherwise scored | 400 |
| `header_limit` | hard | 431 |
| `body_oversize` | hard (`oversizeAction`) | 413 |
| `limit_exceeded` | hard (arguments, JSON depth, keys, array, string, multipart, decompression) | 400 (413 for decompressed size) |
| `parse_error` | hard | 400 |
| `content_type_mismatch` | scored; hard in strict parsing for a body type outside the allowed list | 403 (415 when hard) |
| `openapi_violation` | scored | 403 |
| `signature_score` | scored | 403 |
| `rate_limited` | hard | 429 with `Retry-After` |
| `ip_reputation`, `geo`, `tls_fingerprint`, `bot_protection`, `file_scan`, `csrf` | hard | 403 |
| `login_protection`, `adaptive_protection` | hard | 429 with `Retry-After` |
| `unauthenticated` | hard, a rule of `accessControl` without a valid token, or a request to an endpoint of `webhooks` without a valid signature | 401 |
| `access_denied` | hard | 403, also for a webhook delivered twice; 429 with `Retry-After` for `accessControl.enumeration` |
| `content_policy`, `response_violation` | hard | 403 |
| `unmapped` | baseline policy decides; set only for the `FailClosed` unmapped action | 503 |
| `budget_exceeded`, `overloaded`, `internal_error` | failure mode | 503 (closed) or allow (open) |
| `no_snapshot` | data-plane `snapshot.noSnapshotAction` (no policy is known yet) | `gateway` (default): the gateway's own fail mode for the route; 503 (`FailClosed`) or allow |
| `allowed` | | |

## Budgets

Every request has a CPU budget (`timeouts.requestCpuBudget`, default 50 ms). It counts the CPU time of the request's
own evaluation, measured with the evaluating thread's CPU clock, plus scanned bytes and regular-expression calls in
proportion. Each full 64 KiB of a body adds a fifth of the budget: with the default, a request with a body of 1 MiB
has 210 ms. Of a compressed body, the decompressed bytes count, but at most four times the bytes received: 1 MiB that
came as 100 KiB has 110 ms. An evaluation never runs past the [message deadline](failure-modes.md), which does not
grow. Time a request spends waiting for the CPU while other requests run is not charged. A much larger wall-clock
ceiling (data-plane setting `evaluation.wallCeilingMillis`, default 1 s) stops an evaluation that makes no progress.
Exhausting either gives `budget_exceeded` and the [failure mode](failure-modes.md).

The evaluation looks at the time after at most 32 KiB of scanned text, after 64 smaller steps, and inside every scan
that can take longer: the SQL and XSS detectors, regular expressions, phrase searches, JSON, XML and schema checks,
and the checks of a response body. An evaluation therefore ends within a few milliseconds after its budget. After a
call of a detector or a response processor of an extension the time is looked at again.

The data plane evaluates at most one request per available CPU at a time (`evaluation.maxConcurrent`); the others
wait in a bounded queue. A request that finds the queue full, or waits longer than `evaluation.queueTimeoutMillis`,
gets `overloaded` and the failure mode.
Regular expressions on the hot path are linear-time, so a crafted input cannot make matching take exponential time.
