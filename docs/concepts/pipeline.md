# Request pipeline

The data plane runs each request through the same ordered steps. A hard failure ends the request at once; scored
findings are added up and decided at the end.

| Step | Phase | What happens | Outcome |
|---|---|---|---|
| 0 | headers | Parse the path and query; normalize the path; parse cookies; collect protocol facts | facts; hard errors with strict normalization |
| 1 | headers | Static rules: deny (CIDR, method, path, header) blocks; allow skips steps 4 to 7 | `static_deny`, or inspection skipped |
| 2 | headers | Virtual patches and [CVE rule packs](cve-packs.md), before routing; not skipped by a static `allow` | `virtual_patch` |
| 3 | headers | Protocol checks, header limits, local rate limits | hard reasons |
| 4 | headers | Route match against the OpenAPI model; validate path, query, header and cookie parameters and security presence | violations (scored) |
| 5 | headers | Signatures on header-side free-text fields | findings (scored) |
| 5a | headers | Early blocking, if enabled and the score already reaches the threshold | block |
| 6 | body | Body limits, decompression, content-type check; streaming parse and schema validation | hard errors or violations |
| 7 | body | Signatures on free-text body fields; body-level detectors | findings (scored) |
| 8 | end | Exclusions suppress findings (kept in the log with `excludedBy`) | |
| 9 | end | Anomaly score is the sum of counted findings and violation scores; decision per mode | verdict |

A request whose headers end the stream (no body) is decided after step 5. A policy without body inspection also
decides after step 5. Body presence comes from the gateway's end-of-stream flag, never from `Content-Length` or
`Transfer-Encoding`, so HTTP/2 and HTTP/3 bodies without a length are handled.

!!! note "Static allow is limited"
    A static `allow` rule skips route validation and signatures, but never the protocol checks or the limits.

## Normalization

FastWAF normalizes the path itself, independent of the gateway's settings: it decodes `%XX` once, removes dot
segments, merges repeated slashes and keeps case. `%2F` is never turned into a separator. With
`normalization.strict: true` (the default in `strict` mode) double encoding, overlong or invalid UTF-8,
NUL, backslash and encoded slash are blocked (`path_normalization`); otherwise they are scored findings.

Query strings split on `&` only; names and values are decoded once; duplicates are kept; the number of arguments
is limited by `limits.maxArgs`.

## Protocol checks

These are hard failures (`protocol_violation`, 400): more than one `content-length`; `content-length` together
with `transfer-encoding`; `host` and `:authority` both present and different; header names outside the RFC 9110
token set; values with CR, LF or NUL; more than one `content-type`; a `transfer-encoding` other than `chunked`.

The content type decides the parser; it is never sniffed. A body that does not parse as its declared type is a
`parse_error` (400), never silently allowed.

## Reasons

Every decision carries a reason. The same names are the `reason` label of the metrics.

| Reason | Kind | Default status |
|---|---|---|
| `static_deny` | hard | policy block status (403) |
| `virtual_patch` | hard (stage `block`), log (stage `count`) | 403 |
| `protocol_violation` | hard | 400 |
| `path_normalization` | hard in strict normalization, otherwise scored | 400 |
| `header_limit` | hard | 431 |
| `body_oversize` | hard (`oversizeAction`) | 413 |
| `limit_exceeded` | hard (arguments, JSON depth, keys, array, string, multipart, decompression) | 400 (413 for decompressed size) |
| `parse_error` | hard | 400 |
| `content_type_mismatch` | scored | 403 |
| `openapi_violation` | scored | 403 |
| `signature_score` | scored | 403 |
| `rate_limited` | hard | 429 with `Retry-After` |
| `unmapped` | baseline policy decides; set only for the `failClosed` unmapped action | 503 |
| `budget_exceeded`, `internal_error`, `no_snapshot` | failure mode | 503 (closed) or allow (open) |
| `allowed` | | |

## Budgets

Every request has a CPU budget (`timeouts.requestCpuBudget`, default 50 ms) charged for scanned bytes and
regular-expression calls. Exhausting it gives `budget_exceeded` and the [failure mode](failure-modes.md).
Regular expressions on the hot path are linear-time, so a crafted input cannot make matching take exponential time.
