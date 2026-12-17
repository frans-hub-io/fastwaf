# Scoring

FastWAF uses anomaly scoring, as the OWASP CRS does. Findings add points; the decision is made once, after all
findings are known (or earlier with early blocking).

## Points

| Finding | Points |
|---|---|
| signature, severity `critical` | 5 |
| signature, severity `error` | 4 |
| signature, severity `warning` | 3 |
| signature, severity `notice` | 2 |
| OpenAPI violation | `openapi.violationScores.<class>` (default 5) |

One signature finding is counted per rule per request (the first matching field). Findings of rules above
`blockingParanoia` are logged but add nothing, and so are findings in a `text/plain` request body unless
`signatures.scoreTextPlainBodies` is set or an OpenAPI operation declares the body type (see
[Defaults for browser traffic](signatures.md#defaults-for-browser-traffic)).

## Threshold

`signatures.inboundThreshold` (default 5, range 1 to 1000). A request whose total score is **at or above** the
threshold is blocked. With the default, one critical signature hit or one OpenAPI violation blocks; two
`warning` findings (3 + 3) block; one `notice` (2) does not.

Raise the threshold to tolerate more noise; lower it to be stricter. Prefer [exclusions](../operations/tuning-exclusions.md)
for a known false positive over raising the threshold for everyone.

## Early blocking

With `signatures.earlyBlocking: true` a request is blocked after the header phase when the score already
reaches the threshold, so the body is not read. Without it, the decision waits for the body.

## Hard failures bypass scoring

Protocol violations, limit and parse errors, static deny rules, `block`-stage virtual patches and rate limits
block immediately with their own status; they do not depend on the threshold.

## What the decision looks like

| Score | Mode `enforce-known` / `strict` | Mode `monitor` |
|---|---|---|
| 0 | allow | allow |
| above 0, below threshold | allow, audit event `action: log` | same |
| at or above threshold | block, `reason: signature_score` or `openapi_violation` | allow, audit event `action: log`, `wouldBe: block` |

`fastwaf_anomaly_score` is a histogram of the final score per policy; `fastwaf_rule_hits_total` counts rule hits with
a `counted` label.
