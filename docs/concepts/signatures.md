# Signatures and paranoia levels

Signatures detect known attack patterns: SQL injection, cross-site scripting, remote code execution, local and
remote file inclusion, protocol attacks, scanners and more.

## Rule sets

| Rule set | Where it comes from |
|---|---|
| `crs-v4` (default, built in) | OWASP Core Rule Set v4.31.0 translated to the [native rule format](../reference/rule-format.md); embedded in the binary |
| your own | native rule files in a ConfigMap, referenced with `signatures.ruleSetRefs` (up to 8) |

Rules for known vulnerabilities in protected products are not signatures: they ship as
[CVE rule packs](cve-packs.md), which run as virtual patches and are not affected by the tuning on this page.

FastWAF does not run SecLang at runtime. The CRS is translated offline by a development tool, and the
translated rules are committed with attribution (`rules/crs/v4.31.0/NOTICE`). This keeps the data path free of an
interpreter, and rule changes are reviewable as data.

### What is translated

233 of the 295 request-side detection rules of CRS v4.31.0 are translated (66 of them with a documented
difference). The rest, and everything the translation changed, are listed with a reason in
`rules/crs/v4.31.0/testoverride.yaml`. Response-side rules are not part of 0.1: FastWAF 0.1 does not inspect
responses.

CRS conformance is measured with the CRS regression suite and go-ftw; see [CRS conformance harness](../operations/crs-ftw.md).

## Rule families

`sqli`, `xss`, `rce`, `lfi`, `rfi`, `protocol`, `scanner`, `php`, `java`, `generic`, `custom`.
Switch families on and off with `signatures.families`, for example `{php: false, java: false}` for a service
that runs neither. Disable single rules with `signatures.disabledRules`.

## Detectors

SQL injection and XSS use a native Rust port of the libinjection tokenizer in addition to regular expressions.
Rules reference it with `detect: sqli` or `detect: xss`.

## Paranoia levels

Each rule has a paranoia level from 1 to 4. Higher levels catch more but produce more false positives.

| Setting | Meaning |
|---|---|
| `signatures.detectionParanoia` | rules up to this level run and their findings are logged |
| `signatures.blockingParanoia` | only rules up to this level **count toward the threshold**; findings of higher-level rules are logged with `counted: false` |

`blockingParanoia` must not exceed `detectionParanoia`. Both default to 1. A common rollout is
`detectionParanoia: 2`, `blockingParanoia: 1`: you see what level 2 would find, without blocking on it. Raise
`blockingParanoia` when the logs show that level 2 is quiet for your traffic.

## Scored, not absolute

A single rule hit does not automatically block: it adds to an anomaly score, and the request is blocked when the
score reaches the threshold. See [Scoring](scoring.md).

## Transforms and targets

Each rule says which parts of the request it looks at (targets such as `query.values`, `body.freeText`,
`headers.values:referer`) and which transformations are applied first (`urlDecodeUni`, `lowercase`, ...).
Transform chains are applied once per field and memoized. The full list is in [Native rule format](../reference/rule-format.md).
