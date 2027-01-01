# Signatures and paranoia levels

Signatures detect known attack patterns: SQL injection, cross-site scripting, remote code execution, local and
remote file inclusion, protocol attacks, scanners and more.

## Rule sets

| Rule set | Where it comes from |
|---|---|
| `crs-v4` (default, built in) | OWASP Core Rule Set v4.31.0 translated to the [native rule format](../reference/rule-format.md); embedded in the binary |
| your own | [`FastWafRuleSet`](../reference/configuration-objects.md#fastwafruleset) objects of type `Signatures`, referenced with `signatures.ruleSetRefs` (up to 8) |

Rules for known vulnerabilities in protected products are not signatures: they ship as
[CVE rule packs](cve-packs.md), which run as virtual patches and are not affected by the tuning on this page.

FastWAF does not run SecLang at runtime. The CRS is translated offline by a development tool, and the
translated rules are committed with attribution (`rules/crs/v4.31.0/NOTICE`). This keeps the data path free of an
interpreter, and rule changes are reviewable as data.

### What is translated

233 of the 295 request-side detection rules of CRS v4.31.0 are translated (69 of them with a documented
difference); 62 are not. The rest, and everything the translation changed, are listed with a reason in
`rules/crs/v4.31.0/testoverride.yaml`. Response-side rules are not part of 0.1: FastWAF 0.1 does not inspect
responses.

Four groups of paranoia level 1 are not among the translated rules. Use these settings instead:

| Group of the CRS | Rules | What to use |
|---|---|---|
| allowed methods | 911100 | an OpenAPI specification in `Strict` mode, or a [static rule](../reference/fastwafpolicy.md#staticrules) with `match.methods` and the action `Block` |
| restricted file extensions | 920440 | a static rule with a `match.paths` entry of the type `RegularExpression`, for example `(?i).*[.](bak\|config\|ini\|log\|sql)` (the pattern must match the whole path), or a specification in `Strict` mode |
| restricted request headers | 920450 | a static rule with `match.headers` for each header the application must not get: type `RegularExpression`, value `.*` |
| session fixation | 943110, 943120 | a specification in `Strict` mode, which refuses undeclared query parameters; let the application accept session identifiers only from cookies and renew them at sign-in |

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

## Defaults for browser traffic

Four defaults keep ordinary browser traffic from scoring as an attack. They were chosen on the waf-comparison-project
legitimate corpus (1 040 242 requests from 185 sites), so that corpus is not an independent test of them; the
measured effect, the remaining false positives and the method are in
[False positives on browser traffic](../benchmarks/false-positives.md). None of them makes FastWAF stop blocking a
CRS regression test or a request of the malicious corpus that it blocked before.

| Default | Setting | Why |
|---|---|---|
| Values of well-known third-party vendor cookies are not scanned as cookies when they have the vendor's format | `signatures.inspectVendorCookies: false` | Bot-manager, analytics and consent cookies (Akamai `_abck`, `ak_bmsc`, `bm_sz`, `bm_sv`, `bm_mi`; Mixpanel `mp_<project>_mixpanel`; IAB `usprivacy`; Xandr `anj`; Parse.ly `_parsely_session`, `_parsely_visitor`, `_parsely_slot_click`) are written and read by the vendor, not by your application. Their formats look like attacks: `_abck` carries `~-1~` separators that rule 932270 reads as shell tilde expansion, Mixpanel stores URL-encoded JSON that rule 942550 reads as JSON-based SQL injection. A value is skipped only when it has the format of the vendor that sets that cookie, checked strictly per vendor: character set, structure (for example 32 hex digits and `~`-separated base64 fields for Akamai, `1` and three of `Y`, `N`, `-` for `usprivacy`, a percent-encoded JSON object without markup, quote or shell characters for Mixpanel and Parse.ly) and at most 4 KiB. None of the accepted formats contains a comma, semicolon, space or quote, so a value that another cookie parser would split into more cookies is never skipped. A value of any other shape under one of these names is scanned like every other cookie. The names are still scanned, a cookie that an OpenAPI operation declares is scanned as usual, and the rules that read every request header value (Java and Log4Shell 944 rules, 941110, 941120, 933100, 942480, 932390, among others) still read these values, as the header field `cookie:vendor`: the CRS excludes the `Cookie` header from the rules that read the cookies one by one, so the raw header is not read by them |
| A body that is one JSON document is inspected as JSON, whatever its type | built in | Browsers send analytics beacons (`navigator.sendBeacon`) and other CORS-simple requests as `text/plain`, often with a JSON document inside. Scanned as one string, the document's quotes, braces and keys together look like JSON-based SQL injection. When the whole body (after decompression) is one JSON object or array that parses within `limits.json`, and has no duplicate keys or keys equal under case folding, its keys and values are inspected and scored as for `application/json`; rules on the raw body still see the whole body of a text type. The same holds for every type without a parser and for a body without `Content-Type`. Every other such body is inspected and scored as free text, and failing the JSON check never causes a `parse_error`, `limit_exceeded` or 400 by itself. A body inspected as free text that contains JSON string escapes is inspected twice: as sent and with the escapes decoded (`\t`, `\n`, `\/`, `\uXXXX` and the others), so a backend that parses the body as JSON whatever its type cannot be sent a payload the signatures only see escaped. Each string of a body that begins like JSON and does not pass the check is inspected on its own as well. Control bytes and invalid UTF-8 do not end the text, also in a body that looks like binary data ([pipeline](pipeline.md#binary-uploads)) |
| `text/plain` is an allowed body type | built-in `bodyLimits.allowedContentTypes` | so that such bodies do not score `body.contentTypeNotAllowed` |
| NDJSON (`application/x-ndjson`, `application/ndjson`, `application/jsonl`) is an allowed body type | built-in `bodyLimits.allowedContentTypes` | the body has its own parser and is inspected line by line, so its type is not scored; a policy list replaces the built-in one, add the NDJSON types to it when it should keep accepting them |
| One header may be 16 KiB | `limits.maxHeaderBytes` | tracking and bot-manager cookies make `Cookie` headers above 8 KiB common |

These cookie exclusions add to those the CRS itself ships in `REQUEST-999-COMMON-EXCEPTIONS-AFTER` (Google Analytics
`_ga`, Google Ads `__gads`, Prebid `pbjs-*`, Matomo `_pk_ref` and others), which the translated rules keep.

If your application reads one of the listed cookies, set `signatures.inspectVendorCookies: true` for its policy or
declare the cookie in the operation's OpenAPI parameters. For the false positives these defaults do not remove, see
[Known false positives](../operations/tuning-exclusions.md#known-false-positives-of-the-default-profile).

## Transforms and targets

Each rule says which parts of the request it looks at (targets such as `query.values`, `body.freeText`,
`headers.values:referer`) and which transformations are applied first (`urlDecodeUni`, `lowercase`, ...).
Transform chains are applied once per field and memoized. The full list is in [Native rule format](../reference/rule-format.md).
