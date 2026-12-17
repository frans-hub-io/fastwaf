# False positives on browser traffic

This page states how often FastWAF 0.1 with its default profile blocks legitimate requests, how that was measured,
and what the number does not tell you. The 0.1 target was at most 1 % of legitimate requests blocked on this corpus
(requirement FW-T2). **The FW-T2 target of at most 1 % is not met in 0.1.** It stays the target for a later release
and will be measured on a corpus that was not used for tuning.

## Results

Default profile: `mode: enforce-known`, embedded CRS v4.31.0 at paranoia level 1 for detection and blocking,
inbound threshold 5, every limit and every other setting at its default, including the
[defaults for browser traffic](../concepts/signatures.md#defaults-for-browser-traffic). No OpenAPI document, no
exclusions. Measured on 2026-12-17 on the release build of the 0.1.0 release candidate `0.1.0-rc.5` (the
`linux/amd64` binary of the release build script, not a development build).

| Measurement | 0.1 default profile (0.1.0-rc.5) | Earlier default (rc.4) |
|---|---|---|
| Legitimate requests answered 403 by FastWAF (the corpus's own rule: blocked = 403) | **67 826 of 1 040 242 = 6.52 %** | 164 202 = 15.78 % |
| Legitimate requests blocked by FastWAF with any status (403, 400, 413, 431, 503) | **69 524 = 6.68 %** | 194 537 = 18.70 % |
| Malicious requests of the same project blocked (403) | **68 186 of 73 924 = 92.24 %** | 68 186 = 92.24 %, the same requests |
| CRS regression tests (go-ftw), paranoia level 1, rule families 913–942: tests passed | 1 611 of 1 759 = 91.6 %; 98.3 % without the 120 documented expected failures | the same |
| CRS regression tests, paranoia level 2, the same families | 2 595 of 2 849 = 91.1 %; 98.1 % without the 203 expected failures | the same |
| CRS regression tests, all families in the run, paranoia level 1 / 2 | 2 803 of 3 136 = 89.4 % (98.4 % without 287 expected failures) / 4 128 of 4 583 = 90.1 % (98.2 % without 380) | the same |
| Blocking, not only detection: CRS tests that expect a rule to fire and whose request FastWAF blocked, level 1 / 2 | 2 170 of 2 389 = 90.8 % / 3 283 of 3 541 = 92.7 % | the same tests blocked |
| GoTestWAF score, paranoia level 1 / 2 | 59.70 / 65.03 | 59.70 / 65.03 |

The FastWAF-blocked statuses other than 403 in the first table: 1 306 × 400 (`parse_error`, `limit_exceeded`),
329 × 413 (body over 1 MiB), 37 × 503 (scan budget and load shedding), 26 × 431 (a header over 16 KiB). In the
earlier default, 28 699 requests were 431 because one cookie header exceeded the then 8 KiB limit. The 503s depend on
time and load, so a few requests move between 503 and 403 or 200 from run to run; apart from these and a few
connection errors on bodies over 1 MiB, every request gets the same decision in every run.

**Through Envoy Gateway.** The same corpus through Envoy Gateway v1.10.0 (Envoy 1.40.2) in a Kubernetes test cluster,
with the 0.1.0-rc.5 Enterprise image (the same engine and defaults) and one data-plane pod limited to one CPU, sent by
four clients from a pod: **67 824 × 403 = 6.52 %**, **69 649 blocked with any status = 6.70 %**, malicious set
68 186 = 92.24 %. The difference from the table is load: the pod answered 161 requests with 503 (146 shed, 15 over
the scan budget), 20 of which the unloaded run blocked with 403. Not counted as FastWAF blocks there: 10 241 × 307 and
1 722 × 400 from Envoy, and 271 × 500 from the test backend (it rejects a `delay` query parameter without a unit).

The go-ftw "passed" columns count whether the expected rule fired (detection); the blocking row counts whether the
test request was actually answered with a block. Of the 219 level-1 tests that expect a rule and are not blocked,
93 are protocol-enforcement tests (920: rules that score below the threshold on their own, expected failures, and
requests the gateway rejects or changes first), 40 session-fixation tests (943, expected failures), 59 tests of
response-side rules (95x; FastWAF 0.1 inspects requests only) and 15 initialization tests (901). Expected failures
are listed in `rules/crs/v4.31.0/ftw-overrides.yaml` ([CRS conformance harness](../operations/crs-ftw.md)).

Between the earlier default and 0.1, no CRS regression test that was blocked stopped being blocked at paranoia level 1
or 2, and the malicious corpus is blocked request for request the same. One negative CRS test changed from block to
allow at level 2: 934220-5, a harmless JSON body sent as `text/plain` that must not match 934220; the earlier default
blocked it as a false positive.

## Corpus

The legitimate set of the [waf-comparison-project](https://github.com/openappsec/waf-comparison-project) (open-appsec):
1 040 242 requests in 692 recordings of browser sessions on 185 public websites in 12 categories, published as JSON.
It is browser traffic, not API traffic: page loads, static assets, analytics and advertising beacons, bot-manager
sensor posts and other third-party collectors that a site's own WAF would often never see, cookies set by many
vendors, and no OpenAPI documents. A WAF protecting an API with a declared OpenAPI model sees different traffic.

**In-sample disclosure.** The defaults for browser traffic, in particular the list of vendor cookies whose values are
not scanned, were chosen by looking at the false positives on this same corpus. The 0.1 number is therefore not an
independent estimate of the false-positive rate on other traffic. The rule for the list was: cookies written and
read by a third-party script or edge service (bot manager, analytics, consent string, ad server), never cookies an
application reads.

### Spread over recordings

False positives are concentrated. The corpus has no published site key, so the distribution is given per recording
file (692) and per approximate site group (572 groups; the file name without year, recorder and activity suffixes, a
heuristic that still splits some sites):

| 403 rate | Median | 90th percentile | Maximum | With no block | Above 1 % | Above 10 % |
|---|---|---|---|---|---|---|
| per recording, 0.1 | 2.12 % | 16.49 % | 94.56 % | 88 of 692 | 469 | 107 |
| per site group, 0.1 | 2.03 % | 17.03 % | 94.56 % | 68 of 572 | 389 | 92 |
| per recording, earlier default | 3.87 % | 40.36 % | 99.97 % | 74 of 692 | 525 | 212 |

The ten site groups with the most 403s hold 25 % of them: finishline 3 927 of 4 153 requests, airbnb 2 162 of
4 940, jcrew 1 862 of 2 347, britishairways 1 640 of 2 654, prettylittlething 1 387 of 1 517, potterybarn 1 327 of
2 910, lazboy 1 308 of 1 640, macys 1 180 of 4 032, aliexpress 1 140 of 2 978, itch 1 034 of 1 407.

### What remains

The largest causes of the remaining 403s (a request can have several):

| Cause | Requests |
|---|---|
| Akamai Bot Manager sensor posts: JSON member `sensor_data` in a `text/plain` body on a random path (rules 932130, 933180, 934200, 941100, 942190 and others); decides 7 947 blocks alone | 8 713 |
| Other cookies with encoded JSON or SQL-like values (942550, 942100; for example `fw_utm`, `_pt`, `__za_cd_*`, `WSGEO`, `SEED`, `NID`) | 19 610 |
| Java session cookies with `!` separators (932330 on WebLogic `JSESSIONID`, `FNL_RISKIFIED_ID`, `BASessionA`) | 7 393 |
| Cookie headers that contain a line break (921140); probably an artefact of how the corpus was recorded, kept in the count | 5 833 |
| Non-printable characters in text bodies (920270) | 4 497 |
| GraphQL request bodies (932235, 942290 and others on the body member `query`) | 3 399 |
| IAB US privacy string in the query (942100 on `us_privacy`, `sst.us_privacy`) | 2 812 |
| URLs in query parameters ending in `?` (931120, for example on `url`, `dl`) | 1 965 |

All of these are fields that applications can own, so FastWAF does not exclude them by default. The
[known false positives](../operations/tuning-exclusions.md#known-false-positives-of-the-default-profile) page gives
exclusions for the common ones. Even if no cookie were scanned at all, 45 396 requests (4.36 %) would still be
blocked by findings elsewhere, so the target needs more than further cookie defaults.

## Method

- **Gateway.** Envoy 1.40.2 in front of the FastWAF 0.1.0-rc.5 data plane over ext_proc, configured the way Envoy
  Gateway configures it for a FastWAF policy (request headers and buffered request body sent to FastWAF, path
  normalization, escaped-slash redirect, listener and cluster buffers of 2 MiB as for a 1 MiB body limit). The
  backend is a local echo server that answers 200.
- **Sending.** Every request of every JSON file, once, with its recorded method, URL, headers and body, as the
  waf-comparison-project's own sender does: the recorded `Host` is replaced by the gateway's host name, and
  `Connection`, `Content-Length` and `Transfer-Encoding` are dropped and set by the client. Four parallel clients.
- **Counting.** The denominator is every request sent (1 040 242). A response is counted as FastWAF's when it has
  FastWAF's block-response headers (`x-request-id`, `cache-control: no-store`) and FastWAF's body, either
  `application/problem+json` or the HTML block page served for `Accept: text/html`; answers to `HEAD` have no body
  and are attributed by their headers. The client-side counts of 403, 400, 431 and 503 match the data plane's
  request counters exactly.
  Requests Envoy answered itself are in the denominator and are not FastWAF blocks: 10 241 × 307 (escaped-slash
  redirect), 1 715 × 400, 3 × 431; 73 requests got no answer after three tries.
- **Malicious set.** The project's malicious set (73 924 requests in 7 files) sent the same way; blocked = 403.
- **CRS regression tests.** go-ftw 2.7.0 with the CRS v4.31.0 regression tests through the same gateway, the tests of
  rules at paranoia level N or lower, detection and blocking at level N
  ([CRS conformance harness](../operations/crs-ftw.md)); the blocking row compares the decision FastWAF logged for each
  test's request.
- **GoTestWAF** at commit 5daeba0 with its default test cases through Envoy Gateway in the test cluster (0.1.0-rc.5
  Enterprise image), a catch-all route, the default profile at paranoia level 1 and 2.

The earlier-default column was measured with the same harness and the 0.1.0-rc.4 policy defaults.

The scripts that send the corpus and count the outcomes, with the steps to download it and reproduce these numbers
locally or through a gateway in a cluster, are in
[`bench/false-positives`](https://github.com/frans-hub-io/fastwaf/tree/main/bench/false-positives) of the repository.

## Context: Coraza with the CRS

For orientation only, not as a comparison: Coraza v3.8.2 with CRS v4.31.0 at paranoia level 1 (inbound threshold 5,
`coraza.conf-recommended`, no exclusions) on the same corpus blocks an estimated **26.5 %** of the legitimate requests
with 403 (26.8 % with any block) and 91.70 % of the malicious set. The legitimate figure is an estimate from the first
199 771 requests in file order, sent in full, plus a deterministic 20 % hash sample of the remaining 840 471 (167 998
requests, weight 5.003). It is the untuned CRS: its largest causes are rule 920420 on `text/plain` and other body
types the CRS does not allow by default and rule 932270 on the Akamai `_abck` cookie, both of which the FastWAF
defaults above handle. A CRS deployment with equivalent exclusions was not measured, so no ratio between the two
numbers should be read as a property of either engine.

## Reading the number

- A false positive in this corpus is a request that a real browser sent to a real site. On your traffic the rate
  depends on which of these patterns your applications produce; run new policies in `monitor` mode first
  ([First policy](../getting-started/first-policy.md)) and tune with narrow exclusions.
- The 403 rate follows the corpus's own rule. For an operator any block is a false positive, so both are given.
