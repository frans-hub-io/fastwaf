# go-ftw run against the data plane

`run.sh` runs the OWASP CRS regression tests with [go-ftw](https://github.com/coreruleset/go-ftw)
through a real Envoy configured the way Envoy Gateway configures it (ext_proc filter disabled in
the HTTP connection manager and enabled per route, route names `httproute/<ns>/<name>/rule/<i>/...`,
`BUFFERED_PARTIAL` request bodies with a 32 KiB listener buffer, `failure_mode_allow: false`),
to the FastWAF data plane over ext_proc, and on to an echo backend (`echo.py`).

The data plane loads a snapshot built by `fastwaf snapshot build` from a dev policy with the
embedded CRS v4.31.0 rule set, detection at `FTW_DETECTION_PL` (default 4) and blocking at
`FTW_BLOCKING_PL` (default 4), no OpenAPI, and test mode on (FW-R83).

## How go-ftw sees which rules fired

go-ftw sends a marker request with an `X-CRS-Test: <stage id>` header before and after each test
stage and reads the WAF log between the two marker lines. In test mode the data plane writes an
audit line for every request, allows included, with the header value in `ftwMarker` and, under
the literal header name, in `x-crs-test` (go-ftw looks for a line holding both the header name
and the stage id), and the matched rules in `findings[].rule`. The audit stream goes to
`waf.log` unchanged; `run.sh` sets `custom_log_id_regex: '"rule":"(\d+)'` so go-ftw reads rule
ids from the findings.

## Inputs

| Variable | Required | Meaning |
|---|---|---|
| `FASTWAF_BIN` | yes | `fastwaf` binary (release build recommended) |
| `FASTWAF_ENVOY_BIN` | yes | Envoy 1.40.x binary |
| `FTW_BIN` | yes | go-ftw binary (v2.7.0 was used; verify the release checksum file) |
| `CRS_TESTS_DIR` | yes | `tests/regression/tests` of CRS v4.31.0 (commit `af4996c059bb1bdfc269f685b5c816d33027f242`) |
| `FASTWAF_CRS_BIN` | no | `fastwaf-crs` binary; when set, `fastwaf-crs ftw-report` writes `summary.txt` |
| `FTW_DETECTION_PL`, `FTW_BLOCKING_PL` | no | paranoia levels, default 4 and 4 |
| `FTW_OUT_DIR` | no | output directory, default a new temporary directory |
| `FTW_INCLUDE`, `FTW_EXCLUDE` | no | go-ftw test id regular expressions (`-i`, `-e`) |
| `FTW_OVERRIDES` | no | expected failures, default `rules/crs/v4.31.0/ftw-overrides.yaml` |
| `PYTHON` | no | Python 3 interpreter for the echo backend and port selection, default `python3` |

`curl` must be on `PATH`.

```sh
FASTWAF_BIN=target/release/fastwaf FASTWAF_CRS_BIN=target/release/fastwaf-crs \
FASTWAF_ENVOY_BIN=/path/to/envoy FTW_BIN=/path/to/ftw \
CRS_TESTS_DIR=/path/to/coreruleset/tests/regression/tests \
FTW_BLOCKING_PL=1 scripts/ftw/run.sh
```

## Output

`FTW_OUT_DIR` holds the generated policy, snapshot, data-plane, Envoy and go-ftw configuration,
`waf.log` (the audit stream go-ftw reads), the component logs, `ftw-results.json` (go-ftw JSON
with the rules found per stage) and, with `FASTWAF_CRS_BIN`, `summary.txt`:

- outcomes per CRS test family: passed, failed, expected failures (failed and listed in
  `ftw-overrides.yaml`), unexpected passes (listed but passed), skipped or ignored;
- unexpected failures by cause and the most missed and most falsely hit rules;
- the expectation tally from the log next to the offline replay (`fastwaf-crs replay`) and the
  rule-level comparison of misses.

`ftw-overrides.yaml` is not passed to go-ftw: go-ftw 2.7.0 replaces the output of an overridden
stage with the override's `output`, which is empty there, so listed tests would pass without
being checked. The report applies the list instead.

The response-side tests `959100-*` and `980170-*` are ignored: they use `retry_once`, and when a
retried stage fails again go-ftw 2.7.0 stops the whole run without writing results. FastWAF
0.1 does not inspect responses.
