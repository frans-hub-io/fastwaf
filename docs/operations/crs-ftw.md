# CRS conformance harness

FastWAF measures its CRS translation with the CRS regression tests and [go-ftw](https://github.com/coreruleset/go-ftw).
The harness is `scripts/ftw/run.sh`; it is a development and release check, not part of a deployment.

## What it does

`run.sh` starts an Envoy configured the way Envoy Gateway configures it (ext_proc filter enabled per route,
`BUFFERED_PARTIAL` request bodies, a 32 KiB listener buffer, fail closed), the FastWAF data plane with a development
snapshot, and an echo backend. go-ftw sends the CRS regression tests through Envoy and reads which rules fired from
the audit log.

The data plane runs with **test mode** on (`testMode.enabled` and `testMode.ftwMarkers`): it logs an audit line for
every request, allows included, with `ftwMarker` set from the `X-CRS-Test` request header. **Never enable test mode in
production**: it logs every request.

## Inputs

| Variable | Required | Meaning |
|---|---|---|
| `FASTWAF_BIN` | yes | the `fastwaf` binary (release build recommended) |
| `FASTWAF_ENVOY_BIN` | yes | Envoy 1.40.x binary |
| `FTW_BIN` | yes | go-ftw binary (v2.7.0 was used) |
| `CRS_TESTS_DIR` | yes | `tests/regression/tests` of CRS v4.31.0 (commit `af4996c059bb1bdfc269f685b5c816d33027f242`) |
| `FASTWAF_CRS_BIN` | no | `fastwaf-crs` binary; writes `summary.txt` |
| `FTW_DETECTION_PL`, `FTW_BLOCKING_PL` | no | paranoia levels, default 4 and 4 |
| `FTW_OUT_DIR` | no | output directory |
| `FTW_INCLUDE`, `FTW_EXCLUDE` | no | go-ftw test id regular expressions |
| `FTW_OVERRIDES` | no | expected failures, default `rules/crs/v4.31.0/ftw-overrides.yaml` |
| `PYTHON` | no | Python 3 interpreter, default `python3` |

`curl` must be on `PATH`.

```sh
FASTWAF_BIN=target/release/fastwaf FASTWAF_CRS_BIN=target/release/fastwaf-crs \
FASTWAF_ENVOY_BIN=/path/to/envoy FTW_BIN=/path/to/ftw \
CRS_TESTS_DIR=/path/to/coreruleset/tests/regression/tests \
FTW_BLOCKING_PL=1 scripts/ftw/run.sh
```

## Output

The output directory holds the generated policy and configurations, `waf.log` (the audit stream), component logs,
`ftw-results.json` and, with `FASTWAF_CRS_BIN`, `summary.txt`: outcomes per CRS test family, expected failures,
unexpected passes, and unexpected failures by cause.

## Reading the results

- **Expected failures** are tests of rules that FastWAF does not translate or translates with a difference. They are
  listed in `rules/crs/v4.31.0/ftw-overrides.yaml` and, with reasons, in `testoverride.yaml`. The report applies
  the list itself (go-ftw 2.7.0 would otherwise treat an overridden stage as passed).
- **Unexpected failures** are regressions or gaps: a rule did not fire, a request was changed by the gateway
  (for example Envoy normalizes or rejects some malformed requests before FastWAF sees them), or a false hit.
- The response-side tests (`959100-*`, `980170-*`) are ignored: FastWAF 0.1 does not inspect responses.

## Reference result

Detection at paranoia level 4 against CRS v4.31.0 with rule set 4.31.0-fw.4: 5322 tests run; 4849 passed;
79 unexpected failures; the other 394 are expected failures from rules that are not translated or differ. About 45 of the
unexpected failures are caused by Envoy itself (malformed headers dropped, HTTP/1.0, stripped `Connection`). With detection
at level 1, 3248 tests pass; most of the others test rules of higher levels.
