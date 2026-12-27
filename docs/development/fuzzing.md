# Fuzzing

Every parser that handles untrusted input has a cargo-fuzz target that calls the same function the data plane or the
controller calls, with the product's size limits. Targets live in `crates/<crate>/fuzz/fuzz_targets/`; small seed
files are in `crates/<crate>/fuzz/corpus/<target>/` and dictionaries next to `Cargo.toml`.

| Crate | Targets | Covers |
|---|---|---|
| `fastwaf-engine` | `path_normalize`, `form_body`, `multipart_body`, `json_stream`, `xml_body`, `decompress`, `text_plain_body` | path normalizer, query and urlencoded form bodies, multipart bodies, streaming JSON validation, XML bodies, gzip, deflate and br request bodies, `text/plain` bodies through the pipeline with the CRS (JSON sniffing never errors, never weaker than `application/json`) |
| `fastwaf-openapi` | `openapi_json`, `openapi_yaml` | OpenAPI import from JSON and YAML |
| `fastwaf-crs` | `seclang_parse`, `crs_transpile` | SecLang parser and the CRS transpiler |
| `fastwaf-rules` | `rules_eval` | rule evaluation |
| `fastwaf-libinjection` | `detect` | SQLi and XSS detection |
| `fastwaf-snapshot` | `sync_messages` | snapshot sync messages |
| `fastwaf-dataplane` | `ext_proc_mapping`, `forward_auth_headers` | ext_proc and forward-auth mapping |
| `fastwaf-http-core` | `framing_vs_hyper`, `path_normalize` | request boundaries of the HTTP/1.1 framing filter compared with those of hyper, path normalisation |
| `fastwaf-gw-proxy` | `client_hello` | TLS ClientHello |
| `fastwaf-mqtt` | `decode_stream`, `session`, `roundtrip` | MQTT packets and sessions |
| `fastwaf-inspect` | `graphql`, `grpc`, `websocket`, `response_dlp`, `page_scripts`, `ai_traffic` | GraphQL documents, gRPC and gRPC-Web messages, WebSocket messages, masking in responses, scripts of pages, MCP and LLM requests, each through the engine |

Some targets also assert that the result does not depend on how the input is split into chunks.

## Run a target

Install `cargo-fuzz` once (`cargo install cargo-fuzz --version 0.13.2 --locked`) and use a nightly toolchain:

```sh
cargo +nightly fuzz run --fuzz-dir crates/fastwaf-engine/fuzz multipart_body \
  /tmp/corpus/multipart_body crates/fastwaf-engine/fuzz/corpus/multipart_body \
  -- -jobs=1 -rss_limit_mb=2048 -max_total_time=600 \
  -dict=crates/fastwaf-engine/fuzz/multipart.dict
```

The first corpus directory is the working corpus and receives new inputs; keep it outside the repository. A crash is
written to `fuzz/artifacts/<target>/`. Replay it with `cargo +nightly fuzz run --fuzz-dir <dir> <target> <file>`,
minimize it with `cargo +nightly fuzz tmin`, fix the parser, and add a regression test in the owning crate.

## In CI

- `ci.yml` builds every fuzz crate (`cargo check`) on each change.
- `fuzz.yml` runs every target for a chosen time on `workflow_dispatch` (input `minutes`, up to 330 per job) and weekly
  on a schedule, and uploads crash inputs as artifacts. A release is verified with 24 hours of clean fuzzing in total,
  for example four dispatches of 360 minutes.
