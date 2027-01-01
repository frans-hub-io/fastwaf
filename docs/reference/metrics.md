# Metrics

Both components serve Prometheus metrics on port 9090 at `/metrics`, together with `/healthz` and `/readyz`.
Labels are bounded: policy name, action, reason, rule id from the loaded rule sets and similar. Request ids, paths,
hosts and client addresses are never labels.

Label values: `policy` is `<namespace>/<name>` of the most specific contributing policy, or `unmapped`;
`reason` is one of the [reasons](../concepts/pipeline.md#reasons); `adapter` is `ext_proc`, `ext_authz` or
`forward_auth`; `gateway` is `envoy-gateway`, `kgateway`, `istio`, `traefik`, `external-auth` or `unknown`;
`phase` is `request_headers`, `request_body`, `response_headers` or `response_body`.

## Data plane

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_requests_total` | counter | adapter, gateway, policy, action, reason, enforcement |
| `fastwaf_request_duration_seconds` | histogram (WAF time per request) | adapter, gateway |
| `fastwaf_phase_duration_seconds` | histogram | adapter, phase |
| `fastwaf_anomaly_score` | histogram (buckets 0, 1, 2, 3, 5, 8, 13, 21, 50) | policy |
| `fastwaf_rule_hits_total` | counter | rule, family, counted |
| `fastwaf_rule_backtrack_limit_total` | counter | rule; a backtracking rule hit its backtrack limit and counted as no match (the request was not failed) |
| `fastwaf_exclusion_hits_total` | counter | policy |
| `fastwaf_openapi_violations_total` | counter | policy, class |
| `fastwaf_body_bytes_inspected_total` | counter | adapter |
| `fastwaf_body_not_delivered_total` | counter | adapter; requests whose headers announce a body (`content-length` above 0 or chunked) that the gateway did not send while the policy inspects bodies (audit note `body.notDelivered`); usually a gateway configured without body forwarding |
| `fastwaf_parse_errors_total` | counter | parser (`json`, `form`, `multipart`, `path`, `query`, `cookie`, `route_metadata`), reason |
| `fastwaf_limit_exceeded_total` | counter | limit |
| `fastwaf_failure_mode_applied_total` | counter | policy, failure_mode (`failClosed`, `failOpen`, or `gateway` when the gateway applied its own fail mode: no snapshot with `noSnapshotAction: gateway`), reason |
| `fastwaf_internal_errors_total` | counter | kind (`panic`, `budget` (an evaluation did not end at the message deadline, and the policy's CPU budget is longer than that deadline), `no_snapshot`) |
| `fastwaf_unmapped_requests_total` | counter | gateway, reason |
| `fastwaf_rate_limited_total` | counter | policy, limit, binding (the audit `binding.ref`, `unmapped` without one); requests a local rate limit refused, also when monitor or shadow mode let them through |
| `fastwaf_rate_limit_keys` | gauge | keys held in the pod's local rate-limit key tables |
| `fastwaf_rate_limit_evictions_total` | counter | keys dropped from a full rate-limit key table while still counting (they start again with a full burst) |
| `fastwaf_rate_limit_overflow_total` | counter | requests counted in a table's shared overflow bucket because the pod's key budget (`rateLimits.maxKeys`) was spent; see [sizing](../operations/sizing.md) |
| `fastwaf_rate_limit_no_client_total` | counter | requests without a client address that a `ClientIP` or `ClientIPAndRoute` limit counted under its shared unknown-client key |
| `fastwaf_shed_total` | counter | adapter; requests shed over the data plane's own limits: no evaluation slot in time or the message deadline passed while the evaluation waited for CPU (reason `overloaded`), and gRPC streams over `grpc.maxStreams` (refused with `RESOURCE_EXHAUSTED`, the gateway applies its fail mode) |
| `fastwaf_eval_slots` | gauge | concurrent evaluations allowed (`evaluation.maxConcurrent` or the detected CPUs) |
| `fastwaf_eval_in_flight` | gauge | evaluations running |
| `fastwaf_eval_queued` | gauge | evaluations waiting for a slot |
| `fastwaf_eval_queue_wait_seconds` | histogram | time an evaluation waited for a slot (only evaluations that had to wait) |
| `fastwaf_eval_rejected_total` | counter | cause (`queue_full`, `queue_timeout`, `deadline`: the message deadline passed before an admitted evaluation had the CPU time of the policy; it ends within milliseconds and then gives its slot back) |
| `fastwaf_admission_delay_seconds` | histogram | time a request arriving now would wait before its evaluation starts: runtime scheduling plus the evaluation-slot queue, sampled by a probe every 100 ms (buckets 0.05 ms to 1 s). Covers one-CPU pods, where overload never queues for a slot and shows only as runtime delay. Autoscaling signal, see [Sizing](../operations/sizing.md#autoscaling) |
| `fastwaf_busy_seconds_total` | counter | pool (`runtime`: wall time the runtime workers ran tasks, `blocking`: wall time large-body evaluations ran on the blocking pool). `sum(rate(...)) / fastwaf_cpus` is the saturation ratio, the recommended autoscaling signal |
| `fastwaf_cpus` | gauge | CPUs available to the data plane: the cgroup CPU quota as a fraction (`0.5` for a 500m limit), else the CPUs it may run on |
| `fastwaf_runtime_workers` | gauge | runtime worker threads |
| `process_cpu_seconds_total` | counter | user and system CPU time of the data-plane process (Linux) |
| `fastwaf_streams_active` | gauge | adapter |
| `fastwaf_streams_total` | counter | adapter, result (`completed`: the stream ended after the decision, also when the gateway reset it then; `client_aborted`: the client went away before the decision; `gateway_error`: the gateway broke the stream before the decision, or sent an invalid message; `timeout`; `bad_request`) |
| `fastwaf_snapshot_info` | gauge = 1 | epoch, sequence |
| `fastwaf_snapshot_age_seconds` | gauge | |
| `fastwaf_snapshot_apply_total` | counter | result (`ok`, `error`) |
| `fastwaf_snapshot_apply_duration_seconds` | histogram | result |
| `fastwaf_snapshot_bytes` | gauge | kind |
| `fastwaf_controller_connected` | gauge 1 or 0 | whether the data-plane pod has a live controller stream |
| `fastwaf_audit_dropped_total` | counter | exporter |
| `fastwaf_otlp_dropped_total` | counter: spans and log records not exported over OTLP; only while OTLP export is on, see [Observability](../operations/observability.md#delivery-drops-and-failures) | signal (`traces`, `logs`), reason (`queue_full`, `export_failed`) |
| `fastwaf_gateway_tls_handshakes_total` | counter | listener (`grpc`, `http`), result (`ok`, `ok_no_client_cert`, `plaintext`, `no_client_cert`, `unknown_ca`, `expired`, `bad_client_cert`, `san_mismatch`, `peer_alert`, `timeout`, `limited`, `evicted`, `protocol`, `io`); handshakes on the gateway-facing listeners when `tls.gateway.enabled`, see [gateway TLS](../operations/gateway-tls.md#metrics) |
| `fastwaf_gateway_tls_reloads_total` | counter | result (`ok`, `error`) |
| `fastwaf_gateway_tls_cert_expiry_timestamp_seconds` | gauge: `notAfter` of the served gateway certificate | |
| `fastwaf_client_ip_source_total` | counter: how the client address was resolved, see [Client IP](../concepts/client-ip.md) | gateway, source (`peer`, `proxy_protocol`, `gateway`, `xff`, `forwarded`, `header`) |
| `fastwaf_client_ip_shared_peer_total` | counter: requests that look like a shared peer (private peer, forwarding headers not used) | gateway |
| `fastwaf_file_scans_total` | counter: requests whose files went to the [scanner](../guides/file-scan.md) | result (`clean`, `found`, `failed`) |
| `fastwaf_geo_database_build_timestamp_seconds` | gauge: build time of the loaded [address database](../guides/geo.md#databases), 0 without one | database (`country`, `network`) |
| `fastwaf_peer_rpc_total` | counter | method (a declared method path, else `other`), identity (`controller`, `console`, `none`), result (`ok`, `denied`): every call on the internal listener and its authorization outcome |

## Controller

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_controller_leader` | gauge 1 or 0 | |
| `fastwaf_controller_reconcile_total` | counter | kind, result |
| `fastwaf_controller_reconcile_duration_seconds` | histogram | kind, result |
| `fastwaf_controller_compile_duration_seconds` | histogram | object kind |
| `fastwaf_policies` | gauge | state (`accepted`, `conflicted`, `invalid`, `target_not_found`, `license_required`, `programmed`) |
| `fastwaf_controller_dataplanes` | gauge | state (`in_sync`, `out_of_sync`, `apply_failed`, `disconnected`) |
| `fastwaf_controller_push_bytes_total` | counter | |
| `fastwaf_controller_glue_objects` | gauge | gateway, kind |
| `fastwaf_controller_fail_open_extensions` | gauge: gateway extensions that FastWAF did not write and that send traffic to the data plane fail-open (reason `GatewayFailOpen`) | gateway (`kgateway`), filter (`ext_proc`, `ext_authz`) |
| `fastwaf_controller_client_ip_suspect_bindings` | gauge: bindings whose requests mostly come from a shared peer with unused forwarding headers (condition `ClientIP`, reason `ProxyHeadersIgnored`) | |
| `fastwaf_controller_feed_last_success_timestamp_seconds` | gauge: when the last check of the [rule feed](../operations/rule-feed.md) without a problem ended, in seconds since 1970; 0 before the first one. The leading controller sets it | |
| `fastwaf_controller_feed_problems` | gauge: problems of the last check of the rule feed | |
| `fastwaf_controller_source_fetch_total` | counter: policy resolutions (`kind` `policy`, `result` `ok`, `error`, `invalid`) and remote spec source fetches (Enterprise; `kind` `url`, `git`, `oci`, `result` `ok`, `unchanged`, `error`) | kind, result |
| `fastwaf_controller_source_fetch_duration_seconds` | histogram: remote spec source fetches (Enterprise) | kind |

## Both and Enterprise

| Metric | Type | Labels |
|---|---|---|
| `fastwaf_build_info` | gauge = 1 | version, edition, role |
| `fastwaf_license_state` | gauge 1 for the current state (Enterprise) | state |
| `fastwaf_license_expiry_timestamp_seconds` | gauge (Enterprise) | |
| `fastwaf_license_dev_keys` | gauge, 1 when the build accepts development license keys (Enterprise; never in a release image) | |
| `fastwaf_otlp_dropped_total` | counter, as in the data plane | signal, reason |
| `fastwaf_siem_events_sent_total` | counter: events a SIEM accepted (Enterprise, data plane), see [SIEM export](../operations/siem-export.md) | destination |
| `fastwaf_siem_events_dropped_total` | counter (Enterprise) | destination, reason (`queue_full`, `rejected`, `shutdown`) |
| `fastwaf_siem_failures_total` | counter: failed delivery attempts (Enterprise) | destination |
| `fastwaf_siem_queue_events` | gauge: events waiting (Enterprise) | destination |
| `fastwaf_siem_last_success_timestamp_seconds` | gauge (Enterprise) | destination |
| `fastwaf_console_access_problems` | gauge: entries of `FastWafConsoleAccess` objects that grant nothing (Enterprise) | |
| `fastwaf_console_cluster_reports_total` | counter: reports a hub received from clusters (Enterprise) | result |
| `fastwaf_console_hub_reports_total` | counter: reports a console sent to its hub (Enterprise) | result |

The exact label sets above are the contract; the chart dashboard and alerts use them. See
[Observability](../operations/observability.md).
