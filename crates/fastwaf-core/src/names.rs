//! Metric names, audit event names and fixed protocol names (contract §9).
//!
//! Metric labels are bounded: never request ids, paths, hosts or client IPs.

/// Audit event schema version.
pub const AUDIT_SCHEMA: u32 = 1;
/// `tracing` target of audit lines.
pub const AUDIT_TARGET: &str = "audit";
/// Request id header (ADR-34).
pub const REQUEST_ID_HEADER: &str = "x-request-id";
/// Header carrying Tag action values upstream.
pub const TAGS_HEADER: &str = "x-fastwaf-tags";
/// Inbound request headers with this prefix are always removed.
pub const RESERVED_HEADER_PREFIX: &str = "x-fastwaf-";
/// Headers in which a proxy in front tells the original path, method or host, or the prefix it
/// removed, and which some frameworks prefer to the request line. Only a trusted proxy may send
/// them, like `X-Forwarded-*`.
pub const ORIGINAL_REQUEST_HEADERS: [&str; 10] = [
    "x-original-url",
    "x-original-uri",
    "x-original-method",
    "x-original-host",
    "x-rewrite-url",
    "x-http-host-override",
    "x-host",
    "x-script-name",
    "script-name",
    "path-info",
];
/// ext_proc `dynamic_metadata` namespace.
pub const METADATA_NAMESPACE: &str = "fastwaf.franshub.io";
/// ext_proc `ImmediateResponse.details` prefix (`fastwaf_<reason>`).
pub const IMMEDIATE_RESPONSE_DETAILS_PREFIX: &str = "fastwaf_";
/// Test-mode marker header (FW-R83).
pub const FTW_MARKER_HEADER: &str = "x-crs-test";

/// Audit and controller event names (`event` field).
pub mod audit {
    /// A request decision.
    pub const DECISION: &str = "fastwaf.decision";
    /// A policy was accepted.
    pub const POLICY_ACCEPTED: &str = "fastwaf.policy.accepted";
    /// A policy was rejected.
    pub const POLICY_REJECTED: &str = "fastwaf.policy.rejected";
    /// A snapshot was published.
    pub const SNAPSHOT_PUBLISHED: &str = "fastwaf.snapshot.published";
    /// A data plane applied a snapshot.
    pub const DATAPLANE_APPLIED: &str = "fastwaf.dataplane.applied";
    /// License state changed.
    pub const LICENSE_STATE: &str = "fastwaf.license.state";
}

/// Metric names (§9.1).
pub mod metrics {
    /// counter: adapter, gateway, policy, action, reason, enforcement.
    pub const REQUESTS_TOTAL: &str = "fastwaf_requests_total";
    /// histogram (WAF time per request): adapter, gateway.
    pub const REQUEST_DURATION_SECONDS: &str = "fastwaf_request_duration_seconds";
    /// histogram: adapter, phase.
    pub const PHASE_DURATION_SECONDS: &str = "fastwaf_phase_duration_seconds";
    /// histogram (buckets 0,1,2,3,5,8,13,21,50): policy.
    pub const ANOMALY_SCORE: &str = "fastwaf_anomaly_score";
    /// Buckets of [`ANOMALY_SCORE`].
    pub const ANOMALY_SCORE_BUCKETS: [f64; 9] = [0.0, 1.0, 2.0, 3.0, 5.0, 8.0, 13.0, 21.0, 50.0];
    /// counter: rule, family, counted.
    pub const RULE_HITS_TOTAL: &str = "fastwaf_rule_hits_total";
    /// counter: rule. An `engine: backtrack` rule hit its backtrack limit on a request; the rule
    /// counted as not matching and the request was not failed.
    pub const RULE_BACKTRACK_LIMIT_TOTAL: &str = "fastwaf_rule_backtrack_limit_total";
    /// Encrypted payload capture outcomes (`result`).
    pub const PAYLOAD_CAPTURE_TOTAL: &str = "fastwaf_payload_capture_total";
    /// counter: policy.
    pub const EXCLUSION_HITS_TOTAL: &str = "fastwaf_exclusion_hits_total";
    /// counter: policy, class.
    pub const OPENAPI_VIOLATIONS_TOTAL: &str = "fastwaf_openapi_violations_total";
    /// counter: adapter.
    pub const BODY_BYTES_INSPECTED_TOTAL: &str = "fastwaf_body_bytes_inspected_total";
    /// counter: adapter.
    pub const BODY_NOT_DELIVERED_TOTAL: &str = "fastwaf_body_not_delivered_total";
    /// counter: parser, reason.
    pub const PARSE_ERRORS_TOTAL: &str = "fastwaf_parse_errors_total";
    /// counter: limit.
    pub const LIMIT_EXCEEDED_TOTAL: &str = "fastwaf_limit_exceeded_total";
    /// counter: policy, failure_mode, reason.
    pub const FAILURE_MODE_APPLIED_TOTAL: &str = "fastwaf_failure_mode_applied_total";
    /// counter: kind (`panic`, `budget`, `no_snapshot`).
    pub const INTERNAL_ERRORS_TOTAL: &str = "fastwaf_internal_errors_total";
    /// counter: gateway, reason.
    pub const UNMAPPED_REQUESTS_TOTAL: &str = "fastwaf_unmapped_requests_total";
    /// counter: policy, limit, binding; requests over a local rate limit (enforced or not).
    pub const RATE_LIMITED_TOTAL: &str = "fastwaf_rate_limited_total";
    /// gauge: keys held in the local rate-limit key tables of the process.
    pub const RATE_LIMIT_KEYS: &str = "fastwaf_rate_limit_keys";
    /// counter: keys dropped from a full local rate-limit key table while still counting
    /// (their next request starts with a full burst).
    pub const RATE_LIMIT_EVICTIONS_TOTAL: &str = "fastwaf_rate_limit_evictions_total";
    /// counter: requests counted in a shared overflow bucket because the process key budget
    /// was spent.
    pub const RATE_LIMIT_OVERFLOW_TOTAL: &str = "fastwaf_rate_limit_overflow_total";
    /// counter: requests without a client address counted under the unknown-client key.
    pub const RATE_LIMIT_NO_CLIENT_TOTAL: &str = "fastwaf_rate_limit_no_client_total";
    /// gauge: adapter.
    pub const STREAMS_ACTIVE: &str = "fastwaf_streams_active";
    /// counter: adapter, result.
    pub const STREAMS_TOTAL: &str = "fastwaf_streams_total";
    /// counter: shed requests when the data plane's own budget is exceeded (ADR-32).
    pub const SHED_TOTAL: &str = "fastwaf_shed_total";
    /// gauge: evaluation slots (concurrent evaluations allowed, `evaluation.maxConcurrent`).
    pub const EVAL_SLOTS: &str = "fastwaf_eval_slots";
    /// gauge: evaluations running.
    pub const EVAL_IN_FLIGHT: &str = "fastwaf_eval_in_flight";
    /// gauge: evaluations waiting for a slot.
    pub const EVAL_QUEUED: &str = "fastwaf_eval_queued";
    /// histogram: time an evaluation waited for a slot (only evaluations that waited).
    pub const EVAL_QUEUE_WAIT_SECONDS: &str = "fastwaf_eval_queue_wait_seconds";
    /// counter: cause (`queue_full`, `queue_timeout`); evaluations refused a slot (the request
    /// gets `overloaded` under the failure mode).
    pub const EVAL_REJECTED_TOTAL: &str = "fastwaf_eval_rejected_total";
    /// histogram: time a request arriving now would wait before its evaluation starts (runtime
    /// scheduling plus the evaluation-slot queue), sampled by a probe.
    pub const ADMISSION_DELAY_SECONDS: &str = "fastwaf_admission_delay_seconds";
    /// counter: pool (`runtime`, `blocking`); wall time the runtime workers spent running tasks
    /// and evaluations spent on the blocking pool. Divided by `fastwaf_cpus` it is the
    /// saturation ratio.
    pub const BUSY_SECONDS_TOTAL: &str = "fastwaf_busy_seconds_total";
    /// gauge: CPUs available to the process (the cgroup quota as a fraction, else the CPUs it
    /// may run on).
    pub const CPUS: &str = "fastwaf_cpus";
    /// gauge: runtime worker threads.
    pub const RUNTIME_WORKERS: &str = "fastwaf_runtime_workers";
    /// counter: user and system CPU time of the process (Linux).
    pub const PROCESS_CPU_SECONDS_TOTAL: &str = "process_cpu_seconds_total";
    /// gauge = 1: epoch, sequence.
    pub const SNAPSHOT_INFO: &str = "fastwaf_snapshot_info";
    /// gauge.
    pub const SNAPSHOT_AGE_SECONDS: &str = "fastwaf_snapshot_age_seconds";
    /// counter: result.
    pub const SNAPSHOT_APPLY_TOTAL: &str = "fastwaf_snapshot_apply_total";
    /// histogram: result.
    pub const SNAPSHOT_APPLY_DURATION_SECONDS: &str = "fastwaf_snapshot_apply_duration_seconds";
    /// gauge: kind.
    pub const SNAPSHOT_BYTES: &str = "fastwaf_snapshot_bytes";
    /// gauge 1/0.
    pub const CONTROLLER_CONNECTED: &str = "fastwaf_controller_connected";
    /// counter: exporter.
    pub const AUDIT_DROPPED_TOTAL: &str = "fastwaf_audit_dropped_total";
    /// counter: method, identity, result (internal listener, per-call authorization).
    pub const PEER_RPC_TOTAL: &str = "fastwaf_peer_rpc_total";
    /// counter: listener, result (gateway TLS on 9002/8081).
    pub const GATEWAY_TLS_HANDSHAKES_TOTAL: &str = "fastwaf_gateway_tls_handshakes_total";
    /// counter: result (gateway TLS file reloads).
    pub const GATEWAY_TLS_RELOADS_TOTAL: &str = "fastwaf_gateway_tls_reloads_total";
    /// gauge: notAfter of the served gateway TLS certificate.
    pub const GATEWAY_TLS_CERT_EXPIRY_TIMESTAMP_SECONDS: &str =
        "fastwaf_gateway_tls_cert_expiry_timestamp_seconds";
    /// counter: gateway, source (where the client address came from).
    pub const CLIENT_IP_SOURCE_TOTAL: &str = "fastwaf_client_ip_source_total";
    /// counter: gateway (private peer with forwarding headers FastWAF did not use).
    pub const CLIENT_IP_SHARED_PEER_TOTAL: &str = "fastwaf_client_ip_shared_peer_total";
    /// gauge: database (build time of the loaded country or network database, 0 without one).
    pub const GEO_DATABASE_BUILD_TIMESTAMP_SECONDS: &str =
        "fastwaf_geo_database_build_timestamp_seconds";
    /// counter: result (`clean`, `found`, `failed`).
    pub const FILE_SCANS_TOTAL: &str = "fastwaf_file_scans_total";
    /// counter: kind, result.
    pub const CONTROLLER_RECONCILE_TOTAL: &str = "fastwaf_controller_reconcile_total";
    /// histogram: kind, result.
    pub const CONTROLLER_RECONCILE_DURATION_SECONDS: &str =
        "fastwaf_controller_reconcile_duration_seconds";
    /// gauge: state.
    pub const POLICIES: &str = "fastwaf_policies";
    /// histogram: object kind.
    pub const CONTROLLER_COMPILE_DURATION_SECONDS: &str =
        "fastwaf_controller_compile_duration_seconds";
    /// gauge: state.
    pub const CONTROLLER_DATAPLANES: &str = "fastwaf_controller_dataplanes";
    /// counter.
    pub const CONTROLLER_PUSH_BYTES_TOTAL: &str = "fastwaf_controller_push_bytes_total";
    /// gauge: gateway, kind.
    pub const CONTROLLER_GLUE_OBJECTS: &str = "fastwaf_controller_glue_objects";
    /// gauge: gateway, filter.
    pub const CONTROLLER_FAIL_OPEN_EXTENSIONS: &str = "fastwaf_controller_fail_open_extensions";
    /// gauge: bindings whose client address looks shared (contract §7.9).
    pub const CONTROLLER_CLIENT_IP_SUSPECT_BINDINGS: &str =
        "fastwaf_controller_client_ip_suspect_bindings";
    /// gauge: time of the last check of the rule feed without a problem, in seconds since 1970.
    pub const CONTROLLER_FEED_LAST_SUCCESS_TIMESTAMP_SECONDS: &str =
        "fastwaf_controller_feed_last_success_timestamp_seconds";
    /// gauge: problems of the last check of the rule feed.
    pub const CONTROLLER_FEED_PROBLEMS: &str = "fastwaf_controller_feed_problems";
    /// counter: kind, result.
    pub const CONTROLLER_SOURCE_FETCH_TOTAL: &str = "fastwaf_controller_source_fetch_total";
    /// histogram: kind (remote spec sources).
    pub const CONTROLLER_SOURCE_FETCH_DURATION_SECONDS: &str =
        "fastwaf_controller_source_fetch_duration_seconds";
    /// gauge 1/0.
    pub const CONTROLLER_LEADER: &str = "fastwaf_controller_leader";
    /// gauge (Enterprise).
    pub const LICENSE_EXPIRY_TIMESTAMP_SECONDS: &str = "fastwaf_license_expiry_timestamp_seconds";
    /// gauge 1 for the current state: state.
    pub const LICENSE_STATE: &str = "fastwaf_license_state";
    /// gauge 1 when the build accepts development license keys (Enterprise).
    pub const LICENSE_DEV_KEYS: &str = "fastwaf_license_dev_keys";
    /// gauge = 1: version, edition, role.
    pub const BUILD_INFO: &str = "fastwaf_build_info";
}

/// Bounded label values (§9.1).
pub mod labels {
    /// `phase` value for request headers.
    pub const PHASE_REQUEST_HEADERS: &str = "request_headers";
    /// `phase` value for the request body.
    pub const PHASE_REQUEST_BODY: &str = "request_body";
    /// `phase` value for response headers.
    pub const PHASE_RESPONSE_HEADERS: &str = "response_headers";
    /// `phase` value for the response body.
    pub const PHASE_RESPONSE_BODY: &str = "response_body";
    /// `policy` value for unmapped requests.
    pub const POLICY_UNMAPPED: &str = "unmapped";
    /// `kind` value of `fastwaf_internal_errors_total` for caught panics.
    pub const INTERNAL_PANIC: &str = "panic";
    /// `kind` value of `fastwaf_internal_errors_total` for budget exhaustion.
    pub const INTERNAL_BUDGET: &str = "budget";
    /// `cause` value of `fastwaf_eval_rejected_total`: the queue was full.
    pub const EVAL_QUEUE_FULL: &str = "queue_full";
    /// `cause` value of `fastwaf_eval_rejected_total`: the wait for a slot timed out.
    pub const EVAL_QUEUE_TIMEOUT: &str = "queue_timeout";
    /// `cause` value of `fastwaf_eval_rejected_total`: the message deadline passed while an
    /// admitted evaluation was still waiting for CPU (it finishes in the background).
    pub const EVAL_DEADLINE: &str = "deadline";
    /// `pool` value of `fastwaf_busy_seconds_total`: runtime worker threads.
    pub const POOL_RUNTIME: &str = "runtime";
    /// `pool` value of `fastwaf_busy_seconds_total`: evaluations of large bodies on the
    /// blocking pool.
    pub const POOL_BLOCKING: &str = "blocking";
    /// `failure_mode` value of `fastwaf_failure_mode_applied_total` when the gateway applied its
    /// own fail mode (`noSnapshotAction: gateway`).
    pub const FAILURE_MODE_GATEWAY: &str = "gateway";
    /// `kind` value of `fastwaf_internal_errors_total` before the first snapshot.
    pub const INTERNAL_NO_SNAPSHOT: &str = "no_snapshot";
    /// `result` value for success.
    pub const RESULT_OK: &str = "ok";
    /// `result` value for failure (`fastwaf_snapshot_apply_total{result="error"}`).
    pub const RESULT_ERROR: &str = "error";
    /// `parser` values of `fastwaf_parse_errors_total`.
    pub const PARSERS: [&str; 7] = [
        "json",
        "form",
        "multipart",
        "path",
        "query",
        "cookie",
        "route_metadata",
    ];
}
