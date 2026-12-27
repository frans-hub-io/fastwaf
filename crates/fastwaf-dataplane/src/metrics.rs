//! Data-plane metrics (contract §9.1) with `prometheus-client`. Labels are bounded: never
//! request ids, paths, hosts or client IPs.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::names::{labels as l, metrics as m};
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;

use fastwaf_snapshot::{EngineSnapshot, ObjectKind};

fn base(name: &str) -> &str {
    name.strip_suffix("_total").unwrap_or(name)
}

macro_rules! labels {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        /// Label set.
        #[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
        pub struct $name { $(
            /// Label.
            pub $field: $ty,
        )* }
    };
}

labels!(RequestLabels { adapter: &'static str, gateway: &'static str, policy: String, action: &'static str, reason: &'static str, enforcement: &'static str });
labels!(AdapterGatewayLabels { adapter: &'static str, gateway: &'static str });
labels!(AdapterPhaseLabels { adapter: &'static str, phase: &'static str });
labels!(PolicyLabels { policy: String });
labels!(RuleLabels { rule: String, family: String, counted: &'static str });
labels!(RuleIdLabels { rule: String });
labels!(PolicyClassLabels { policy: String, class: &'static str });
labels!(AdapterLabels { adapter: &'static str });
labels!(ParserLabels { parser: &'static str, reason: &'static str });
labels!(LimitLabels { limit: &'static str });
labels!(FailureLabels { policy: String, failure_mode: &'static str, reason: &'static str });
labels!(KindLabels { kind: &'static str });
labels!(UnmappedLabels { gateway: &'static str, reason: &'static str });
labels!(StreamResultLabels { adapter: &'static str, result: &'static str });
labels!(SnapshotInfoLabels {
    epoch: String,
    sequence: String
});
labels!(ResultLabels { result: &'static str });
labels!(DatabaseLabels { database: &'static str });
labels!(ScanLabels { result: &'static str });
labels!(CauseLabels { cause: &'static str });
labels!(PoolLabels { pool: &'static str });
labels!(ExporterLabels { exporter: String });
labels!(PeerRpcLabels { method: &'static str, identity: &'static str, result: &'static str });
labels!(BuildLabels { version: &'static str, edition: String, role: &'static str });

type HistFn = fn() -> Histogram;

fn duration_buckets() -> Histogram {
    Histogram::new([
        0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
        1.0,
    ])
}

fn queue_buckets() -> Histogram {
    Histogram::new([
        0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
    ])
}

fn delay_buckets() -> Histogram {
    Histogram::new([
        0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.002, 0.003, 0.005, 0.0075, 0.01, 0.015, 0.025,
        0.05, 0.1, 0.25, 0.5, 1.0,
    ])
}

/// A counter in seconds.
pub type SecondsCounter = Counter<f64, AtomicU64>;

fn score_buckets() -> Histogram {
    Histogram::new(m::ANOMALY_SCORE_BUCKETS)
}

fn apply_buckets() -> Histogram {
    Histogram::new([0.001, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0])
}

/// Every data-plane metric family.
pub struct Metrics {
    registry: Registry,
    /// `fastwaf_requests_total`.
    pub requests: Family<RequestLabels, Counter>,
    /// `fastwaf_request_duration_seconds`.
    pub request_duration: Family<AdapterGatewayLabels, Histogram, HistFn>,
    /// `fastwaf_phase_duration_seconds`.
    pub phase_duration: Family<AdapterPhaseLabels, Histogram, HistFn>,
    /// `fastwaf_anomaly_score`.
    pub anomaly_score: Family<PolicyLabels, Histogram, HistFn>,
    /// `fastwaf_rule_hits_total`.
    pub rule_hits: Family<RuleLabels, Counter>,
    /// `fastwaf_rule_backtrack_limit_total`.
    pub rule_backtrack_limit: Family<RuleIdLabels, Counter>,
    /// `fastwaf_payload_capture_total`.
    pub payload_capture_total: Family<ResultLabels, Counter>,
    /// `fastwaf_exclusion_hits_total`.
    pub exclusion_hits: Family<PolicyLabels, Counter>,
    /// `fastwaf_openapi_violations_total`.
    pub openapi_violations: Family<PolicyClassLabels, Counter>,
    /// `fastwaf_body_bytes_inspected_total`.
    pub body_bytes: Family<AdapterLabels, Counter>,
    /// `fastwaf_body_not_delivered_total`.
    pub body_not_delivered: Family<AdapterLabels, Counter>,
    /// `fastwaf_parse_errors_total`.
    pub parse_errors: Family<ParserLabels, Counter>,
    /// `fastwaf_limit_exceeded_total`.
    pub limit_exceeded: Family<LimitLabels, Counter>,
    /// `fastwaf_failure_mode_applied_total`.
    pub failure_mode_applied: Family<FailureLabels, Counter>,
    /// `fastwaf_internal_errors_total`.
    pub internal_errors: Family<KindLabels, Counter>,
    /// `fastwaf_unmapped_requests_total`.
    pub unmapped: Family<UnmappedLabels, Counter>,
    /// `fastwaf_streams_active`.
    pub streams_active: Family<AdapterLabels, Gauge>,
    /// `fastwaf_streams_total`.
    pub streams_total: Family<StreamResultLabels, Counter>,
    /// `fastwaf_shed_total`.
    pub shed: Family<AdapterLabels, Counter>,
    /// `fastwaf_eval_slots`.
    pub eval_slots: Gauge,
    /// `fastwaf_eval_in_flight`.
    pub eval_in_flight: Gauge,
    /// `fastwaf_eval_queued`.
    pub eval_queued: Gauge,
    /// `fastwaf_eval_queue_wait_seconds`.
    pub eval_queue_wait: Histogram,
    /// `fastwaf_eval_rejected_total`.
    pub eval_rejected: Family<CauseLabels, Counter>,
    /// `fastwaf_admission_delay_seconds`.
    pub admission_delay: Histogram,
    /// `fastwaf_busy_seconds_total{pool="blocking"}`.
    pub busy_blocking: SecondsCounter,
    busy_runtime: SecondsCounter,
    runtime_busy_nanos: AtomicU64,
    /// `fastwaf_cpus`.
    pub cpus: Gauge<f64, AtomicU64>,
    runtime_workers: Gauge,
    process_cpu: SecondsCounter,
    process_cpu_ticks: AtomicU64,
    /// `fastwaf_snapshot_info`.
    pub snapshot_info: Family<SnapshotInfoLabels, Gauge>,
    /// `fastwaf_snapshot_age_seconds`.
    pub snapshot_age: Gauge<f64, AtomicU64>,
    /// `fastwaf_snapshot_apply_total`.
    pub snapshot_apply: Family<ResultLabels, Counter>,
    /// `fastwaf_snapshot_apply_duration_seconds`.
    pub snapshot_apply_duration: Family<ResultLabels, Histogram, HistFn>,
    /// `fastwaf_snapshot_bytes`.
    pub snapshot_bytes: Family<KindLabels, Gauge>,
    /// `fastwaf_controller_connected`.
    pub controller_connected: Gauge,
    /// `fastwaf_audit_dropped_total`.
    pub audit_dropped: Family<ExporterLabels, Counter>,
    /// `fastwaf_peer_rpc_total`.
    pub peer_rpc: Family<PeerRpcLabels, Counter>,
    /// `fastwaf_build_info`.
    pub build_info: Family<BuildLabels, Gauge>,
    /// Gateway TLS and client-address metrics.
    pub trust: TrustMetrics,
    /// Local rate-limit metrics.
    pub rate_limits: crate::rate_metrics::RateLimitMetrics,
    applied_at: Mutex<Option<Instant>>,
}

impl Metrics {
    /// Counts one payload capture outcome (`sealed`, `rate_capped`, `never_field`,
    /// `no_location`).
    pub fn payload_capture(&self, result: &'static str) {
        self.payload_capture_total
            .get_or_create(&ResultLabels { result })
            .inc();
    }

    /// Registers every family. `edition` is `community` or `enterprise`.
    pub fn new(edition: &str) -> Self {
        let mut registry = Registry::default();
        let requests = Family::default();
        let request_duration = Family::new_with_constructor(duration_buckets as HistFn);
        let phase_duration = Family::new_with_constructor(duration_buckets as HistFn);
        let anomaly_score = Family::new_with_constructor(score_buckets as HistFn);
        let rule_hits = Family::default();
        let rule_backtrack_limit = Family::default();
        let payload_capture_total = Family::default();
        let exclusion_hits = Family::default();
        let openapi_violations = Family::default();
        let body_bytes = Family::default();
        let body_not_delivered = Family::default();
        let parse_errors = Family::default();
        let limit_exceeded = Family::default();
        let failure_mode_applied = Family::default();
        let internal_errors = Family::default();
        let unmapped = Family::default();
        let streams_active = Family::default();
        let streams_total = Family::default();
        let shed = Family::default();
        let eval_slots = Gauge::default();
        let eval_in_flight = Gauge::default();
        let eval_queued = Gauge::default();
        let eval_queue_wait = queue_buckets();
        let eval_rejected = Family::default();
        let admission_delay = delay_buckets();
        let busy: Family<PoolLabels, SecondsCounter> = Family::default();
        let busy_runtime = busy
            .get_or_create(&PoolLabels {
                pool: l::POOL_RUNTIME,
            })
            .clone();
        let busy_blocking = busy
            .get_or_create(&PoolLabels {
                pool: l::POOL_BLOCKING,
            })
            .clone();
        let cpus = Gauge::<f64, AtomicU64>::default();
        let runtime_workers = Gauge::default();
        let process_cpu = SecondsCounter::default();
        let snapshot_info = Family::default();
        let snapshot_age = Gauge::<f64, AtomicU64>::default();
        let snapshot_apply = Family::default();
        let snapshot_apply_duration = Family::new_with_constructor(apply_buckets as HistFn);
        let snapshot_bytes = Family::default();
        let controller_connected = Gauge::default();
        let audit_dropped = Family::default();
        let build_info: Family<BuildLabels, Gauge> = Family::default();
        let peer_rpc = Family::default();

        registry.register(
            base(m::REQUESTS_TOTAL),
            "Requests decided by FastWAF",
            requests.clone(),
        );
        registry.register(
            base(m::REQUEST_DURATION_SECONDS),
            "WAF time per request",
            request_duration.clone(),
        );
        registry.register(
            base(m::PHASE_DURATION_SECONDS),
            "WAF time per phase",
            phase_duration.clone(),
        );
        registry.register(
            base(m::ANOMALY_SCORE),
            "Final anomaly score",
            anomaly_score.clone(),
        );
        registry.register(
            base(m::RULE_HITS_TOTAL),
            "Signature rule hits",
            rule_hits.clone(),
        );
        registry.register(
            base(m::RULE_BACKTRACK_LIMIT_TOTAL),
            "Backtracking rules that hit their backtrack limit (counted as no match)",
            rule_backtrack_limit.clone(),
        );
        registry.register(
            base(m::PAYLOAD_CAPTURE_TOTAL),
            "Encrypted payload capture outcomes per snippet",
            payload_capture_total.clone(),
        );
        registry.register(
            base(m::EXCLUSION_HITS_TOTAL),
            "Findings suppressed by exclusions",
            exclusion_hits.clone(),
        );
        registry.register(
            base(m::OPENAPI_VIOLATIONS_TOTAL),
            "OpenAPI violations",
            openapi_violations.clone(),
        );
        registry.register(
            base(m::BODY_BYTES_INSPECTED_TOTAL),
            "Request body bytes inspected",
            body_bytes.clone(),
        );
        registry.register(
            base(m::BODY_NOT_DELIVERED_TOTAL),
            "Requests whose headers announce a body the gateway did not send while the policy inspects bodies",
            body_not_delivered.clone(),
        );
        registry.register(
            base(m::PARSE_ERRORS_TOTAL),
            "Parse errors",
            parse_errors.clone(),
        );
        registry.register(
            base(m::LIMIT_EXCEEDED_TOTAL),
            "Limits exceeded",
            limit_exceeded.clone(),
        );
        registry.register(
            base(m::FAILURE_MODE_APPLIED_TOTAL),
            "Failure mode applied",
            failure_mode_applied.clone(),
        );
        registry.register(
            base(m::INTERNAL_ERRORS_TOTAL),
            "Internal errors",
            internal_errors.clone(),
        );
        registry.register(
            base(m::UNMAPPED_REQUESTS_TOTAL),
            "Requests without a binding",
            unmapped.clone(),
        );
        registry.register(
            base(m::STREAMS_ACTIVE),
            "Active adapter streams",
            streams_active.clone(),
        );
        registry.register(
            base(m::STREAMS_TOTAL),
            "Adapter streams",
            streams_total.clone(),
        );
        registry.register(
            base(m::SHED_TOTAL),
            "Requests shed over the data plane's own limits",
            shed.clone(),
        );
        registry.register(
            base(m::EVAL_SLOTS),
            "Concurrent evaluations allowed",
            eval_slots.clone(),
        );
        registry.register(
            base(m::EVAL_IN_FLIGHT),
            "Evaluations running",
            eval_in_flight.clone(),
        );
        registry.register(
            base(m::EVAL_QUEUED),
            "Evaluations waiting for a slot",
            eval_queued.clone(),
        );
        registry.register(
            base(m::EVAL_QUEUE_WAIT_SECONDS),
            "Time evaluations waited for a slot",
            eval_queue_wait.clone(),
        );
        registry.register(
            base(m::EVAL_REJECTED_TOTAL),
            "Evaluations refused a slot (queue full or wait timed out)",
            eval_rejected.clone(),
        );
        registry.register(
            base(m::ADMISSION_DELAY_SECONDS),
            "Time a request arriving now would wait before its evaluation starts (runtime scheduling plus the evaluation-slot queue), sampled by a probe",
            admission_delay.clone(),
        );
        registry.register(
            base(m::BUSY_SECONDS_TOTAL),
            "Wall time runtime workers spent running tasks and evaluations spent on the blocking pool; divided by fastwaf_cpus it is the saturation ratio",
            busy,
        );
        registry.register(
            base(m::CPUS),
            "CPUs available to the data plane (cgroup quota as a fraction, else the CPUs it may run on)",
            cpus.clone(),
        );
        registry.register(
            base(m::RUNTIME_WORKERS),
            "Runtime worker threads",
            runtime_workers.clone(),
        );
        registry.register(
            base(m::PROCESS_CPU_SECONDS_TOTAL),
            "User and system CPU time of the process",
            process_cpu.clone(),
        );
        registry.register(
            base(m::SNAPSHOT_INFO),
            "Current snapshot position",
            snapshot_info.clone(),
        );
        registry.register(
            base(m::SNAPSHOT_AGE_SECONDS),
            "Seconds since the current snapshot was applied",
            snapshot_age.clone(),
        );
        registry.register(
            base(m::SNAPSHOT_APPLY_TOTAL),
            "Snapshot applies",
            snapshot_apply.clone(),
        );
        registry.register(
            base(m::SNAPSHOT_APPLY_DURATION_SECONDS),
            "Snapshot apply duration",
            snapshot_apply_duration.clone(),
        );
        registry.register(
            base(m::SNAPSHOT_BYTES),
            "Snapshot object bytes by kind",
            snapshot_bytes.clone(),
        );
        registry.register(
            base(m::CONTROLLER_CONNECTED),
            "Controller stream connected",
            controller_connected.clone(),
        );
        registry.register(
            base(m::AUDIT_DROPPED_TOTAL),
            "Audit events dropped",
            audit_dropped.clone(),
        );
        registry.register(
            base(m::PEER_RPC_TOTAL),
            "Calls on the internal listener by method, identity and authorization result",
            peer_rpc.clone(),
        );
        registry.register(base(m::BUILD_INFO), "Build information", build_info.clone());
        build_info
            .get_or_create(&BuildLabels {
                version: env!("CARGO_PKG_VERSION"),
                edition: edition.to_owned(),
                role: "dataplane",
            })
            .set(1);
        let trust = TrustMetrics::register(&mut registry);
        let rate_limits = crate::rate_metrics::RateLimitMetrics::register(&mut registry);
        Metrics {
            registry,
            requests,
            request_duration,
            phase_duration,
            anomaly_score,
            rule_hits,
            rule_backtrack_limit,
            payload_capture_total,
            exclusion_hits,
            openapi_violations,
            body_bytes,
            body_not_delivered,
            parse_errors,
            limit_exceeded,
            failure_mode_applied,
            internal_errors,
            unmapped,
            streams_active,
            streams_total,
            shed,
            eval_slots,
            eval_in_flight,
            eval_queued,
            eval_queue_wait,
            eval_rejected,
            admission_delay,
            busy_blocking,
            busy_runtime,
            runtime_busy_nanos: AtomicU64::new(0),
            cpus,
            runtime_workers,
            process_cpu,
            process_cpu_ticks: AtomicU64::new(0),
            snapshot_info,
            snapshot_age,
            snapshot_apply,
            snapshot_apply_duration,
            snapshot_bytes,
            controller_connected,
            audit_dropped,
            peer_rpc,
            build_info,
            trust,
            rate_limits,
            applied_at: Mutex::new(None),
        }
    }

    /// The registry, for plugin metric families registered at start-up.
    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    /// Records one authorization outcome on the internal listener.
    pub fn peer_rpc(&self, rpc: fastwaf_snapshot::PeerRpc) {
        self.peer_rpc
            .get_or_create(&PeerRpcLabels {
                method: rpc.method,
                identity: rpc.identity.map_or("none", |i| i.as_str()),
                result: if rpc.allowed { "ok" } else { "denied" },
            })
            .inc();
    }

    /// Brings the runtime and process counters up to date: the busy time of every runtime
    /// worker of the current Tokio runtime (`fastwaf_busy_seconds_total{pool="runtime"}`), the
    /// worker count, and the process CPU time from `/proc/self/stat`.
    pub fn refresh_runtime(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let rt = handle.metrics();
            let workers = rt.num_workers();
            self.runtime_workers
                .set(i64::try_from(workers).unwrap_or(i64::MAX));
            let busy: u128 = (0..workers)
                .map(|w| rt.worker_total_busy_duration(w).as_nanos())
                .sum();
            add_delta(
                &self.runtime_busy_nanos,
                u64::try_from(busy).unwrap_or(u64::MAX),
                &self.busy_runtime,
                1e-9,
            );
        }
        if let Some(ticks) = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|s| proc_stat_cpu_ticks(&s))
        {
            add_delta(
                &self.process_cpu_ticks,
                ticks,
                &self.process_cpu,
                1.0 / USER_HZ,
            );
        }
    }

    /// OpenMetrics text of every family.
    pub fn encode(&self) -> String {
        self.refresh_runtime();
        if let Ok(guard) = self.applied_at.lock()
            && let Some(at) = *guard
        {
            self.snapshot_age.set(at.elapsed().as_secs_f64());
        }
        let mut out = String::new();
        if prometheus_client::encoding::text::encode(&mut out, &self.registry).is_err() {
            out.clear();
        }
        out
    }

    pub(crate) fn snapshot_applied(&self, s: &EngineSnapshot, elapsed: Duration) {
        let result = "ok";
        self.snapshot_apply
            .get_or_create(&ResultLabels { result })
            .inc();
        self.snapshot_apply_duration
            .get_or_create(&ResultLabels { result })
            .observe(elapsed.as_secs_f64());
        self.snapshot_info.clear();
        self.snapshot_info
            .get_or_create(&SnapshotInfoLabels {
                epoch: s.manifest.epoch.to_string(),
                sequence: s.manifest.sequence.to_string(),
            })
            .set(1);
        self.snapshot_bytes.clear();
        for kind in [
            ObjectKind::Settings,
            ObjectKind::Bindings,
            ObjectKind::Policy,
            ObjectKind::Ruleset,
            ObjectKind::ApiModel,
            ObjectKind::Extension,
        ] {
            let total: u64 = s
                .manifest
                .objects
                .iter()
                .filter(|o| o.kind == kind)
                .map(|o| o.size)
                .sum();
            self.snapshot_bytes
                .get_or_create(&KindLabels {
                    kind: kind_label(kind),
                })
                .set(i64::try_from(total).unwrap_or(i64::MAX));
        }
        if let Ok(mut guard) = self.applied_at.lock() {
            *guard = Some(Instant::now());
        }
        self.snapshot_age.set(0.0);
    }

    pub(crate) fn snapshot_apply_failed(&self, elapsed: Duration) {
        let labels = ResultLabels { result: "error" };
        self.snapshot_apply.get_or_create(&labels).inc();
        self.snapshot_apply_duration
            .get_or_create(&labels)
            .observe(elapsed.as_secs_f64());
    }
}

/// Clock ticks per second of `/proc/<pid>/stat` (`USER_HZ`, 100 on every Linux ABI the
/// images are built for).
const USER_HZ: f64 = 100.0;

/// Adds the growth of a monotonic source total since the last call to `counter`.
fn add_delta(seen: &AtomicU64, total: u64, counter: &SecondsCounter, unit: f64) {
    let prev = seen.fetch_max(total, Ordering::AcqRel);
    if total > prev {
        counter.inc_by((total - prev) as f64 * unit);
    }
}

/// `utime + stime` in clock ticks from the text of `/proc/<pid>/stat`.
pub fn proc_stat_cpu_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace().skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    utime.checked_add(stime)
}

fn kind_label(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Settings => "settings",
        ObjectKind::Bindings => "bindings",
        ObjectKind::Policy => "policy",
        ObjectKind::Ruleset => "ruleset",
        ObjectKind::ApiModel => "api_model",
        ObjectKind::Extension => "extension",
        ObjectKind::GwSettings
        | ObjectKind::GwTopology
        | ObjectKind::GwEndpoints
        | ObjectKind::GwPolicy
        | ObjectKind::GwClientCa
        | ObjectKind::GwTlsCert
        | ObjectKind::GwOidcCredentials
        | ObjectKind::GwBasicUsers => "gateway",
    }
}

/// Decrements an active-stream gauge on drop.
pub(crate) struct ActiveGuard<'a> {
    gauge: &'a Family<AdapterLabels, Gauge>,
    adapter: &'static str,
}

impl<'a> ActiveGuard<'a> {
    pub(crate) fn new(gauge: &'a Family<AdapterLabels, Gauge>, adapter: &'static str) -> Self {
        gauge.get_or_create(&AdapterLabels { adapter }).inc();
        ActiveGuard { gauge, adapter }
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.gauge
            .get_or_create(&AdapterLabels {
                adapter: self.adapter,
            })
            .dec();
    }
}

labels!(TlsHandshakeLabels { listener: &'static str, result: &'static str });
labels!(ClientIpSourceLabels { gateway: &'static str, source: &'static str });
labels!(GatewayLabels { gateway: &'static str });

/// Gateway TLS (FW-R93) and client-address metrics (contract §7.9, §9.1).
pub struct TrustMetrics {
    /// `fastwaf_gateway_tls_handshakes_total`.
    pub handshakes: Family<TlsHandshakeLabels, Counter>,
    /// `fastwaf_gateway_tls_reloads_total`.
    pub reloads: Family<ResultLabels, Counter>,
    /// `fastwaf_gateway_tls_cert_expiry_timestamp_seconds`.
    pub cert_expiry: Gauge,
    /// `fastwaf_client_ip_source_total`.
    pub client_ip_source: Family<ClientIpSourceLabels, Counter>,
    /// `fastwaf_client_ip_shared_peer_total`.
    pub client_ip_shared_peer: Family<GatewayLabels, Counter>,
    /// `fastwaf_geo_database_build_timestamp_seconds`.
    pub geo_build: Family<DatabaseLabels, Gauge>,
    /// `fastwaf_file_scans_total`.
    pub file_scans: Family<ScanLabels, Counter>,
}

impl TrustMetrics {
    fn register(registry: &mut Registry) -> Self {
        let t = TrustMetrics {
            handshakes: Family::default(),
            reloads: Family::default(),
            cert_expiry: Gauge::default(),
            client_ip_source: Family::default(),
            client_ip_shared_peer: Family::default(),
            geo_build: Family::default(),
            file_scans: Family::default(),
        };
        registry.register(
            base(m::GATEWAY_TLS_HANDSHAKES_TOTAL),
            "TLS handshakes on the gateway listeners by listener and result",
            t.handshakes.clone(),
        );
        registry.register(
            base(m::GATEWAY_TLS_RELOADS_TOTAL),
            "Reloads of the gateway TLS files by result",
            t.reloads.clone(),
        );
        registry.register(
            m::GATEWAY_TLS_CERT_EXPIRY_TIMESTAMP_SECONDS,
            "notAfter of the served gateway TLS certificate (Unix seconds)",
            t.cert_expiry.clone(),
        );
        registry.register(
            base(m::CLIENT_IP_SOURCE_TOTAL),
            "Requests by gateway and where the client address came from",
            t.client_ip_source.clone(),
        );
        registry.register(
            base(m::CLIENT_IP_SHARED_PEER_TOTAL),
            "Requests from a private peer with forwarding headers FastWAF did not use",
            t.client_ip_shared_peer.clone(),
        );
        registry.register(
            m::GEO_DATABASE_BUILD_TIMESTAMP_SECONDS,
            "Build time of the loaded country or network database (Unix seconds), 0 without one",
            t.geo_build.clone(),
        );
        registry.register(
            base(m::FILE_SCANS_TOTAL),
            "Requests whose files the scanner looked at, by result",
            t.file_scans.clone(),
        );
        t
    }
}

impl Metrics {
    /// Counts one gateway TLS handshake.
    pub fn gateway_tls_handshake(
        &self,
        listener: crate::config::TlsListener,
        result: crate::gateway_tls::HandshakeResult,
    ) {
        self.trust
            .handshakes
            .get_or_create(&TlsHandshakeLabels {
                listener: listener.as_str(),
                result: result.as_str(),
            })
            .inc();
    }

    /// Counts one reload of the gateway TLS files (`ok` or `error`).
    pub fn gateway_tls_reload(&self, result: &'static str) {
        self.trust
            .reloads
            .get_or_create(&ResultLabels { result })
            .inc();
    }

    /// Counts a request whose files were scanned.
    pub fn file_scan(&self, result: &'static str) {
        self.trust
            .file_scans
            .get_or_create(&ScanLabels { result })
            .inc();
    }

    /// Records the build time of a country or network database; 0 when none is loaded.
    pub fn geo_database(&self, database: &'static str, built: i64) {
        self.trust
            .geo_build
            .get_or_create(&DatabaseLabels { database })
            .set(built);
    }

    /// Counts where one request's client address came from.
    pub fn client_ip(
        &self,
        gateway: fastwaf_core::GatewayKind,
        source: Option<&fastwaf_core::ClientIpSource>,
        shared_peer: bool,
    ) {
        if let Some(src) = source {
            self.trust
                .client_ip_source
                .get_or_create(&ClientIpSourceLabels {
                    gateway: gateway.as_str(),
                    source: src.label(),
                })
                .inc();
        }
        if shared_peer {
            self.trust
                .client_ip_shared_peer
                .get_or_create(&GatewayLabels {
                    gateway: gateway.as_str(),
                })
                .inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_parsing() {
        let stat = "4242 (fast waf) S 1 4242 4242 0 -1 4194560 1200 0 0 0 731 269 0 0 20 0 9 0";
        assert_eq!(proc_stat_cpu_ticks(stat), Some(1000));
        assert_eq!(proc_stat_cpu_ticks("4242 (x) S 1 2"), None);
        assert_eq!(proc_stat_cpu_ticks("no parenthesis"), None);
    }

    #[test]
    fn deltas_only_grow() {
        let seen = AtomicU64::new(0);
        let c = SecondsCounter::default();
        add_delta(&seen, 2_000_000_000, &c, 1e-9);
        add_delta(&seen, 1_000_000_000, &c, 1e-9);
        add_delta(&seen, 3_000_000_000, &c, 1e-9);
        assert!((c.get() - 3.0).abs() < 1e-9, "{}", c.get());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saturation_families_are_exported() {
        let metrics = Metrics::new("community");
        metrics.cpus.set(1.5);
        metrics.busy_blocking.inc_by(0.25);
        tokio::spawn(async {
            let spin = Instant::now();
            while spin.elapsed() < Duration::from_millis(20) {
                std::hint::spin_loop();
            }
        })
        .await
        .expect("spin");
        metrics.admission_delay.observe(0.0004);
        let runtime_busy = |text: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix("fastwaf_busy_seconds_total{pool=\"runtime\"} "))
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        let mut text = metrics.encode();
        for _ in 0..200 {
            if runtime_busy(&text) >= 0.015 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            text = metrics.encode();
        }
        assert!(
            runtime_busy(&text) >= 0.015,
            "the spinning task counts: {text}"
        );
        assert!(text.contains("fastwaf_runtime_workers 2"), "{text}");
        assert!(text.contains("fastwaf_cpus 1.5"), "{text}");
        assert!(
            text.contains("fastwaf_busy_seconds_total{pool=\"blocking\"} 0.25"),
            "{text}"
        );
        assert!(
            text.contains("fastwaf_admission_delay_seconds_bucket{le=\"0.0005\"} 1"),
            "{text}"
        );
        if cfg!(target_os = "linux") {
            assert!(text.contains("process_cpu_seconds_total "), "{text}");
        }
    }
}
