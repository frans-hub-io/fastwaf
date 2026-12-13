//! `fastwaf dataplane` configuration (contract §10.2). Unknown keys are rejected; every key has
//! the contract default.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use fastwaf_core::{ConfigError, GatewayKind};
use serde::{Deserialize, Serialize};

/// The data-plane configuration file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DataPlaneConfig {
    /// Listen addresses.
    pub listen: ListenConfig,
    /// TLS (gateway TLS is not available in this build; `tls.snapshot` is the sink's mTLS).
    pub tls: TlsConfig,
    /// gRPC server settings (9002).
    pub grpc: GrpcConfig,
    /// Forward-auth HTTP settings (8081).
    pub http: HttpConfig,
    /// ext_proc adapter try order.
    pub adapters: AdaptersConfig,
    /// Snapshot handling.
    pub snapshot: SnapshotConfig,
    /// Concurrent evaluations, their queue and the wall-clock ceiling.
    pub evaluation: EvaluationConfig,
    /// Audit output.
    pub audit: AuditConfig,
    /// Test mode (FW-R83).
    pub test_mode: TestModeConfig,
    /// Shutdown.
    pub shutdown: ShutdownConfig,
    /// Log format.
    pub log_format: LogFormat,
    /// Settings of registered plugins by plugin id (each plugin validates its own object). A
    /// key that no registered plugin claims fails start-up.
    pub plugins: BTreeMap<String, serde_json::Value>,
}

impl Default for DataPlaneConfig {
    fn default() -> Self {
        DataPlaneConfig {
            listen: ListenConfig::default(),
            tls: TlsConfig::default(),
            grpc: GrpcConfig::default(),
            http: HttpConfig::default(),
            adapters: AdaptersConfig::default(),
            snapshot: SnapshotConfig::default(),
            evaluation: EvaluationConfig::default(),
            audit: AuditConfig::default(),
            test_mode: TestModeConfig::default(),
            shutdown: ShutdownConfig::default(),
            log_format: LogFormat::Json,
            plugins: BTreeMap::new(),
        }
    }
}

/// `listen`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ListenConfig {
    /// ext_proc and ext_authz.
    pub grpc: SocketAddr,
    /// Forward-auth.
    pub http: SocketAddr,
    /// `SnapshotSink` (mTLS, served when `snapshot.source` is `sink`).
    pub snapshot: SocketAddr,
    /// `/metrics`, `/healthz`, `/readyz`.
    pub admin: SocketAddr,
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            grpc: SocketAddr::from(([0, 0, 0, 0], 9002)),
            http: SocketAddr::from(([0, 0, 0, 0], 8081)),
            snapshot: SocketAddr::from(([0, 0, 0, 0], 9444)),
            admin: SocketAddr::from(([0, 0, 0, 0], 9090)),
        }
    }
}

/// `tls`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TlsConfig {
    /// TLS towards gateways.
    pub gateway: GatewayTlsConfig,
    /// mTLS of the snapshot stream.
    pub snapshot: SnapshotTlsConfig,
}

/// `tls.gateway`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GatewayTlsConfig {
    /// Serve 9002/8081 over TLS.
    pub enabled: bool,
    /// Certificate file.
    pub cert_file: Option<PathBuf>,
    /// Key file.
    pub key_file: Option<PathBuf>,
    /// Client CA file (mTLS).
    pub client_ca_file: Option<PathBuf>,
}

/// `tls.snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SnapshotTlsConfig {
    /// Certificate file.
    pub cert_file: PathBuf,
    /// Key file.
    pub key_file: PathBuf,
    /// CA file.
    pub ca_file: PathBuf,
    /// Required controller SAN.
    pub controller_san: String,
    /// The console identity on the internal listener (contract §15.5); empty = disabled.
    pub console: ConsoleTlsConfig,
}

impl Default for SnapshotTlsConfig {
    fn default() -> Self {
        SnapshotTlsConfig {
            cert_file: PathBuf::from("/etc/fastwaf/tls/tls.crt"),
            key_file: PathBuf::from("/etc/fastwaf/tls/tls.key"),
            ca_file: PathBuf::from("/etc/fastwaf/tls/ca.crt"),
            controller_san: "fastwaf-controller.fastwaf-system.svc".into(),
            console: ConsoleTlsConfig::default(),
        }
    }
}

/// `tls.snapshot.console`: the console CA and the exact SAN of the console collector
/// certificate. Both empty = the console identity is disabled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ConsoleTlsConfig {
    /// PEM file with the console CA (the previous one too during rotation).
    pub ca_file: Option<PathBuf>,
    /// Exact `dNSName` SAN of the collector certificate.
    pub san: String,
}

impl ConsoleTlsConfig {
    /// The console trust when configured.
    pub fn trust(&self) -> Option<fastwaf_snapshot::ConsoleTrust> {
        self.ca_file
            .as_ref()
            .map(|ca_file| fastwaf_snapshot::ConsoleTrust {
                ca_file: ca_file.clone(),
                san: self.san.clone(),
            })
    }
}

/// `grpc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GrpcConfig {
    /// Max decoded message size (must exceed the 16 MiB body maximum).
    pub max_message_bytes: usize,
    /// HTTP/2 max concurrent streams per connection (and per-connection concurrency limit).
    pub max_concurrent_streams_per_connection: u32,
    /// Concurrent streams per pod; excess gets `RESOURCE_EXHAUSTED`.
    pub max_streams: usize,
    /// HTTP/2 keepalive interval.
    pub keepalive_seconds: u64,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        GrpcConfig {
            max_message_bytes: 17_825_792,
            max_concurrent_streams_per_connection: 1024,
            max_streams: 10_000,
            keepalive_seconds: 30,
        }
    }
}

/// `http`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct HttpConfig {
    /// Largest forward-auth body read.
    pub max_body_bytes: u64,
    /// Largest total header size of a forward-auth call.
    pub max_header_bytes: usize,
    /// Per-call timeout.
    pub request_timeout_seconds: u64,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            max_body_bytes: 16 * 1024 * 1024,
            max_header_bytes: 64 * 1024,
            request_timeout_seconds: 10,
        }
    }
}

/// `adapters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct AdaptersConfig {
    /// ext_proc adapter try order (`envoy-gateway`, `kgateway`, `istio`).
    pub order: Vec<GatewayKind>,
}

impl Default for AdaptersConfig {
    fn default() -> Self {
        AdaptersConfig {
            order: vec![
                GatewayKind::EnvoyGateway,
                GatewayKind::Kgateway,
                GatewayKind::Istio,
            ],
        }
    }
}

/// `snapshot.noSnapshotAction`: what a pod that has no snapshot yet does with a request. It does
/// not know the route's policy, so it cannot apply the policy's failure mode itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NoSnapshotAction {
    /// The gateway applies the fail mode it has for the route (the glue writes it from the
    /// policy's `failureMode`): ext_proc and ext_authz calls fail with gRPC `UNAVAILABLE`, as if
    /// the data plane were unreachable; forward-auth answers 503, which Traefik returns to the
    /// client and Envoy's HTTP ext_authz treats as an authorization-server error.
    Gateway,
    /// 503 on every route.
    FailClosed,
    /// Allow every route, uninspected.
    Allow,
}

/// `snapshot.source`: where snapshots come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceKind {
    /// The controller push: `SnapshotSink` on `listen.snapshot` with `tls.snapshot` (§5.2).
    Sink,
    /// Dev and tests: poll `snapshot.dir` (`fastwaf snapshot build` output).
    Dir,
}

/// `snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SnapshotConfig {
    /// Snapshot source; when unset, `dir` if `snapshot.dir` is set, else `sink`
    /// ([`SnapshotConfig::source`]).
    #[serde(rename = "source")]
    pub source_kind: Option<SourceKind>,
    /// Object cache bound (used by the sink).
    pub object_cache_bytes: u64,
    /// Largest object (used by the sink).
    pub max_object_bytes: u64,
    /// Requests before the first snapshot.
    pub no_snapshot_action: NoSnapshotAction,
    /// Dev/test: the directory of `source: dir` (`fastwaf snapshot build` output).
    pub dir: Option<PathBuf>,
    /// Dev/test: poll interval of `dir`.
    pub poll_millis: u64,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        SnapshotConfig {
            source_kind: None,
            object_cache_bytes: 536_870_912,
            max_object_bytes: 67_108_864,
            no_snapshot_action: NoSnapshotAction::Gateway,
            dir: None,
            poll_millis: 1000,
        }
    }
}

impl SnapshotConfig {
    /// The effective source: `source` when set, else `dir` when `dir` is set, else `sink`.
    pub fn source(&self) -> SourceKind {
        match (self.source_kind, &self.dir) {
            (Some(k), _) => k,
            (None, Some(_)) => SourceKind::Dir,
            (None, None) => SourceKind::Sink,
        }
    }
}

/// `evaluation`: how many requests the engine evaluates at once, how the others wait, and the
/// wall-clock safety net behind the per-request CPU budget.
///
/// The policy's `timeouts.requestCpuBudget` counts the CPU time a request's own evaluation
/// consumed (thread CPU time of each synchronous evaluation segment). Evaluations beyond
/// `maxConcurrent` wait in a FIFO queue instead of time-slicing the pod's CPU quota; a full
/// queue or a wait longer than `queueTimeoutMillis` (or the message deadline, whichever comes
/// first) gives the request `overloaded` under the policy's failure mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct EvaluationConfig {
    /// Evaluations running at once; 0 = the CPUs available to the pod (the cgroup v2
    /// `cpu.max` quota rounded up, else the available parallelism).
    pub max_concurrent: usize,
    /// Evaluations waiting for a slot; 0 = no queue. Beyond it requests get `overloaded`.
    pub max_queued: usize,
    /// Longest wait for a slot in milliseconds.
    pub queue_timeout_millis: u64,
    /// Wall-clock ceiling of one request's evaluation in milliseconds (the sum of its
    /// evaluation segments, queue wait excluded), never below the policy's CPU budget.
    pub wall_ceiling_millis: u64,
}

impl Default for EvaluationConfig {
    fn default() -> Self {
        EvaluationConfig {
            max_concurrent: 0,
            max_queued: 256,
            queue_timeout_millis: 100,
            wall_ceiling_millis: 1000,
        }
    }
}

/// `audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct AuditConfig {
    /// JSON lines on stdout.
    pub stdout: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig { stdout: true }
    }
}

/// `testMode`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TestModeConfig {
    /// Log every request, allows included.
    pub enabled: bool,
    /// Log the `X-CRS-Test` marker.
    pub ftw_markers: bool,
}

/// `shutdown`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ShutdownConfig {
    /// Seconds to keep serving after readiness turns off.
    pub drain_seconds: u64,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        ShutdownConfig { drain_seconds: 15 }
    }
}

/// `logFormat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LogFormat {
    /// JSON lines.
    Json,
    /// Human-readable text.
    Text,
}

impl std::str::FromStr for LogFormat {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "json" => Ok(LogFormat::Json),
            "text" => Ok(LogFormat::Text),
            _ => Err(err("logFormat", "expected json or text")),
        }
    }
}

fn err(path: &str, message: impl Into<String>) -> ConfigError {
    ConfigError {
        path: path.to_owned(),
        message: message.into(),
    }
}

/// Largest configuration file accepted.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

impl DataPlaneConfig {
    /// Parses YAML (unknown keys rejected) and validates.
    pub fn from_yaml(input: &[u8]) -> Result<Self, ConfigError> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err(err("", "configuration file larger than 1 MiB"));
        }
        let text = std::str::from_utf8(input).map_err(|_| err("", "not UTF-8"))?;
        let cfg: DataPlaneConfig = if text.trim().is_empty() {
            DataPlaneConfig::default()
        } else {
            let mut options = serde_saphyr::Options::default();
            options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
            options.with_snippet = false;
            serde_saphyr::from_str_with_options(text, options)
                .map_err(|e| err("", e.to_string()))?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks values the types cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.tls.gateway.enabled {
            return Err(err(
                "tls.gateway.enabled",
                "gateway TLS is not available in this build",
            ));
        }
        if self.grpc.max_message_bytes <= 16 * 1024 * 1024 {
            return Err(err(
                "grpc.maxMessageBytes",
                "must exceed the 16 MiB body maximum",
            ));
        }
        if self.grpc.max_streams == 0 || self.grpc.max_concurrent_streams_per_connection == 0 {
            return Err(err("grpc", "stream limits must be positive"));
        }
        if self.http.max_body_bytes == 0 || self.http.max_body_bytes > 64 * 1024 * 1024 {
            return Err(err("http.maxBodyBytes", "must be 1 byte to 64 MiB"));
        }
        if self.http.request_timeout_seconds == 0 {
            return Err(err("http.requestTimeoutSeconds", "must be positive"));
        }
        if self.evaluation.max_concurrent > 4096 {
            return Err(err("evaluation.maxConcurrent", "must be 0 (auto) to 4096"));
        }
        if self.evaluation.max_queued > 1_000_000 {
            return Err(err("evaluation.maxQueued", "must be 0 to 1000000"));
        }
        if self.evaluation.queue_timeout_millis == 0
            || self.evaluation.queue_timeout_millis > 60_000
        {
            return Err(err("evaluation.queueTimeoutMillis", "must be 1 to 60000"));
        }
        if self.evaluation.wall_ceiling_millis == 0 || self.evaluation.wall_ceiling_millis > 600_000
        {
            return Err(err("evaluation.wallCeilingMillis", "must be 1 to 600000"));
        }
        match (self.snapshot.source(), &self.snapshot.dir) {
            (SourceKind::Dir, None) => {
                return Err(err("snapshot.dir", "required with source: dir"));
            }
            (SourceKind::Sink, Some(_)) => {
                return Err(err("snapshot.dir", "only used with source: dir"));
            }
            (SourceKind::Sink, None) => {
                if self.tls.snapshot.controller_san.trim().is_empty() {
                    return Err(err("tls.snapshot.controllerSan", "must not be empty"));
                }
                if self.snapshot.object_cache_bytes == 0 {
                    return Err(err("snapshot.objectCacheBytes", "must be positive"));
                }
            }
            (SourceKind::Dir, Some(_)) => {}
        }
        let console = &self.tls.snapshot.console;
        match (&console.ca_file, console.san.trim().is_empty()) {
            (Some(_), true) => {
                return Err(err(
                    "tls.snapshot.console.san",
                    "required with tls.snapshot.console.caFile",
                ));
            }
            (None, false) => {
                return Err(err(
                    "tls.snapshot.console.caFile",
                    "required with tls.snapshot.console.san",
                ));
            }
            (Some(_), false)
                if console
                    .san
                    .eq_ignore_ascii_case(&self.tls.snapshot.controller_san) =>
            {
                return Err(err(
                    "tls.snapshot.console.san",
                    "must differ from tls.snapshot.controllerSan",
                ));
            }
            _ => {}
        }
        let mut seen = Vec::new();
        for (i, k) in self.adapters.order.iter().enumerate() {
            if !matches!(
                k,
                GatewayKind::EnvoyGateway | GatewayKind::Kgateway | GatewayKind::Istio
            ) {
                return Err(err(
                    &format!("adapters.order[{i}]"),
                    "only envoy-gateway, kgateway and istio map ext_proc requests",
                ));
            }
            if seen.contains(k) {
                return Err(err(&format!("adapters.order[{i}]"), "duplicate adapter"));
            }
            seen.push(*k);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_example_parses() {
        let yaml = br#"
listen: {grpc: 0.0.0.0:9002, http: 0.0.0.0:8081, snapshot: 0.0.0.0:9444, admin: 0.0.0.0:9090}
tls:
  gateway: {enabled: false, certFile: null, keyFile: null, clientCaFile: null}
  snapshot: {certFile: /etc/fastwaf/tls/tls.crt, keyFile: /etc/fastwaf/tls/tls.key, caFile: /etc/fastwaf/tls/ca.crt,
             controllerSan: fastwaf-controller.fastwaf-system.svc}
grpc: {maxMessageBytes: 17825792, maxConcurrentStreamsPerConnection: 1024, maxStreams: 10000, keepaliveSeconds: 30}
http: {maxBodyBytes: 16777216, maxHeaderBytes: 65536, requestTimeoutSeconds: 10}
adapters: {order: [envoy-gateway, kgateway, istio]}
snapshot: {objectCacheBytes: 536870912, maxObjectBytes: 67108864, noSnapshotAction: gateway}
evaluation: {maxConcurrent: 0, maxQueued: 256, queueTimeoutMillis: 100, wallCeilingMillis: 1000}
audit: {stdout: true}
testMode: {enabled: false, ftwMarkers: false}
shutdown: {drainSeconds: 15}
logFormat: json
"#;
        let cfg = DataPlaneConfig::from_yaml(yaml).unwrap();
        assert_eq!(cfg, DataPlaneConfig::default());
        assert_eq!(
            DataPlaneConfig::from_yaml(b"").unwrap(),
            DataPlaneConfig::default()
        );
        assert_eq!(cfg.snapshot.source(), SourceKind::Sink);
        for (text, want) in [
            ("gateway", NoSnapshotAction::Gateway),
            ("failClosed", NoSnapshotAction::FailClosed),
            ("allow", NoSnapshotAction::Allow),
        ] {
            let yaml = format!("snapshot: {{noSnapshotAction: {text}}}");
            let cfg = DataPlaneConfig::from_yaml(yaml.as_bytes()).unwrap();
            assert_eq!(cfg.snapshot.no_snapshot_action, want);
        }
    }

    #[test]
    fn snapshot_source_selection() {
        let dir = DataPlaneConfig::from_yaml(b"snapshot: {dir: /tmp/snap}").unwrap();
        assert_eq!(dir.snapshot.source(), SourceKind::Dir);
        let explicit =
            DataPlaneConfig::from_yaml(b"snapshot: {source: dir, dir: /tmp/snap}").unwrap();
        assert_eq!(explicit.snapshot.source(), SourceKind::Dir);
        let sink = DataPlaneConfig::from_yaml(b"snapshot: {source: sink}").unwrap();
        assert_eq!(sink.snapshot.source(), SourceKind::Sink);
    }

    #[test]
    fn rejects_unknown_and_invalid() {
        for bad in [
            &b"unknown: 1"[..],
            b"grpc: {maxMessageBytes: 1024}",
            b"adapters: {order: [traefik]}",
            b"adapters: {order: [istio, istio]}",
            b"tls: {gateway: {enabled: true}}",
            b"snapshot: {noSnapshotAction: maybe}",
            b"listen: {grpc: nowhere}",
            b"http: {maxBodyBytes: 0}",
            b"logFormat: json\nlogFormat: text",
            b"snapshot: {source: dir}",
            b"snapshot: {source: sink, dir: /tmp/snap}",
            b"snapshot: {source: push}",
            b"tls: {snapshot: {controllerSan: ''}}",
            b"evaluation: {queueTimeoutMillis: 0}",
            b"evaluation: {wallCeilingMillis: 0}",
            b"evaluation: {maxConcurrent: 5000}",
            b"evaluation: {maxQueued: -1}",
            b"evaluation: {slots: 2}",
        ] {
            assert!(
                DataPlaneConfig::from_yaml(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
