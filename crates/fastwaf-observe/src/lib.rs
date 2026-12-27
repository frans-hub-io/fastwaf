//! FastWAF observability (FW-R81): stdout logging as before, plus OTLP export of traces and
//! logs when the standard `OTEL_*` variables ask for it ([`config`]).
//!
//! With no OTLP endpoint set nothing changes: no exporter is built, no thread started, and
//! [`RequestSpan::start`], [`traces_active`] and [`logs_active`] are single atomic loads.
//!
//! With export on:
//!
//! - traces: the data plane's [`RequestSpan`] per inspected request (a child of the gateway's
//!   `traceparent`), and every `tracing` span (the controller's reconcile spans) through
//!   `tracing-opentelemetry`;
//! - logs: every `tracing` event that passes `RUST_LOG`, and the audit events
//!   ([`emit_audit_log`]), carrying the trace and span ids current when they were emitted.
//!
//! Export runs on batch processor threads: request handling only enqueues. Each signal's queue
//! is bounded ([`gate`]); refused items and items of failed exports are counted in
//! `fastwaf_otlp_dropped_total{signal, reason}` ([`register_metrics`]). Export requests have a
//! timeout, and a missing collector affects neither readiness nor request handling.

pub mod config;
pub mod gate;
pub mod request;

use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, SystemTime};

use opentelemetry::logs::{AnyValue, LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry::trace::TracerProvider;
use opentelemetry::{KeyValue, StringValue};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{BatchLogProcessor, SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::trace::{BatchSpanProcessor, Sampler, SdkTracer, SdkTracerProvider};
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub use config::{ConfigError, OtlpConfig, Protocol, SamplerConfig};
pub use request::{RequestAttributes, RequestSpan, SpanParent, enter_log_context};

use crate::config::{BatchSettings, RootSampler, SignalConfig, TlsFiles};
use crate::gate::{
    CountingLogExporter, CountingSpanExporter, Gate, GatedLogProcessor, GatedSpanProcessor,
};

/// `fastwaf_otlp_dropped_total`.
pub const DROPPED_TOTAL: &str = "fastwaf_otlp_dropped_total";

/// Name of the instrumentation scope of FastWAF's spans and logs.
pub const SCOPE: &str = "fastwaf";

/// Time the exporters get to flush on shutdown.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Filter used when `RUST_LOG` is not set: `info`, and the OpenTelemetry SDK's own
/// diagnostics (export errors) from `warn`. The Kubernetes client writes whole answers it cannot
/// read as warnings; the controller names the objects itself.
pub const DEFAULT_FILTER: &str = "info,opentelemetry=warn,opentelemetry_sdk=warn,\
     opentelemetry_otlp=warn,kube_client::client=error";

/// Targets whose events never go to OTLP logs: the exporter's own stack, so an export problem
/// cannot feed on itself.
const EXPORT_TARGETS: [&str; 8] = [
    "opentelemetry",
    "tonic",
    "h2",
    "hyper",
    "reqwest",
    "tower",
    "rustls",
    "tracing_opentelemetry",
];

static TRACER: OnceLock<SdkTracer> = OnceLock::new();
static LOGGER: OnceLock<SdkLogger> = OnceLock::new();

/// Labels of [`DROPPED_TOTAL`].
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DroppedLabels {
    /// `traces` or `logs`.
    pub signal: &'static str,
    /// `queue_full` or `export_failed`.
    pub reason: &'static str,
}

static DROPPED: LazyLock<Family<DroppedLabels, Counter>> = LazyLock::new(Family::default);

fn dropped(signal: &'static str, reason: &'static str) -> Counter {
    DROPPED
        .get_or_create(&DroppedLabels { signal, reason })
        .clone()
}

/// The global request tracer when trace export is on.
#[inline]
pub fn tracer() -> Option<&'static SdkTracer> {
    TRACER.get()
}

/// True when traces are exported.
#[inline]
pub fn traces_active() -> bool {
    TRACER.get().is_some()
}

/// True when logs are exported.
#[inline]
pub fn logs_active() -> bool {
    LOGGER.get().is_some()
}

/// True when traces or logs are exported.
#[inline]
pub fn active() -> bool {
    traces_active() || logs_active()
}

/// Registers `fastwaf_otlp_dropped_total` in `registry` when export is on (the metric does not
/// exist otherwise).
pub fn register_metrics(registry: &mut Registry) {
    if active() {
        registry.register(
            DROPPED_TOTAL.trim_end_matches("_total"),
            "Spans and log records not exported over OTLP, by signal and reason (queue_full, export_failed)",
            DROPPED.clone(),
        );
    }
}

/// Emits one audit event as an OTLP log record when log export is on: the body is the event's
/// `fields` JSON (the stdout line's `fields`), the trace context the current one
/// ([`enter_log_context`]).
pub fn emit_audit_log(target: &'static str, fields: &[u8], at: SystemTime) {
    let Some(logger) = LOGGER.get() else {
        return;
    };
    let mut record = logger.create_log_record();
    record.set_target(target);
    record.set_event_name("fastwaf.audit");
    record.set_severity_number(Severity::Info);
    record.set_severity_text("INFO");
    record.set_timestamp(at);
    record.set_observed_timestamp(SystemTime::now());
    record.set_body(AnyValue::String(StringValue::from(
        String::from_utf8_lossy(fields).into_owned(),
    )));
    logger.emit(record);
}

/// Stdout log line format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line.
    Json,
    /// Human-readable text.
    Text,
}

/// A failure to start telemetry.
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    /// An invalid `OTEL_*` variable.
    #[error("{0}")]
    Config(#[from] ConfigError),
    /// An exporter could not be built.
    #[error("OTLP {signal} exporter: {message}")]
    Exporter {
        /// `traces` or `logs`.
        signal: &'static str,
        /// What failed.
        message: String,
    },
}

/// The running exporters; [`Telemetry::shutdown`] flushes them.
#[derive(Debug, Default)]
pub struct Telemetry {
    traces: Option<SdkTracerProvider>,
    logs: Option<SdkLoggerProvider>,
}

impl Telemetry {
    /// True when anything is exported.
    pub fn enabled(&self) -> bool {
        self.traces.is_some() || self.logs.is_some()
    }

    /// Flushes and stops the exporters, each within [`SHUTDOWN_TIMEOUT`].
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if let Some(t) = self.traces.take() {
            let _ = t.shutdown_with_timeout(SHUTDOWN_TIMEOUT);
        }
        if let Some(l) = self.logs.take() {
            let _ = l.shutdown_with_timeout(SHUTDOWN_TIMEOUT);
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Installs the global logger: stdout as before, plus OTLP traces and logs when the
/// environment asks for them ([`OtlpConfig::from_env`] with `default_service` as
/// `service.name`). Once per process; a second call keeps the first subscriber. gRPC export
/// needs a Tokio runtime entered on the calling thread.
pub fn init(format: LogFormat, default_service: &str) -> Result<Telemetry, InitError> {
    let cfg = OtlpConfig::from_env(default_service)?;
    init_with(format, cfg.as_ref())
}

/// [`init`] with explicit settings (`None`: stdout only).
pub fn init_with(format: LogFormat, cfg: Option<&OtlpConfig>) -> Result<Telemetry, InitError> {
    let telemetry = match cfg {
        Some(c) => build(c)?,
        None => Telemetry::default(),
    };
    let filter =
        || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
    let stdout = match format {
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(false)
            .with_current_span(false)
            .with_span_list(false)
            .boxed(),
        LogFormat::Text => tracing_subscriber::fmt::layer().boxed(),
    };
    let span_layer = telemetry.traces.as_ref().map(|p| {
        tracing_opentelemetry::layer()
            .with_tracer(p.tracer(SCOPE))
            .with_filter(filter())
    });
    let log_layer = telemetry.logs.as_ref().map(|p| {
        opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(p)
            .with_filter(filter())
            .with_filter(tracing_subscriber::filter::filter_fn(|m| {
                !EXPORT_TARGETS.iter().any(|t| m.target().starts_with(t))
            }))
    });
    let installed = tracing_subscriber::registry()
        .with(stdout.with_filter(filter()))
        .with(span_layer)
        .with(log_layer)
        .try_init()
        .is_ok();
    if installed {
        if let Some(p) = &telemetry.traces {
            let _ = TRACER.set(p.tracer(SCOPE));
        }
        if let Some(p) = &telemetry.logs {
            let _ = LOGGER.set(p.logger(SCOPE));
        }
        if let Some(c) = cfg {
            tracing::info!(
                traces = c.traces.as_ref().map(|s| s.protocol.as_str()),
                logs = c.logs.as_ref().map(|s| s.protocol.as_str()),
                service = %c.service_name,
                "OTLP export on"
            );
        }
    }
    Ok(telemetry)
}

/// The exporters of `cfg`, not installed globally (tests use them directly).
pub fn build(cfg: &OtlpConfig) -> Result<Telemetry, InitError> {
    let resource = resource(cfg);
    let traces = match &cfg.traces {
        Some(sig) => Some(build_traces(cfg, sig, resource.clone())?),
        None => None,
    };
    let logs = match &cfg.logs {
        Some(sig) => Some(build_logs(cfg, sig, resource)?),
        None => None,
    };
    for signal in ["traces", "logs"] {
        for reason in ["queue_full", "export_failed"] {
            let _ = dropped(signal, reason);
        }
    }
    Ok(Telemetry { traces, logs })
}

fn resource(cfg: &OtlpConfig) -> Resource {
    let mut attrs: Vec<KeyValue> = cfg
        .resource
        .iter()
        .map(|(k, v)| KeyValue::new(k.clone(), v.clone()))
        .collect();
    let has = |k: &str| cfg.resource.iter().any(|(key, _)| key == k);
    if !has("service.version") {
        attrs.push(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")));
    }
    for (key, var) in [
        ("k8s.pod.name", "POD_NAME"),
        ("k8s.namespace.name", "POD_NAMESPACE"),
        ("k8s.pod.uid", "POD_UID"),
    ] {
        if !has(key)
            && let Ok(v) = std::env::var(var)
            && !v.is_empty()
        {
            attrs.push(KeyValue::new(key, v));
        }
    }
    Resource::builder_empty()
        .with_service_name(cfg.service_name.clone())
        .with_attributes(attrs)
        .build()
}

fn root_sampler(r: RootSampler) -> Sampler {
    match r {
        RootSampler::AlwaysOn => Sampler::AlwaysOn,
        RootSampler::AlwaysOff => Sampler::AlwaysOff,
        RootSampler::TraceIdRatio(x) => Sampler::TraceIdRatioBased(x),
    }
}

fn sampler(s: SamplerConfig) -> Sampler {
    match s {
        SamplerConfig::AlwaysOn => Sampler::AlwaysOn,
        SamplerConfig::AlwaysOff => Sampler::AlwaysOff,
        SamplerConfig::TraceIdRatio(x) => Sampler::TraceIdRatioBased(x),
        SamplerConfig::ParentBased(r) => Sampler::ParentBased(Box::new(root_sampler(r))),
    }
}

fn exporter_err(signal: &'static str) -> impl Fn(String) -> InitError {
    move |message| InitError::Exporter { signal, message }
}

fn is_https(sig: &SignalConfig) -> bool {
    sig.endpoint.starts_with("https://")
}

/// PEM bytes of the CA bundle and of the client certificate and key.
type TlsPem = (Option<Vec<u8>>, Option<(Vec<u8>, Vec<u8>)>);

fn read_tls(tls: &TlsFiles) -> Result<TlsPem, String> {
    let read = |p: &std::path::Path| {
        std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()))
    };
    let ca = tls.ca.as_deref().map(read).transpose()?;
    let identity = match (&tls.client_cert, &tls.client_key) {
        (Some(c), Some(k)) => Some((read(c)?, read(k)?)),
        _ => None,
    };
    Ok((ca, identity))
}

fn tonic_tls(tls: &TlsFiles) -> Result<tonic::transport::ClientTlsConfig, String> {
    let (ca, identity) = read_tls(tls)?;
    let mut c = tonic::transport::ClientTlsConfig::new().with_native_roots();
    if let Some(ca) = ca {
        c = c.ca_certificate(tonic::transport::Certificate::from_pem(ca));
    }
    if let Some((cert, key)) = identity {
        c = c.identity(tonic::transport::Identity::from_pem(cert, key));
    }
    Ok(c)
}

fn http_client(sig: &SignalConfig, tls: &TlsFiles) -> Result<reqwest::blocking::Client, String> {
    let (ca, identity) = if is_https(sig) {
        read_tls(tls)?
    } else {
        (None, None)
    };
    let timeout = sig.timeout;
    std::thread::Builder::new()
        .name("fastwaf-otlp-init".into())
        .spawn(move || {
            let mut b = reqwest::blocking::Client::builder()
                .timeout(timeout)
                .connect_timeout(timeout);
            if let Some(ca) = ca {
                let certs = reqwest::Certificate::from_pem_bundle(&ca)
                    .map_err(|e| format!("OTEL_EXPORTER_OTLP_CERTIFICATE: {e}"))?;
                b = b.tls_certs_merge(certs);
            }
            if let Some((mut cert, key)) = identity {
                cert.push(b'\n');
                cert.extend_from_slice(&key);
                let id = reqwest::Identity::from_pem(&cert)
                    .map_err(|e| format!("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE: {e}"))?;
                b = b.identity(id);
            }
            b.build().map_err(|e| e.to_string())
        })
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|_| "HTTP client set-up panicked".to_owned())?
}

fn need_runtime(sig: &SignalConfig) -> Result<(), String> {
    if sig.protocol == Protocol::Grpc && tokio::runtime::Handle::try_current().is_err() {
        return Err("gRPC export must be set up inside a Tokio runtime".into());
    }
    Ok(())
}

fn span_exporter(
    sig: &SignalConfig,
    tls: &TlsFiles,
) -> Result<opentelemetry_otlp::SpanExporter, String> {
    need_runtime(sig)?;
    let built = match sig.protocol {
        Protocol::Grpc => {
            let mut b = opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .with_endpoint(sig.endpoint.clone())
                .with_timeout(sig.timeout);
            if is_https(sig) {
                b = b.with_tls_config(tonic_tls(tls)?);
            }
            b.build()
        }
        Protocol::HttpProtobuf => opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_endpoint(sig.endpoint.clone())
            .with_timeout(sig.timeout)
            .with_http_client(http_client(sig, tls)?)
            .build(),
    };
    built.map_err(|e| e.to_string())
}

fn log_exporter(
    sig: &SignalConfig,
    tls: &TlsFiles,
) -> Result<opentelemetry_otlp::LogExporter, String> {
    need_runtime(sig)?;
    let built = match sig.protocol {
        Protocol::Grpc => {
            let mut b = opentelemetry_otlp::LogExporter::builder()
                .with_tonic()
                .with_endpoint(sig.endpoint.clone())
                .with_timeout(sig.timeout);
            if is_https(sig) {
                b = b.with_tls_config(tonic_tls(tls)?);
            }
            b.build()
        }
        Protocol::HttpProtobuf => opentelemetry_otlp::LogExporter::builder()
            .with_http()
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_endpoint(sig.endpoint.clone())
            .with_timeout(sig.timeout)
            .with_http_client(http_client(sig, tls)?)
            .build(),
    };
    built.map_err(|e| e.to_string())
}

fn gate_for(signal: &'static str, b: &BatchSettings) -> Arc<Gate> {
    Gate::new(
        b.max_queue,
        dropped(signal, "queue_full"),
        dropped(signal, "export_failed"),
    )
}

fn build_traces(
    cfg: &OtlpConfig,
    sig: &SignalConfig,
    resource: Resource,
) -> Result<SdkTracerProvider, InitError> {
    let exporter = span_exporter(sig, &cfg.tls).map_err(exporter_err("traces"))?;
    let b = &cfg.span_batch;
    let gate = gate_for("traces", b);
    let batch = BatchSpanProcessor::builder(CountingSpanExporter::new(exporter, Arc::clone(&gate)))
        .with_batch_config(
            opentelemetry_sdk::trace::BatchConfigBuilder::default()
                .with_max_queue_size(b.max_queue)
                .with_max_export_batch_size(b.max_batch)
                .with_scheduled_delay(b.delay)
                .build(),
        )
        .build();
    Ok(SdkTracerProvider::builder()
        .with_span_processor(GatedSpanProcessor::new(batch, gate))
        .with_sampler(sampler(cfg.sampler))
        .with_resource(resource)
        .build())
}

fn build_logs(
    cfg: &OtlpConfig,
    sig: &SignalConfig,
    resource: Resource,
) -> Result<SdkLoggerProvider, InitError> {
    let exporter = log_exporter(sig, &cfg.tls).map_err(exporter_err("logs"))?;
    let b = &cfg.log_batch;
    let gate = gate_for("logs", b);
    let batch = BatchLogProcessor::builder(CountingLogExporter::new(exporter, Arc::clone(&gate)))
        .with_batch_config(
            opentelemetry_sdk::logs::BatchConfigBuilder::default()
                .with_max_queue_size(b.max_queue)
                .with_max_export_batch_size(b.max_batch)
                .with_scheduled_delay(b.delay)
                .build(),
        )
        .build();
    Ok(SdkLoggerProvider::builder()
        .with_log_processor(GatedLogProcessor::new(batch, gate))
        .with_resource(resource)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_active_or_registered_without_export() {
        assert!(!active());
        let mut r = Registry::default();
        register_metrics(&mut r);
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, &r).unwrap();
        assert!(!out.contains("fastwaf_otlp"));
        emit_audit_log("audit", b"{}", SystemTime::now());
    }

    #[test]
    fn grpc_export_needs_a_runtime_and_http_does_not() {
        let cfg = OtlpConfig::from_lookup("fastwaf-dataplane", |k| match k {
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("http://127.0.0.1:9".into()),
            "OTEL_EXPORTER_OTLP_PROTOCOL" => Some("grpc".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let e = build(&cfg).unwrap_err();
        assert!(e.to_string().contains("Tokio runtime"), "{e}");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let t = {
            let _g = rt.enter();
            build(&cfg).unwrap()
        };
        assert!(t.enabled());
        drop(t);
        let http = OtlpConfig::from_lookup("fastwaf-controller", |k| {
            (k == "OTEL_EXPORTER_OTLP_ENDPOINT").then(|| "http://127.0.0.1:9".into())
        })
        .unwrap()
        .unwrap();
        let t = build(&http).unwrap();
        assert!(t.enabled());
        t.shutdown();
    }

    #[test]
    fn missing_tls_files_are_reported() {
        let cfg = OtlpConfig::from_lookup("fastwaf-dataplane", |k| match k {
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("https://collector.example.com:4318".into()),
            "OTEL_EXPORTER_OTLP_CERTIFICATE" => Some("/nonexistent/ca.crt".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let e = build(&cfg).unwrap_err();
        assert!(e.to_string().contains("/nonexistent/ca.crt"), "{e}");
    }

    #[test]
    fn resource_has_the_service_and_version() {
        let cfg = OtlpConfig::from_lookup("fastwaf-controller", |k| match k {
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("http://collector.example.com:4318".into()),
            "OTEL_RESOURCE_ATTRIBUTES" => Some("deployment.environment=prod".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let r = resource(&cfg);
        let get = |k: &'static str| {
            r.get(&opentelemetry::Key::from_static_str(k))
                .map(|v| v.to_string())
        };
        assert_eq!(get("service.name").as_deref(), Some("fastwaf-controller"));
        assert_eq!(
            get("service.version").as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(get("deployment.environment").as_deref(), Some("prod"));
    }
}
