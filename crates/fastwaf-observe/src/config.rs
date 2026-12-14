//! OTLP export settings from the standard `OTEL_*` environment variables.
//!
//! Export is on when `OTEL_EXPORTER_OTLP_ENDPOINT` or a signal endpoint
//! (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`) is set and
//! `OTEL_SDK_DISABLED` is not `true`. `OTEL_TRACES_EXPORTER=none` or `OTEL_LOGS_EXPORTER=none`
//! turns one signal off. Header variables (`OTEL_EXPORTER_OTLP_HEADERS` and the per-signal ones)
//! are read by the exporter itself and never pass through this module, so their values (often
//! credentials) are never logged.

use std::path::PathBuf;
use std::time::Duration;

use percent_encoding::percent_decode_str;

/// An invalid `OTEL_*` variable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{var}: {message}")]
pub struct ConfigError {
    /// The variable.
    pub var: &'static str,
    /// What is wrong with it.
    pub message: String,
}

fn err(var: &'static str, message: impl Into<String>) -> ConfigError {
    ConfigError {
        var,
        message: message.into(),
    }
}

/// OTLP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// OTLP over gRPC (`grpc`, usually port 4317).
    Grpc,
    /// OTLP over HTTP with protobuf bodies (`http/protobuf`, usually port 4318).
    HttpProtobuf,
}

impl Protocol {
    /// The `OTEL_EXPORTER_OTLP_PROTOCOL` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Grpc => "grpc",
            Protocol::HttpProtobuf => "http/protobuf",
        }
    }
}

/// Where and how one signal is exported.
#[derive(Debug, Clone, PartialEq)]
pub struct SignalConfig {
    /// Full endpoint: for HTTP the URL including `/v1/traces` or `/v1/logs`.
    pub endpoint: String,
    /// Transport.
    pub protocol: Protocol,
    /// Time limit of one export request.
    pub timeout: Duration,
}

/// Head sampler of the data plane's request spans and the controller's spans.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SamplerConfig {
    /// Every trace.
    AlwaysOn,
    /// No trace.
    AlwaysOff,
    /// A fraction of traces by trace id.
    TraceIdRatio(f64),
    /// Follow the incoming `traceparent` sampled flag; for requests without one, the inner
    /// sampler decides.
    ParentBased(RootSampler),
}

/// The root sampler of [`SamplerConfig::ParentBased`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RootSampler {
    /// Every root trace.
    AlwaysOn,
    /// No root trace.
    AlwaysOff,
    /// A fraction of root traces.
    TraceIdRatio(f64),
}

/// Batch processor limits of one signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSettings {
    /// Items waiting for export; more are dropped and counted.
    pub max_queue: usize,
    /// Items per export request.
    pub max_batch: usize,
    /// Delay between two exports.
    pub delay: Duration,
}

/// TLS files for an `https` endpoint (PEM).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsFiles {
    /// CA certificates trusted in addition to the system roots
    /// (`OTEL_EXPORTER_OTLP_CERTIFICATE`).
    pub ca: Option<PathBuf>,
    /// Client certificate (`OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`).
    pub client_cert: Option<PathBuf>,
    /// Client key (`OTEL_EXPORTER_OTLP_CLIENT_KEY`).
    pub client_key: Option<PathBuf>,
}

/// OTLP export settings.
#[derive(Debug, Clone, PartialEq)]
pub struct OtlpConfig {
    /// `service.name`.
    pub service_name: String,
    /// Resource attributes from `OTEL_RESOURCE_ATTRIBUTES` (without `service.name`).
    pub resource: Vec<(String, String)>,
    /// Trace export, `None` when off.
    pub traces: Option<SignalConfig>,
    /// Log export, `None` when off.
    pub logs: Option<SignalConfig>,
    /// Trace sampler.
    pub sampler: SamplerConfig,
    /// Span batch limits (`OTEL_BSP_*`).
    pub span_batch: BatchSettings,
    /// Log batch limits (`OTEL_BLRP_*`).
    pub log_batch: BatchSettings,
    /// TLS files.
    pub tls: TlsFiles,
}

/// Default export timeout (`OTEL_EXPORTER_OTLP_TIMEOUT`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest accepted export timeout.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest accepted queue.
pub const MAX_QUEUE: usize = 65_536;

const ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const PROTOCOL: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
const TIMEOUT: &str = "OTEL_EXPORTER_OTLP_TIMEOUT";

struct SignalVars {
    exporter: &'static str,
    endpoint: &'static str,
    protocol: &'static str,
    timeout: &'static str,
    path: &'static str,
}

const TRACES: SignalVars = SignalVars {
    exporter: "OTEL_TRACES_EXPORTER",
    endpoint: "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    protocol: "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    timeout: "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
    path: "/v1/traces",
};

const LOGS: SignalVars = SignalVars {
    exporter: "OTEL_LOGS_EXPORTER",
    endpoint: "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    protocol: "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    timeout: "OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
    path: "/v1/logs",
};

impl OtlpConfig {
    /// Settings from the process environment; `Ok(None)` when export is off.
    pub fn from_env(default_service: &str) -> Result<Option<Self>, ConfigError> {
        Self::from_lookup(default_service, |k| std::env::var(k).ok())
    }

    /// Settings from `lookup` (a variable name to its value); `Ok(None)` when export is off.
    pub fn from_lookup(
        default_service: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ConfigError> {
        let get = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        if get("OTEL_SDK_DISABLED").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            return Ok(None);
        }
        let traces = signal(&get, &TRACES)?;
        let logs = signal(&get, &LOGS)?;
        if traces.is_none() && logs.is_none() {
            return Ok(None);
        }
        let mut resource = match get("OTEL_RESOURCE_ATTRIBUTES") {
            Some(v) => parse_resource_attributes(&v),
            None => Vec::new(),
        };
        let from_resource = resource
            .iter()
            .position(|(k, _)| k == "service.name")
            .map(|i| resource.remove(i).1);
        let service_name = get("OTEL_SERVICE_NAME")
            .or(from_resource)
            .unwrap_or_else(|| default_service.to_owned());
        let tls = TlsFiles {
            ca: get("OTEL_EXPORTER_OTLP_CERTIFICATE").map(PathBuf::from),
            client_cert: get("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE").map(PathBuf::from),
            client_key: get("OTEL_EXPORTER_OTLP_CLIENT_KEY").map(PathBuf::from),
        };
        if tls.client_cert.is_some() != tls.client_key.is_some() {
            return Err(err(
                "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
                "set together with OTEL_EXPORTER_OTLP_CLIENT_KEY",
            ));
        }
        Ok(Some(OtlpConfig {
            service_name,
            resource,
            traces,
            logs,
            sampler: sampler(&get)?,
            span_batch: batch(&get, "OTEL_BSP", 2048, 512, 5000)?,
            log_batch: batch(&get, "OTEL_BLRP", 2048, 512, 1000)?,
            tls,
        }))
    }
}

fn signal(
    get: &impl Fn(&str) -> Option<String>,
    vars: &SignalVars,
) -> Result<Option<SignalConfig>, ConfigError> {
    match get(vars.exporter)
        .map(|v| v.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("otlp") => {}
        Some("none") => return Ok(None),
        Some(other) => {
            return Err(err(
                vars.exporter,
                format!("`{other}` is not supported: use otlp or none"),
            ));
        }
    }
    let protocol = match get(vars.protocol).or_else(|| get(PROTOCOL)) {
        None => Protocol::HttpProtobuf,
        Some(p) => match p.to_ascii_lowercase().as_str() {
            "grpc" => Protocol::Grpc,
            "http/protobuf" => Protocol::HttpProtobuf,
            other => {
                let var = if get(vars.protocol).is_some() {
                    vars.protocol
                } else {
                    PROTOCOL
                };
                return Err(err(
                    var,
                    format!("`{other}` is not supported: use grpc or http/protobuf"),
                ));
            }
        },
    };
    let endpoint = match (get(vars.endpoint), get(ENDPOINT)) {
        (Some(e), _) => {
            check_url(vars.endpoint, &e)?;
            e
        }
        (None, Some(e)) => {
            check_url(ENDPOINT, &e)?;
            match protocol {
                Protocol::Grpc => e,
                Protocol::HttpProtobuf => format!("{}{}", e.trim_end_matches('/'), vars.path),
            }
        }
        (None, None) => return Ok(None),
    };
    let timeout = match (get(vars.timeout), get(TIMEOUT)) {
        (Some(t), _) => millis(vars.timeout, &t)?,
        (None, Some(t)) => millis(TIMEOUT, &t)?,
        (None, None) => DEFAULT_TIMEOUT,
    };
    Ok(Some(SignalConfig {
        endpoint,
        protocol,
        timeout,
    }))
}

fn check_url(var: &'static str, v: &str) -> Result<(), ConfigError> {
    let rest = v
        .strip_prefix("http://")
        .or_else(|| v.strip_prefix("https://"))
        .ok_or_else(|| err(var, "must start with http:// or https://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(err(var, "has no host"));
    }
    if v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err(var, "must not contain spaces"));
    }
    Ok(())
}

fn millis(var: &'static str, v: &str) -> Result<Duration, ConfigError> {
    let ms: u64 = v
        .parse()
        .map_err(|_| err(var, "must be a whole number of milliseconds"))?;
    let d = Duration::from_millis(ms);
    if d.is_zero() || d > MAX_TIMEOUT {
        return Err(err(var, "must be between 1 and 60000 milliseconds"));
    }
    Ok(d)
}

fn ratio(get: &impl Fn(&str) -> Option<String>) -> Result<f64, ConfigError> {
    const ARG: &str = "OTEL_TRACES_SAMPLER_ARG";
    match get(ARG) {
        None => Ok(1.0),
        Some(v) => match v.parse::<f64>() {
            Ok(r) if (0.0..=1.0).contains(&r) => Ok(r),
            _ => Err(err(ARG, "must be a number from 0 to 1")),
        },
    }
}

fn sampler(get: &impl Fn(&str) -> Option<String>) -> Result<SamplerConfig, ConfigError> {
    const VAR: &str = "OTEL_TRACES_SAMPLER";
    let name = get(VAR).map(|v| v.to_ascii_lowercase());
    Ok(match name.as_deref() {
        None | Some("parentbased_always_on") => SamplerConfig::ParentBased(RootSampler::AlwaysOn),
        Some("parentbased_always_off") => SamplerConfig::ParentBased(RootSampler::AlwaysOff),
        Some("parentbased_traceidratio") => {
            SamplerConfig::ParentBased(RootSampler::TraceIdRatio(ratio(get)?))
        }
        Some("always_on") => SamplerConfig::AlwaysOn,
        Some("always_off") => SamplerConfig::AlwaysOff,
        Some("traceidratio") => SamplerConfig::TraceIdRatio(ratio(get)?),
        Some(other) => {
            return Err(err(
                VAR,
                format!(
                    "`{other}` is not supported: use always_on, always_off, traceidratio, parentbased_always_on, parentbased_always_off or parentbased_traceidratio"
                ),
            ));
        }
    })
}

fn batch(
    get: &impl Fn(&str) -> Option<String>,
    prefix: &'static str,
    queue: usize,
    size: usize,
    delay_ms: u64,
) -> Result<BatchSettings, ConfigError> {
    let (queue_var, size_var, delay_var) = match prefix {
        "OTEL_BSP" => (
            "OTEL_BSP_MAX_QUEUE_SIZE",
            "OTEL_BSP_MAX_EXPORT_BATCH_SIZE",
            "OTEL_BSP_SCHEDULE_DELAY",
        ),
        _ => (
            "OTEL_BLRP_MAX_QUEUE_SIZE",
            "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE",
            "OTEL_BLRP_SCHEDULE_DELAY",
        ),
    };
    let count = |var: &'static str, default: usize| -> Result<usize, ConfigError> {
        match get(var) {
            None => Ok(default),
            Some(v) => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_QUEUE).contains(&n) => Ok(n),
                _ => Err(err(var, format!("must be a number from 1 to {MAX_QUEUE}"))),
            },
        }
    };
    let max_queue = count(queue_var, queue)?;
    let max_batch = count(size_var, size)?.min(max_queue);
    let delay = match get(delay_var) {
        None => Duration::from_millis(delay_ms),
        Some(v) => millis(delay_var, &v)?,
    };
    Ok(BatchSettings {
        max_queue,
        max_batch,
        delay,
    })
}

/// Parses `OTEL_RESOURCE_ATTRIBUTES`: comma-separated `key=value` pairs, values
/// percent-decoded; malformed pairs are skipped.
pub fn parse_resource_attributes(v: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in v.split(',') {
        let Some((k, val)) = pair.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.is_empty() {
            continue;
        }
        let Ok(val) = percent_decode_str(val.trim()).decode_utf8() else {
            continue;
        };
        out.retain(|(existing, _)| existing != k);
        out.push((k.to_owned(), val.into_owned()));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn cfg(vars: &[(&str, &str)]) -> Result<Option<OtlpConfig>, ConfigError> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        OtlpConfig::from_lookup("fastwaf-dataplane", |k| map.get(k).cloned())
    }

    #[test]
    fn export_is_off_without_an_endpoint() {
        assert_eq!(cfg(&[]), Ok(None));
        assert_eq!(cfg(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "  ")]), Ok(None));
        assert_eq!(
            cfg(&[
                ("OTEL_SERVICE_NAME", "x"),
                ("OTEL_TRACES_SAMPLER", "always_on")
            ]),
            Ok(None)
        );
        assert_eq!(
            cfg(&[
                (
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    "http://collector.example.com:4318"
                ),
                ("OTEL_SDK_DISABLED", "TRUE"),
            ]),
            Ok(None)
        );
        assert_eq!(
            cfg(&[
                (
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    "http://collector.example.com:4318"
                ),
                ("OTEL_TRACES_EXPORTER", "none"),
                ("OTEL_LOGS_EXPORTER", "none"),
            ]),
            Ok(None)
        );
    }

    #[test]
    fn the_generic_endpoint_gets_signal_paths_over_http_only() {
        let c = cfg(&[(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://collector.example.com:4318/",
        )])
        .unwrap()
        .unwrap();
        let t = c.traces.unwrap();
        assert_eq!(t.endpoint, "http://collector.example.com:4318/v1/traces");
        assert_eq!(t.protocol, Protocol::HttpProtobuf);
        assert_eq!(t.timeout, DEFAULT_TIMEOUT);
        assert_eq!(
            c.logs.unwrap().endpoint,
            "http://collector.example.com:4318/v1/logs"
        );
        assert_eq!(c.service_name, "fastwaf-dataplane");
        assert_eq!(c.sampler, SamplerConfig::ParentBased(RootSampler::AlwaysOn));
        assert_eq!(c.span_batch.max_queue, 2048);
        assert_eq!(c.log_batch.delay, Duration::from_secs(1));

        let c = cfg(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://198.51.100.7:4317"),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "2500"),
        ])
        .unwrap()
        .unwrap();
        let t = c.traces.unwrap();
        assert_eq!(t.endpoint, "https://198.51.100.7:4317");
        assert_eq!(t.protocol, Protocol::Grpc);
        assert_eq!(t.timeout, Duration::from_millis(2500));
    }

    #[test]
    fn signal_variables_win_over_generic_ones() {
        let c = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://collector.example.com:4317",
            ),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            (
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "https://logs.example.com/otlp/v1/logs",
            ),
            ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "500"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.traces.unwrap().protocol, Protocol::Grpc);
        let l = c.logs.unwrap();
        assert_eq!(l.endpoint, "https://logs.example.com/otlp/v1/logs");
        assert_eq!(l.protocol, Protocol::HttpProtobuf);
        assert_eq!(l.timeout, Duration::from_millis(500));

        let only_logs = cfg(&[(
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
            "http://collector.example.com:4318/v1/logs",
        )])
        .unwrap()
        .unwrap();
        assert!(only_logs.traces.is_none());
        assert!(only_logs.logs.is_some());

        let no_traces = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://collector.example.com:4318",
            ),
            ("OTEL_TRACES_EXPORTER", "none"),
        ])
        .unwrap()
        .unwrap();
        assert!(no_traces.traces.is_none());
        assert!(no_traces.logs.is_some());
    }

    #[test]
    fn service_name_and_resource_attributes() {
        let c = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://collector.example.com:4318",
            ),
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "deployment.environment=staging,team=edge%20waf,broken,=x,service.name=from-attrs",
            ),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.service_name, "from-attrs");
        assert_eq!(
            c.resource,
            vec![
                ("deployment.environment".to_owned(), "staging".to_owned()),
                ("team".to_owned(), "edge waf".to_owned()),
            ]
        );
        let c = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://collector.example.com:4318",
            ),
            ("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs"),
            ("OTEL_SERVICE_NAME", "waf-eu"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.service_name, "waf-eu");
        assert!(c.resource.is_empty());
    }

    #[test]
    fn samplers() {
        let base = (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://collector.example.com:4318",
        );
        let s = |name: &str, arg: Option<&str>| {
            let mut v = vec![base, ("OTEL_TRACES_SAMPLER", name)];
            if let Some(a) = arg {
                v.push(("OTEL_TRACES_SAMPLER_ARG", a));
            }
            cfg(&v).map(|c| c.unwrap().sampler)
        };
        assert_eq!(s("always_on", None), Ok(SamplerConfig::AlwaysOn));
        assert_eq!(s("ALWAYS_OFF", None), Ok(SamplerConfig::AlwaysOff));
        assert_eq!(
            s("traceidratio", Some("0.25")),
            Ok(SamplerConfig::TraceIdRatio(0.25))
        );
        assert_eq!(
            s("parentbased_traceidratio", None),
            Ok(SamplerConfig::ParentBased(RootSampler::TraceIdRatio(1.0)))
        );
        assert_eq!(
            s("parentbased_always_off", None),
            Ok(SamplerConfig::ParentBased(RootSampler::AlwaysOff))
        );
        assert!(s("traceidratio", Some("1.5")).is_err());
        assert!(s("traceidratio", Some("x")).is_err());
        assert!(s("jaeger_remote", None).is_err());
    }

    #[test]
    fn invalid_values_are_errors() {
        let base = (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://collector.example.com:4318",
        );
        for vars in [
            vec![("OTEL_EXPORTER_OTLP_ENDPOINT", "collector.example.com:4317")],
            vec![("OTEL_EXPORTER_OTLP_ENDPOINT", "http://")],
            vec![base, ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json")],
            vec![base, ("OTEL_EXPORTER_OTLP_TIMEOUT", "0")],
            vec![base, ("OTEL_EXPORTER_OTLP_TIMEOUT", "ten")],
            vec![base, ("OTEL_EXPORTER_OTLP_TIMEOUT", "600000")],
            vec![base, ("OTEL_TRACES_EXPORTER", "zipkin")],
            vec![base, ("OTEL_BSP_MAX_QUEUE_SIZE", "0")],
            vec![base, ("OTEL_BLRP_MAX_QUEUE_SIZE", "10000000")],
            vec![
                base,
                ("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "/etc/otel/tls.crt"),
            ],
        ] {
            assert!(cfg(&vars).is_err(), "{vars:?}");
        }
    }

    #[test]
    fn batch_limits_and_tls_files() {
        let c = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "https://collector.example.com:4318",
            ),
            ("OTEL_BSP_MAX_QUEUE_SIZE", "100"),
            ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "500"),
            ("OTEL_BSP_SCHEDULE_DELAY", "200"),
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/etc/otel/ca.crt"),
            ("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "/etc/otel/tls.crt"),
            ("OTEL_EXPORTER_OTLP_CLIENT_KEY", "/etc/otel/tls.key"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            c.span_batch,
            BatchSettings {
                max_queue: 100,
                max_batch: 100,
                delay: Duration::from_millis(200)
            }
        );
        assert_eq!(
            c.tls.ca.as_deref(),
            Some(std::path::Path::new("/etc/otel/ca.crt"))
        );
        assert!(c.tls.client_cert.is_some() && c.tls.client_key.is_some());
    }

    #[test]
    fn header_values_never_reach_the_config() {
        let c = cfg(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://collector.example.com:4318",
            ),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                "authorization=Bearer%20s3cr3t-token",
            ),
        ])
        .unwrap()
        .unwrap();
        assert!(!format!("{c:?}").contains("s3cr3t"));
    }
}
