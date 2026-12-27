//! Audit output (contract §9.2): one JSON line per event on stdout, written by a dedicated
//! thread from a bounded queue so the hot path never blocks on I/O, plus every registered
//! `DecisionExporter`. Dropped lines are counted in `fastwaf_audit_dropped_total`.
//!
//! Serialise once: the event's `fields` object is serialised a single time per event; the
//! stdout line wraps those bytes, and every exporter that asks for the serialised form
//! ([`DecisionExporter::wants_line`]) gets the same bytes ([`AuditLine`]). Every exporter also
//! sees every decision through [`DecisionExporter::observe`], logged or not.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime};

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use fastwaf_core::names::{AUDIT_TARGET, FTW_MARKER_HEADER};
use fastwaf_core::{AuditEvent, AuditLine, DecisionExporter, DecisionKey};

use crate::metrics::{ExporterLabels, Metrics};

/// Queue depth of the stdout writer.
const QUEUE: usize = 8192;

/// Formats one audit line: `{"timestamp", "level", "target", "fields"}`. In test mode an event
/// with an `X-CRS-Test` marker also carries it under the literal header name
/// (`"x-crs-test":"<value>"`, next to `ftwMarker`), so go-ftw finds the marker line by header
/// name and value without rewriting the log (FW-R83).
pub fn audit_line(event: &AuditEvent, at: SystemTime) -> Option<String> {
    let ts = DateTime::<Utc>::from(at).to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut fields = serde_json::to_value(event).ok()?;
    if let (Some(marker), Some(map)) = (event.ftw_marker.as_ref(), fields.as_object_mut()) {
        map.insert(
            FTW_MARKER_HEADER.to_owned(),
            serde_json::Value::String(marker.clone()),
        );
    }
    let line = serde_json::json!({
        "timestamp": ts,
        "level": "INFO",
        "target": AUDIT_TARGET,
        "fields": fields,
    });
    serde_json::to_string(&line).ok()
}

/// The `fields` object of an audit line, serialised once (the test-mode marker included).
pub fn audit_fields(event: &AuditEvent) -> Option<Bytes> {
    match &event.ftw_marker {
        None => serde_json::to_vec(event).ok().map(Bytes::from),
        Some(marker) => {
            let mut fields = serde_json::to_value(event).ok()?;
            if let Some(map) = fields.as_object_mut() {
                map.insert(
                    FTW_MARKER_HEADER.to_owned(),
                    serde_json::Value::String(marker.clone()),
                );
            }
            serde_json::to_vec(&fields).ok().map(Bytes::from)
        }
    }
}

/// The stdout line around already serialised `fields` (same shape as [`audit_line`]).
pub fn wrap_fields(fields: &[u8], at: SystemTime) -> String {
    let ts = DateTime::<Utc>::from(at).to_rfc3339_opts(SecondsFormat::Millis, true);
    let fields = std::str::from_utf8(fields).unwrap_or("{}");
    let mut line = String::with_capacity(fields.len() + 96);
    line.push_str("{\"timestamp\":\"");
    line.push_str(&ts);
    line.push_str("\",\"level\":\"INFO\",\"target\":");
    line.push_str(&serde_json::to_string(AUDIT_TARGET).unwrap_or_else(|_| "\"audit\"".into()));
    line.push_str(",\"fields\":");
    line.push_str(fields);
    line.push('}');
    line
}

/// Where audit events go.
#[derive(Clone)]
pub struct AuditSink {
    stdout: Arc<AtomicBool>,
    /// The stdout writer, started when stdout output is first on.
    writer: Arc<OnceLock<Option<SyncSender<String>>>>,
    exporters: Vec<Arc<dyn DecisionExporter>>,
    line_wanted: bool,
    payload_envelopes: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
}

fn spawn_writer() -> Option<SyncSender<String>> {
    let (tx, rx) = sync_channel::<String>(QUEUE);
    let spawned = std::thread::Builder::new()
        .name("fastwaf-audit".into())
        .spawn(move || {
            let out = std::io::stdout();
            while let Ok(line) = rx.recv() {
                let mut lock = out.lock();
                let _ = lock.write_all(line.as_bytes());
                let _ = lock.write_all(b"\n");
                while let Ok(more) = rx.try_recv() {
                    let _ = lock.write_all(more.as_bytes());
                    let _ = lock.write_all(b"\n");
                }
                let _ = lock.flush();
            }
        });
    spawned.ok().map(|_| tx)
}

impl AuditSink {
    /// A sink writing JSON lines to stdout (when `stdout`) and calling `exporters`.
    pub fn new(
        stdout: bool,
        exporters: Vec<Arc<dyn DecisionExporter>>,
        metrics: Arc<Metrics>,
    ) -> Self {
        AuditSink {
            stdout: Arc::new(AtomicBool::new(stdout)),
            writer: Arc::default(),
            line_wanted: exporters.iter().any(|e| e.wants_line()),
            payload_envelopes: Arc::default(),
            exporters,
            metrics,
        }
    }

    /// Puts payload envelopes on the stdout line too (`audit.payloadEnvelopes`).
    pub fn with_payload_envelopes(self, on: bool) -> Self {
        self.payload_envelopes.store(on, Ordering::Relaxed);
        self
    }

    /// Turns the stdout lines (`audit.stdout`) and the payload envelopes on them
    /// (`audit.payloadEnvelopes`) on or off while events are written.
    pub fn set_output(&self, stdout: bool, payload_envelopes: bool) {
        self.payload_envelopes
            .store(payload_envelopes, Ordering::Relaxed);
        self.stdout.store(stdout, Ordering::Relaxed);
    }

    fn stdout(&self) -> Option<&SyncSender<String>> {
        if !self.stdout.load(Ordering::Relaxed) {
            return None;
        }
        self.writer.get_or_init(spawn_writer).as_ref()
    }

    /// True when an exporter observes decisions (Community registers none).
    pub fn has_exporters(&self) -> bool {
        !self.exporters.is_empty()
    }

    /// Hands one decision to every exporter's [`DecisionExporter::observe`].
    pub fn observe(&self, key: &DecisionKey<'_>) {
        for e in &self.exporters {
            e.observe(key);
        }
    }

    /// Emits one event at the current time.
    pub fn emit(&self, event: &AuditEvent) {
        self.emit_at(event, SystemTime::now());
    }

    /// Emits one event with its time `at` (the time payload envelopes are bound to):
    /// serialises its `fields` once when stdout, OTLP log export or an exporter needs them. The
    /// OTLP log record gets the same `fields` as the stdout line. An event with
    /// payload envelopes gets a second serialisation for stdout without them, unless
    /// `audit.payloadEnvelopes` is set.
    pub fn emit_at(&self, event: &AuditEvent, at: SystemTime) {
        let otlp = fastwaf_observe::logs_active();
        let stdout = self.stdout();
        let line = if stdout.is_some() || self.line_wanted || otlp {
            audit_fields(event).map(|fields| AuditLine { fields, at })
        } else {
            None
        };
        if stdout.is_some() || otlp {
            let has_envelopes = event
                .payload
                .as_ref()
                .is_some_and(|p| !p.envelopes.is_empty());
            let out_fields = if has_envelopes && !self.payload_envelopes.load(Ordering::Relaxed) {
                let mut e = event.clone();
                if let Some(p) = e.payload.as_mut() {
                    p.envelopes.clear();
                }
                audit_fields(&e)
            } else {
                line.as_ref().map(|l| l.fields.clone())
            };
            if let Some(f) = &out_fields
                && otlp
            {
                fastwaf_observe::emit_audit_log(AUDIT_TARGET, f, at);
            }
            if let Some(tx) = stdout {
                match out_fields {
                    Some(f) => match tx.try_send(wrap_fields(&f, at)) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                            self.dropped("stdout")
                        }
                    },
                    None => self.dropped("stdout"),
                }
            }
        }
        for e in &self.exporters {
            match (&line, e.wants_line()) {
                (Some(l), true) => e.export_line(event, l),
                _ => e.export(event),
            }
        }
    }

    /// Lets every exporter flush before `deadline` (shutdown, after the request listeners
    /// stopped).
    pub async fn drain(&self, deadline: Instant) {
        for e in &self.exporters {
            let left = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left, e.drain(deadline)).await;
        }
    }

    fn dropped(&self, exporter: &str) {
        self.metrics
            .audit_dropped
            .get_or_create(&ExporterLabels {
                exporter: exporter.to_owned(),
            })
            .inc();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use fastwaf_core::{
        Action, AdapterKind, AuditBinding, AuditBindingKind, AuditDecision, AuditRequest,
        Enforcement, Feature, GatewayKind, Reason, RequestId,
    };

    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            schema: fastwaf_core::names::AUDIT_SCHEMA,
            event: fastwaf_core::names::audit::DECISION,
            request_id: RequestId::generate(),
            gateway_request_id: Some("gw-1".into()),
            trace_id: None,
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            binding: AuditBinding {
                kind: AuditBindingKind::Route,
                reference: Some("httproute/shop/orders".into()),
            },
            policy: None,
            request: AuditRequest {
                method: "GET".into(),
                host: "shop.example.com".into(),
                path: "/a\"b".into(),
                route: None,
                operation_id: None,
                client_ip: Some("203.0.113.7".parse().unwrap()),
                client_ip_source: None,
                client_country: None,
                client_asn: None,
                client_ja4: None,
                content_type: None,
                body_bytes: 0,
                query_names: vec!["q".into()],
                headers: None,
                header_names: vec![],
                cookie_names: vec![],
                body_names: vec![],
                sizes: None,
            },
            decision: AuditDecision {
                action: Action::Block,
                enforcement: Enforcement::Enforced,
                would_be: None,
                status: Some(403),
                reason: Reason::SignatureScore,
                score: 5,
                threshold: 5,
                mode: None,
                tags: vec![],
            },
            decided_by: None,
            trace: Vec::new(),
            hard_context: None,
            findings: Vec::new(),
            duration_micros: 12,
            ftw_marker: None,
            notes: Vec::new(),
            rule_sets: Vec::new(),
            payload: None,
            detail_truncated: false,
        }
    }

    #[derive(Default)]
    struct Lines(Mutex<Vec<(Bytes, bool)>>, bool);

    impl DecisionExporter for Lines {
        fn id(&self) -> &'static str {
            "lines"
        }
        fn feature(&self) -> Option<Feature> {
            None
        }
        fn export(&self, _: &AuditEvent) {
            self.0.lock().unwrap().push((Bytes::new(), false));
        }
        fn wants_line(&self) -> bool {
            self.1
        }
        fn export_line(&self, _: &AuditEvent, line: &AuditLine) {
            self.0.lock().unwrap().push((line.fields.clone(), true));
        }
    }

    fn json(text: &[u8]) -> serde_json::Value {
        serde_json::from_slice(text).unwrap()
    }

    #[test]
    fn the_stdout_line_wraps_the_fields_serialised_once() {
        let e = event();
        let at = SystemTime::now();
        let fields = audit_fields(&e).unwrap();
        let wrapped = wrap_fields(&fields, at);
        let reference = audit_line(&e, at).unwrap();
        assert_eq!(json(wrapped.as_bytes()), json(reference.as_bytes()));
        assert_eq!(json(&fields), json(reference.as_bytes())["fields"]);
        let mut marked = e.clone();
        marked.ftw_marker = Some("m-1".into());
        let fields = audit_fields(&marked).unwrap();
        assert_eq!(json(&fields)["x-crs-test"], "m-1");
        assert_eq!(
            json(wrap_fields(&fields, at).as_bytes()),
            json(audit_line(&marked, at).unwrap().as_bytes())
        );
    }

    #[test]
    fn exporters_get_the_shared_line_only_when_they_ask() {
        let metrics = Arc::new(Metrics::new("community"));
        let wants = Arc::new(Lines(Mutex::default(), true));
        let plain = Arc::new(Lines(Mutex::default(), false));
        let sink = AuditSink::new(
            false,
            vec![
                Arc::clone(&wants) as Arc<dyn DecisionExporter>,
                Arc::clone(&plain) as Arc<dyn DecisionExporter>,
            ],
            metrics,
        );
        let e = event();
        sink.emit(&e);
        let got = wants.0.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert!(got[0].1);
        assert_eq!(json(&got[0].0), json(&audit_fields(&e).unwrap()));
        assert_eq!(plain.0.lock().unwrap().clone(), vec![(Bytes::new(), false)]);
    }
}
