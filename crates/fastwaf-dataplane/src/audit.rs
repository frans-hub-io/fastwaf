//! Audit output (contract §9.2): one JSON line per event on stdout, written by a dedicated
//! thread from a bounded queue so the hot path never blocks on I/O, plus every registered
//! `DecisionExporter`. Dropped lines are counted in `fastwaf_audit_dropped_total`.

use std::io::Write;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, Utc};
use fastwaf_core::names::{AUDIT_TARGET, FTW_MARKER_HEADER};
use fastwaf_core::{AuditEvent, DecisionExporter};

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

/// Where audit events go.
#[derive(Clone)]
pub struct AuditSink {
    stdout: Option<SyncSender<String>>,
    exporters: Vec<Arc<dyn DecisionExporter>>,
    metrics: Arc<Metrics>,
}

impl AuditSink {
    /// A sink writing JSON lines to stdout (when `stdout`) and calling `exporters`.
    pub fn new(
        stdout: bool,
        exporters: Vec<Arc<dyn DecisionExporter>>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let stdout = stdout.then(|| {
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
        });
        AuditSink {
            stdout: stdout.flatten(),
            exporters,
            metrics,
        }
    }

    /// Emits one event.
    pub fn emit(&self, event: &AuditEvent) {
        if let Some(tx) = &self.stdout {
            match audit_line(event, SystemTime::now()) {
                Some(line) => match tx.try_send(line) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                        self.dropped("stdout")
                    }
                },
                None => self.dropped("stdout"),
            }
        }
        for e in &self.exporters {
            e.export(event);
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
