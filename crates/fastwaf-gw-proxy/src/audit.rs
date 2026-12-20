//! Audit events: one JSON line per event on stdout (or a test sink).
//!
//! Events: connections accepted under an override (GW-15), an override that ended on the
//! proxy's clock, connections refused by an L4 rule, sessions closed by a staged drain
//! (timestamped, for the rolling-restart gate) and MQTT policy decisions the policy marks for
//! audit. Events never carry key material, payloads or certificate bytes.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::metrics::{Metrics, l1};

/// One audit event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    /// Unix time in milliseconds.
    pub ts_ms: u64,
    /// Event kind: `override_connection`, `override_expired`, `l4_refused`, `drain_close`,
    /// `mqtt_decision`, `client_cert_recheck`.
    pub kind: &'static str,
    /// Listener name.
    pub listener: String,
    /// Route id, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<u32>,
    /// Peer address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// Listener mode (for overrides) or the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    /// Why (refusal result, close reason, deny reason).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// MQTT operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<&'static str>,
    /// MQTT topic or filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// MQTT client id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// False when a denial was only logged (`OBSERVE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
}

/// Unix time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Where audit events go.
pub type AuditFn = Arc<dyn Fn(&AuditEvent) + Send + Sync>;

/// The audit output.
#[derive(Clone)]
pub struct Audit {
    out: AuditFn,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit").finish_non_exhaustive()
    }
}

impl Audit {
    /// JSON lines on stdout.
    pub fn stdout(metrics: Arc<Metrics>) -> Self {
        Audit {
            out: Arc::new(|e: &AuditEvent| {
                if let Ok(line) = serde_json::to_string(e) {
                    use std::io::Write;
                    let mut out = std::io::stdout().lock();
                    let _ = writeln!(out, "{line}");
                }
            }),
            metrics,
        }
    }

    /// Events go to `out`.
    pub fn with(out: AuditFn, metrics: Arc<Metrics>) -> Self {
        Audit { out, metrics }
    }

    /// Writes one event (the timestamp is set here).
    pub fn emit(&self, mut event: AuditEvent) {
        event.ts_ms = now_ms();
        self.metrics
            .audit
            .get_or_create(&l1("kind", event.kind))
            .inc();
        (self.out)(&event);
    }
}
