//! Audit events: one JSON line per event on stdout (or a test sink).
//!
//! Events: connections accepted under an override (GW-15), an override that ended on the
//! proxy's clock, connections and UDP sessions refused by an L4 rule (`l4_refused`) or closed
//! while idle to make room on a full listener (`l4_evicted`), client certificates that expired
//! or no longer verify (`client_cert_expired`, `client_cert_recheck`), sessions closed by a staged drain (timestamped, for the rolling-restart gate) and MQTT policy
//! decisions the policy marks for audit. Events never carry key material, payloads or
//! certificate bytes.
//!
//! On stdout the events go through a bounded queue ([`AUDIT_QUEUE`] events) to a writer
//! thread, so emitting never waits for the output: when the queue is full the event is
//! dropped and `fastwaf_gw_audit_dropped_total` counts it.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::{SystemTime, UNIX_EPOCH};

use fastwaf_core::AuditRequest;
use fastwaf_core::Country;
use fastwaf_dataplane::live::{self, LiveEvent, LiveTap};
use fastwaf_gw_model::RouteId;
use fastwaf_gw_model::ir::RouteKindIr;
use serde::Serialize;

use crate::metrics::{Metrics, l1};

/// One audit event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    /// Unix time in milliseconds.
    pub ts_ms: u64,
    /// Event kind: `override_connection`, `override_expired`, `l4_refused`, `drain_close`,
    /// `mqtt_decision`, `client_cert_recheck`, `client_cert_expired`, `l4_evicted`,
    /// `l4_source_rule`.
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
    /// The source rule that matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Country of the source, for a source rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<Country>,
    /// Autonomous system of the source, for a source rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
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

/// Events the stdout writer may have queued.
pub const AUDIT_QUEUE: usize = 16_384;

/// An output that hands events to a writer thread through a queue of `capacity` events and
/// never blocks; a full queue drops the event and counts it in `metrics.audit_dropped`.
pub fn queued(
    capacity: usize,
    metrics: Arc<Metrics>,
    write: impl Fn(&AuditEvent) + Send + 'static,
) -> AuditFn {
    let (tx, rx) = std::sync::mpsc::sync_channel::<AuditEvent>(capacity);
    let spawned = std::thread::Builder::new()
        .name("audit".into())
        .spawn(move || {
            while let Ok(e) = rx.recv() {
                write(&e);
            }
        });
    let tx: Option<SyncSender<AuditEvent>> = spawned.ok().map(|_| tx);
    Arc::new(move |e: &AuditEvent| {
        let full = match &tx {
            Some(tx) => matches!(tx.try_send(e.clone()), Err(TrySendError::Full(_))),
            None => true,
        };
        if full {
            metrics.audit_dropped.inc();
        }
    })
}

/// The gateway kind in the live view.
pub const GATEWAY: &str = "fastwaf-gateway";

/// Close reasons that mean the gateway did not serve the connection, or stopped to.
const REFUSALS: [&str; 14] = [
    "sni",
    "no_route",
    "no_backend",
    "backend_invalid",
    "upstream_unavailable",
    "upstream_tls",
    "tls",
    "client_san",
    "client_cert",
    "client_cert_expired",
    "protocol",
    "timeout",
    "budget",
    "memory",
];

/// A route as the live view names it.
pub fn route_reference(kind: RouteKindIr, namespace: &str, name: &str) -> String {
    let kind = match kind {
        RouteKindIr::Tcp => "tcproute",
        RouteKindIr::Tls => "tlsroute",
        RouteKindIr::Udp => "udproute",
        RouteKindIr::Http => "httproute",
        RouteKindIr::Grpc => "grpcroute",
    };
    format!("{kind}/{namespace}/{name}")
}

/// The audit output.
#[derive(Clone)]
pub struct Audit {
    out: AuditFn,
    live: LiveTap,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit").finish_non_exhaustive()
    }
}

impl Audit {
    /// JSON lines on stdout, written by a writer thread ([`queued`]).
    pub fn stdout(metrics: Arc<Metrics>) -> Self {
        let out = queued(AUDIT_QUEUE, Arc::clone(&metrics), |e: &AuditEvent| {
            if let Ok(line) = serde_json::to_string(e) {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{line}");
            }
        });
        Audit::with(out, metrics)
    }

    /// Events go to `out`.
    pub fn with(out: AuditFn, metrics: Arc<Metrics>) -> Self {
        Audit {
            out,
            live: LiveTap::default(),
            metrics,
        }
    }

    /// Offers connections and MQTT operations to the watchers of `live`.
    #[must_use]
    pub fn with_live(mut self, live: LiveTap) -> Self {
        self.live = live;
        self
    }

    /// The live view, while somebody watches.
    pub fn watched(&self) -> Option<&LiveTap> {
        Some(&self.live).filter(|l| l.active())
    }

    /// A connection or UDP session in the live view; `route` is `None` when none was chosen.
    pub fn connection(
        &self,
        transport: &str,
        listener: &str,
        source: IpAddr,
        route: Option<&fastwaf_gw_model::ir::RouteIr>,
        refused: Option<&str>,
    ) {
        if let Some(live) = self.watched() {
            live.send(LiveEvent {
                gateway: GATEWAY,
                listener: Some(listener.to_owned()),
                binding: route.map(|r| route_reference(r.kind, &r.namespace, &r.name)),
                client_ip: Some(source),
                method: transport.to_owned(),
                action: if refused.is_some() { "block" } else { "allow" },
                reason: refused.map_or("forwarded".into(), |r| r.to_owned().into()),
                ..LiveEvent::now(live::CONNECTION)
            });
        }
    }

    /// The end of a connection in the live view, when it is a refusal.
    pub fn connection_closed(&self, transport: &str, listener: &str, source: IpAddr, reason: &str) {
        if REFUSALS.contains(&reason) {
            self.connection(transport, listener, source, None, Some(reason));
        }
    }

    /// An MQTT operation in the live view.
    #[allow(clippy::too_many_arguments)]
    pub fn mqtt(
        &self,
        listener: &str,
        source: IpAddr,
        route: Option<&fastwaf_gw_model::ir::RouteIr>,
        op: &str,
        topic: &str,
        decision: &'static str,
        enforced: bool,
    ) {
        if let Some(live) = self.watched() {
            let allowed = decision == "allow";
            live.send(LiveEvent {
                gateway: GATEWAY,
                listener: Some(listener.to_owned()),
                binding: route.map(|r| route_reference(r.kind, &r.namespace, &r.name)),
                client_ip: Some(source),
                method: op.to_owned(),
                path: AuditRequest::truncate_path(topic),
                action: match (allowed, enforced) {
                    (true, _) => "allow",
                    (false, true) => "block",
                    (false, false) => "log",
                },
                would_be: (!allowed && !enforced).then_some("block"),
                reason: decision.into(),
                ..LiveEvent::now(live::MQTT)
            });
        }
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

    /// `l4_refused`: a connection or UDP session refused by an L4 rule; `result` is the
    /// `fastwaf_gw_connections_total` result.
    pub fn refused(&self, listener: &str, source: IpAddr, result: &str) {
        self.emit(AuditEvent {
            kind: "l4_refused",
            listener: listener.to_owned(),
            source: Some(source),
            reason: Some(result.to_owned()),
            ..AuditEvent::default()
        });
    }

    /// `l4_evicted`: an idle connection or confirmed UDP session closed to make room on a full
    /// listener.
    pub fn evicted(&self, listener: &str, route: Option<RouteId>, source: IpAddr, reason: &str) {
        self.emit(AuditEvent {
            kind: "l4_evicted",
            listener: listener.to_owned(),
            route: route.map(|r| r.0),
            source: Some(source),
            mode: Some("close"),
            reason: Some(reason.to_owned()),
            ..AuditEvent::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_drops_and_counts_instead_of_blocking() {
        let metrics = Arc::new(Metrics::default());
        let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate_rx);
        let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let w = Arc::clone(&written);
        let out = queued(4, Arc::clone(&metrics), move |_| {
            let _ = gate.lock().unwrap().recv();
            w.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let audit = Audit::with(out, Arc::clone(&metrics));
        let start = std::time::Instant::now();
        for _ in 0..100 {
            audit.refused("l", "198.51.100.1".parse().unwrap(), "denied");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        let dropped = metrics.audit_dropped.get();
        assert!((95..=96).contains(&dropped), "dropped {dropped}");
        for _ in 0..100 {
            let _ = gate_tx.send(());
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while written.load(std::sync::atomic::Ordering::SeqCst) < (100 - dropped) as usize {
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            metrics.audit.get_or_create(&l1("kind", "l4_refused")).get(),
            100
        );
    }
}
