//! Prometheus metrics of the gateway proxy, served on the admin port (9090).
//!
//! Label values come from a static set or from the snapshot (listener names), never from the
//! wire. Gauges that summarise open connections (buffered bytes, budget, snapshot age,
//! resident memory) are refreshed right before each scrape.

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

type L1 = [(&'static str, String); 1];
type L2 = [(&'static str, String); 2];
type L3 = [(&'static str, String); 3];

/// Every metric of the proxy.
#[derive(Debug, Default)]
pub struct Metrics {
    /// `fastwaf_gw_connections_total{listener, result}`: accepted and refused connections.
    pub connections: Family<L2, Counter>,
    /// `fastwaf_gw_connections_open{listener}`.
    pub open: Family<L1, Gauge>,
    /// `fastwaf_gw_sessions_closed_total{listener, reason}`.
    pub closed: Family<L2, Counter>,
    /// `fastwaf_gw_admission_refused_total{listener}`: refused by the pod memory budget.
    pub admission_refused: Family<L1, Counter>,
    /// `fastwaf_gw_tls_handshakes_total{listener, result}`.
    pub handshakes: Family<L2, Counter>,
    /// `fastwaf_gw_bytes_total{listener, direction}`.
    pub bytes: Family<L2, Counter>,
    /// `fastwaf_gw_udp_sessions{listener}`.
    pub udp_sessions: Family<L1, Gauge>,
    /// `fastwaf_gw_udp_datagrams_total{listener, direction, result}`.
    pub udp_datagrams: Family<L3, Counter>,
    /// `fastwaf_gw_budget_bytes{kind}`: `limit` and `reserved`.
    pub budget: Family<L1, Gauge>,
    /// `fastwaf_gw_conn_buffered_bytes_max`: the largest live buffer accounting of any open
    /// connection.
    pub conn_buffered_max: Gauge,
    /// `fastwaf_gw_conn_buffered_bytes_peak`: the largest value any connection reached since
    /// start.
    pub conn_buffered_peak: Gauge,
    /// `fastwaf_gw_buffered_bytes`: bytes in flight over all open connections.
    pub buffered_total: Gauge,
    /// `fastwaf_gw_snapshot_apply_total{result}`.
    pub apply: Family<L1, Counter>,
    /// `fastwaf_gw_snapshot_age_seconds`: time since a controller last confirmed the current
    /// snapshot (apply, no-op offer, or ping on an in-sync stream); -1 before the first apply.
    pub snapshot_age: Gauge,
    /// `fastwaf_gw_snapshot_generation`.
    pub snapshot_generation: Gauge,
    /// `fastwaf_gw_listener_bound{listener, protocol}`: 1 when bound.
    pub listener_bound: Family<L2, Gauge>,
    /// `fastwaf_gw_override_active{listener, mode}`.
    pub override_active: Family<L2, Gauge>,
    /// `fastwaf_gw_cert_not_after_seconds{listener}`: the earliest leaf expiry of a Terminate
    /// listener.
    pub cert_not_after: Family<L1, Gauge>,
    /// `fastwaf_gw_drain_pending`: sessions scheduled for a staged drain and not closed yet.
    pub drain_pending: Gauge,
    /// `fastwaf_gw_ready`.
    pub ready: Gauge,
    /// `fastwaf_gw_process_resident_memory_bytes` (from `/proc/self/statm`).
    pub rss: Gauge,
    /// `fastwaf_gw_audit_events_total{kind}`.
    pub audit: Family<L1, Counter>,
}

/// A one-label key.
pub fn l1(k: &'static str, v: impl Into<String>) -> L1 {
    [(k, v.into())]
}

/// A two-label key.
pub fn l2(k1: &'static str, v1: impl Into<String>, k2: &'static str, v2: impl Into<String>) -> L2 {
    [(k1, v1.into()), (k2, v2.into())]
}

/// A three-label key.
pub fn l3(
    k1: &'static str,
    v1: impl Into<String>,
    k2: &'static str,
    v2: impl Into<String>,
    k3: &'static str,
    v3: impl Into<String>,
) -> L3 {
    [(k1, v1.into()), (k2, v2.into()), (k3, v3.into())]
}

impl Metrics {
    /// Counts a connection outcome.
    pub fn connection(&self, listener: &str, result: &str) {
        self.connections
            .get_or_create(&l2("listener", listener, "result", result))
            .inc();
    }

    /// Counts a closed session.
    pub fn close(&self, listener: &str, reason: &str) {
        self.closed
            .get_or_create(&l2("listener", listener, "reason", reason))
            .inc();
    }

    /// Value of a connection-outcome counter (tests).
    pub fn connections_value(&self, listener: &str, result: &str) -> u64 {
        self.connections
            .get_or_create(&l2("listener", listener, "result", result))
            .get()
    }

    /// Value of a closed-session counter (tests).
    pub fn closed_value(&self, listener: &str, reason: &str) -> u64 {
        self.closed
            .get_or_create(&l2("listener", listener, "reason", reason))
            .get()
    }

    /// Sum of the closed-session counters of `listener` over every reason (tests).
    pub fn closed_total(&self, listener: &str) -> u64 {
        [
            "client",
            "upstream",
            "idle",
            "stalled",
            "budget",
            "drain",
            "evicted",
            "error",
            "no_route",
            "no_backend",
            "backend_invalid",
            "upstream_unavailable",
            "tls",
            "sni",
            "client_san",
            "protocol",
            "server",
            "denied",
            "revoked",
            "denied_no_nack",
            "timeout",
        ]
        .iter()
        .map(|r| self.closed_value(listener, r))
        .sum()
    }

    /// Text exposition.
    pub fn render(&self) -> String {
        let mut registry = Registry::default();
        macro_rules! reg {
            ($name:literal, $help:literal, $m:expr) => {
                registry.register($name, $help, $m.clone())
            };
        }
        reg!(
            "fastwaf_gw_connections",
            "Accepted and refused connections",
            self.connections
        );
        reg!("fastwaf_gw_connections_open", "Open connections", self.open);
        reg!(
            "fastwaf_gw_sessions_closed",
            "Closed sessions by reason",
            self.closed
        );
        reg!(
            "fastwaf_gw_admission_refused",
            "Connections refused by the memory budget",
            self.admission_refused
        );
        reg!(
            "fastwaf_gw_tls_handshakes",
            "TLS handshakes by result",
            self.handshakes
        );
        reg!("fastwaf_gw_bytes", "Forwarded bytes", self.bytes);
        reg!(
            "fastwaf_gw_udp_sessions",
            "Open UDP sessions",
            self.udp_sessions
        );
        reg!(
            "fastwaf_gw_udp_datagrams",
            "UDP datagrams by result",
            self.udp_datagrams
        );
        reg!("fastwaf_gw_budget_bytes", "Pod memory budget", self.budget);
        reg!(
            "fastwaf_gw_conn_buffered_bytes_max",
            "Largest live buffer accounting of an open connection",
            self.conn_buffered_max
        );
        reg!(
            "fastwaf_gw_conn_buffered_bytes_peak",
            "Largest buffer accounting any connection reached",
            self.conn_buffered_peak
        );
        reg!(
            "fastwaf_gw_buffered_bytes",
            "Bytes in flight over all connections",
            self.buffered_total
        );
        reg!(
            "fastwaf_gw_snapshot_apply",
            "Snapshot apply outcomes",
            self.apply
        );
        reg!(
            "fastwaf_gw_snapshot_age_seconds",
            "Seconds since the last successful apply",
            self.snapshot_age
        );
        reg!(
            "fastwaf_gw_snapshot_generation",
            "Successful snapshot swaps",
            self.snapshot_generation
        );
        reg!(
            "fastwaf_gw_listener_bound",
            "Listener bound",
            self.listener_bound
        );
        reg!(
            "fastwaf_gw_override_active",
            "Listener under an override",
            self.override_active
        );
        reg!(
            "fastwaf_gw_cert_not_after_seconds",
            "Earliest certificate expiry of a listener",
            self.cert_not_after
        );
        reg!(
            "fastwaf_gw_drain_pending",
            "Sessions waiting in a staged drain",
            self.drain_pending
        );
        reg!("fastwaf_gw_ready", "Readiness", self.ready);
        reg!(
            "fastwaf_gw_process_resident_memory_bytes",
            "Resident memory",
            self.rss
        );
        reg!(
            "fastwaf_gw_audit_events",
            "Audit events by kind",
            self.audit
        );
        let mut out = String::new();
        let _ = encode(&mut out, &registry);
        out
    }
}

/// Resident memory from `/proc/self/statm`, in bytes.
pub fn resident_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_names_and_labels() {
        let m = Metrics::default();
        m.connection("mqtt", "accepted");
        m.close("mqtt", "drain");
        let text = m.render();
        assert!(
            text.contains("fastwaf_gw_connections_total{listener=\"mqtt\",result=\"accepted\"} 1")
        );
        assert!(
            text.contains("fastwaf_gw_sessions_closed_total{listener=\"mqtt\",reason=\"drain\"} 1")
        );
        assert_eq!(m.closed_total("mqtt"), 1);
    }
}
