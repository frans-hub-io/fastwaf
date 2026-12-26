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
    /// `fastwaf_gw_udp_unconfirmed_sessions{listener}`: sessions with no two-way exchange yet.
    pub udp_unconfirmed: Family<L1, Gauge>,
    /// `fastwaf_gw_udp_reply_errors_total{listener, result}`: receive errors on a session's
    /// upstream socket, `retried` or `closed`.
    pub udp_reply_errors: Family<L2, Counter>,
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
    /// `fastwaf_gw_process_anon_rss_bytes`: resident minus shared pages from
    /// `/proc/self/statm`, so file-backed pages the kernel may reclaim are left out.
    pub rss_anon: Gauge,
    /// `fastwaf_gw_memory_guard_bytes{kind}`: `usage` and `limit` as the memory guard reads
    /// them.
    pub memory_guard_bytes: Family<L1, Gauge>,
    /// `fastwaf_gw_memory_guard_state`: -1 off, 0 normal, 1 hold, 2 closing connections.
    pub memory_guard_state: Gauge,
    /// `fastwaf_gw_audit_events_total{kind}`.
    pub audit: Family<L1, Counter>,
    /// `fastwaf_gw_audit_dropped_total`: audit events dropped because the writer fell behind.
    pub audit_dropped: Counter,
    /// `fastwaf_gw_process_anon_huge_bytes`: anonymous memory backed by transparent huge pages
    /// (`AnonHugePages` of `/proc/self/smaps_rollup`).
    pub anon_huge: Gauge,
    /// `fastwaf_gw_conn_buffer_capacity_bytes`: allocated capacity of the read buffers of the
    /// open connections (raw forwarding and MQTT), whether or not they hold bytes now.
    pub conn_buffer_capacity: Gauge,
    /// `fastwaf_gw_mqtt_session_state_bytes`: `Session::state_bytes` summed over the open MQTT
    /// connections.
    pub mqtt_state: Gauge,
    /// `fastwaf_gw_keystore_certificates`: parsed listener certificates held.
    pub keystore_certs: Gauge,
    /// `fastwaf_gw_object_cache_bytes`: snapshot object bytes in the sink's cache.
    pub object_cache_bytes: Gauge,
    /// `fastwaf_gw_object_cache_objects`: snapshot objects in the sink's cache.
    pub object_cache_objects: Gauge,
    /// `fastwaf_gw_cache_responses_total{listener, result}`: `hit`, `miss`, `stored` and
    /// `evicted`.
    pub cache: Family<L2, Counter>,
    /// `fastwaf_gw_cache_bytes{listener}`.
    pub cache_bytes: Family<L1, Gauge>,
    /// `fastwaf_gw_heap_live_bytes`: bytes allocated and not freed through the global
    /// allocator; exported only when the binary installs a [`HeapProbe`].
    pub heap_live: Gauge,
    /// `fastwaf_gw_heap_live_allocations`: allocations not freed; with the probe only.
    pub heap_live_allocations: Gauge,
}

/// Live heap figures from a counting global allocator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    /// Bytes allocated and not freed.
    pub live_bytes: u64,
    /// Allocations not freed.
    pub live_allocations: u64,
}

/// Reads the global allocator's counters.
pub type HeapProbe = fn() -> HeapStats;

static HEAP_PROBE: std::sync::OnceLock<HeapProbe> = std::sync::OnceLock::new();

/// Installs the heap probe (once per process; later calls are ignored). The binary does this
/// when it is built with a counting allocator.
pub fn set_heap_probe(probe: HeapProbe) {
    let _ = HEAP_PROBE.set(probe);
}

/// The installed heap probe's figures, if a probe is installed.
pub fn heap_stats() -> Option<HeapStats> {
    HEAP_PROBE.get().map(|p| p())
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
            "evicted_idle",
            "memory",
            "error",
            "no_route",
            "no_backend",
            "backend_invalid",
            "upstream_unavailable",
            "upstream_tls",
            "tls",
            "sni",
            "client_san",
            "client_cert",
            "client_cert_expired",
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
        reg!(
            "fastwaf_gw_udp_unconfirmed_sessions",
            "UDP sessions without a two-way exchange",
            self.udp_unconfirmed
        );
        reg!(
            "fastwaf_gw_udp_reply_errors",
            "Receive errors on UDP upstream sockets",
            self.udp_reply_errors
        );
        reg!("fastwaf_gw_budget_bytes", "Pod memory budget", self.budget);
        reg!(
            "fastwaf_gw_memory_guard_bytes",
            "Container memory without page cache, and its limit",
            self.memory_guard_bytes
        );
        reg!(
            "fastwaf_gw_memory_guard_state",
            "Memory guard: -1 off, 0 normal, 1 budget counts as spent, 2 closing connections",
            self.memory_guard_state
        );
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
            "fastwaf_gw_process_anon_rss_bytes",
            "Resident memory minus shared (file-backed) pages",
            self.rss_anon
        );
        reg!(
            "fastwaf_gw_audit_events",
            "Audit events by kind",
            self.audit
        );
        reg!(
            "fastwaf_gw_audit_dropped",
            "Audit events dropped because the writer fell behind",
            self.audit_dropped
        );
        reg!(
            "fastwaf_gw_process_anon_huge_bytes",
            "Anonymous memory backed by transparent huge pages",
            self.anon_huge
        );
        reg!(
            "fastwaf_gw_conn_buffer_capacity_bytes",
            "Allocated read-buffer capacity of the open connections",
            self.conn_buffer_capacity
        );
        reg!(
            "fastwaf_gw_mqtt_session_state_bytes",
            "MQTT session state bytes of the open connections",
            self.mqtt_state
        );
        reg!(
            "fastwaf_gw_keystore_certificates",
            "Listener certificates held",
            self.keystore_certs
        );
        reg!(
            "fastwaf_gw_object_cache_bytes",
            "Snapshot object bytes cached",
            self.object_cache_bytes
        );
        reg!(
            "fastwaf_gw_object_cache_objects",
            "Snapshot objects cached",
            self.object_cache_objects
        );
        reg!(
            "fastwaf_gw_cache_responses",
            "Lookups and changes of the response cache",
            self.cache
        );
        reg!(
            "fastwaf_gw_cache_bytes",
            "Memory of the response cache",
            self.cache_bytes
        );
        if HEAP_PROBE.get().is_some() {
            reg!(
                "fastwaf_gw_heap_live_bytes",
                "Bytes allocated and not freed",
                self.heap_live
            );
            reg!(
                "fastwaf_gw_heap_live_allocations",
                "Allocations not freed",
                self.heap_live_allocations
            );
        }
        let mut out = String::new();
        let _ = encode(&mut out, &registry);
        out
    }
}

/// The kernel page size in bytes, which `/proc/<pid>/statm` counts in: `AT_PAGESZ` from the
/// process's auxiliary vector on Linux (4 KiB on most x86-64 nodes, 16 KiB or 64 KiB on some
/// arm64 kernels), 4096 elsewhere.
pub fn page_size() -> u64 {
    #[cfg(target_os = "linux")]
    {
        rustix::param::page_size() as u64
    }
    #[cfg(not(target_os = "linux"))]
    {
        4096
    }
}

/// Resident and anonymous resident (resident minus shared) bytes from the text of
/// `/proc/<pid>/statm`, whose fields count pages of `page` bytes.
pub fn parse_statm(text: &str, page: u64) -> Option<(u64, u64)> {
    let mut fields = text.split_whitespace().skip(1);
    let resident: u64 = fields.next()?.parse().ok()?;
    let shared: u64 = fields.next()?.parse().ok()?;
    Some((resident * page, resident.saturating_sub(shared) * page))
}

fn statm() -> Option<(u64, u64)> {
    parse_statm(
        &std::fs::read_to_string("/proc/self/statm").ok()?,
        page_size(),
    )
}

/// `AnonHugePages` from the text of `/proc/<pid>/smaps_rollup`, in bytes.
pub fn parse_anon_huge(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("AnonHugePages:"))?;
    let mut fields = line.split_whitespace().skip(1);
    let kib: u64 = fields.next()?.parse().ok()?;
    (fields.next()? == "kB").then_some(kib * 1024)
}

/// Anonymous memory backed by transparent huge pages, from `/proc/self/smaps_rollup`.
pub fn anon_huge_memory() -> Option<u64> {
    parse_anon_huge(&std::fs::read_to_string("/proc/self/smaps_rollup").ok()?)
}

/// Resident memory from `/proc/self/statm`, in bytes.
pub fn resident_memory() -> Option<u64> {
    statm().map(|(resident, _)| resident)
}

/// Anonymous resident memory (resident minus shared) from `/proc/self/statm`, in bytes.
pub fn anon_resident_memory() -> Option<u64> {
    statm().map(|(_, anon)| anon)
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
        m.rss_anon.set(123);
        assert!(m.render().contains("fastwaf_gw_process_anon_rss_bytes 123"));
    }

    #[test]
    fn statm_resident_and_anonymous() {
        assert_eq!(
            parse_statm("2000 1500 400 300 0 1200 0\n", 4096),
            Some((1500 * 4096, 1100 * 4096))
        );
        assert_eq!(
            parse_statm("2000 1500 400 300 0 1200 0\n", 16384),
            Some((1500 * 16384, 1100 * 16384))
        );
        assert_eq!(parse_statm("10 5 9 1 0 4 0", 4096), Some((5 * 4096, 0)));
        assert_eq!(parse_statm("10 5", 4096), None);
        assert_eq!(parse_statm("10 x 2", 4096), None);
        assert_eq!(parse_statm("", 4096), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn page_size_is_the_auxiliary_vector_entry() {
        let auxv = std::fs::read("/proc/self/auxv").unwrap();
        let word = std::mem::size_of::<usize>();
        let from_auxv = auxv
            .chunks_exact(2 * word)
            .map(|e| {
                let (k, v) = e.split_at(word);
                (
                    usize::from_ne_bytes(k.try_into().unwrap()),
                    usize::from_ne_bytes(v.try_into().unwrap()),
                )
            })
            .find(|(k, _)| *k == 6)
            .map(|(_, v)| v as u64)
            .unwrap();
        assert_eq!(page_size(), from_auxv);
        assert!(page_size().is_power_of_two() && page_size() >= 4096);
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
        let (resident, _) = parse_statm(&statm, page_size()).unwrap();
        assert_eq!(resident, pages * from_auxv);
    }

    #[test]
    fn smaps_rollup_anon_huge_pages() {
        let text = "55d0-7ffd ---p 00000000 00:00 0 [rollup]\nRss:  12345 kB\nAnonymous:  9000 kB\nAnonHugePages:  6144 kB\nShmemPmdMapped:  0 kB\n";
        assert_eq!(parse_anon_huge(text), Some(6144 * 1024));
        assert_eq!(parse_anon_huge("AnonHugePages: 0 kB"), Some(0));
        assert_eq!(parse_anon_huge("Rss: 1 kB"), None);
        assert_eq!(parse_anon_huge("AnonHugePages: x kB"), None);
        assert_eq!(parse_anon_huge("AnonHugePages: 2"), None);
    }

    #[test]
    fn new_gauges_render_and_heap_only_with_a_probe() {
        let m = Metrics::default();
        m.conn_buffer_capacity.set(8192);
        m.object_cache_objects.set(3);
        let text = m.render();
        assert!(text.contains("fastwaf_gw_conn_buffer_capacity_bytes 8192"));
        assert!(text.contains("fastwaf_gw_object_cache_objects 3"));
        assert!(text.contains("fastwaf_gw_process_anon_huge_bytes"));
        assert!(text.contains("fastwaf_gw_mqtt_session_state_bytes"));
        assert!(text.contains("fastwaf_gw_keystore_certificates"));
        assert_eq!(
            text.contains("fastwaf_gw_heap_live_bytes"),
            heap_stats().is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn statm_of_this_process() {
        let resident = resident_memory().unwrap();
        let anon = anon_resident_memory().unwrap();
        assert!(resident > 0 && anon > 0 && anon <= resident);
    }
}
