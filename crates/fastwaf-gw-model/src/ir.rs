//! Snapshot IR of gateway objects (L4 gateway contract §4.3).
//!
//! Every object has object format 1 and is stored as canonical JSON
//! (`fastwaf_ir::to_canonical_vec`) with camelCase fields:
//!
//! | `ObjectKind` | Count | Manifest field | Content |
//! |---|---|---|---|
//! | `GW_SETTINGS` | 1 | `settings` | [`GwSettingsIr`] |
//! | `GW_TOPOLOGY` | 1 | `bindings` | [`GwTopologyIr`] |
//! | `GW_ENDPOINTS` | per backend Service | - | [`EndpointsIr`] |
//! | `GW_POLICY` | per attached policy | - | [`GwPolicyIr`] (tagged `protocol: "mqtt"`) |
//! | `GW_CLIENT_CA` | per CA bundle | - | [`ClientCaIr`], for client and for backend certificates |
//! | `GW_TLS_CERT` | per certificate | - | [`TlsCertIr`], secret (GW-18) |
//! | `GW_OIDC_CREDENTIALS` | per login | - | [`crate::http::OidcCredentialsIr`], secret (GW-18) |
//! | `GW_BASIC_USERS` | per user list | - | [`crate::http::BasicUsersIr`], secret (GW-18) |
//!
//! A gateway manifest may also carry a WAF part: the objects of a WAF snapshot (`SETTINGS`,
//! `BINDINGS`, `POLICY`, `RULESET`, `API_MODEL`, `EXTENSION`), named by `GwSettingsIr.waf`.
//! Routes and their policies are then applied together or not at all.
//! [`crate::waf::waf_manifest`] gives the WAF snapshot's own manifest.
//!
//! [`validate`] checks the cross-object rules that the manifest alone cannot: unique ids,
//! referenced digests listed with the right kind, ports (one listener per transport port,
//! except that HTTP listeners, and TLS and HTTPS listeners, may share a port when their
//! hostnames differ), TLS settings, protocol attachment, caps, and that a Gateway with an HTTP
//! or HTTPS listener has a WAF part. Any violation fails the whole apply, so the last good snapshot stays.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;

use fastwaf_core::{
    Diagnostic, Digest, PlaceConditions, RateLimitIr, RateLimitKey, RouteKind, SnapshotError,
};
use fastwaf_snapshot::{Manifest, ObjectKind};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::http::{BackendTlsIr, HttpListenerIr, HttpRouteIr};
use crate::ids::{ListenerId, RouteId};
use crate::store::normalize_host;

/// Diagnostic codes of [`validate`].
pub mod codes {
    /// A settings value out of range.
    pub const SETTINGS: &str = "gateway.settings";
    /// A listener rule.
    pub const LISTENER: &str = "gateway.listener";
    /// A route rule.
    pub const ROUTE: &str = "gateway.route";
    /// A digest that is not listed, or listed with another kind.
    pub const REFERENCE: &str = "gateway.reference";
    /// MQTT limits above the codec maxima.
    pub const MQTT_LIMITS: &str = "gateway.mqttLimits";
    /// The WAF part.
    pub const WAF: &str = "gateway.waf";
}

/// Largest remaining length of an MQTT fixed header (mirrors `fastwaf_mqtt::MAX_REMAINING_LENGTH`).
pub const MQTT_MAX_REMAINING_LENGTH: u32 = 268_435_455;
/// Largest UDP payload over IPv4.
pub const MAX_UDP_DATAGRAM: u32 = 65_507;
/// Largest backend weight (Gateway API).
pub const MAX_WEIGHT: u32 = 1_000_000;
/// Share of the memory budget one source may hold with HTTP requests, in percent, when the
/// listener sets none.
pub const DEFAULT_MEMORY_PERCENT_PER_SOURCE: u8 = 25;
/// Largest `maxConnections` of a listener (and so of `maxConnectionsPerSource`).
pub const MAX_LISTENER_CONNECTIONS: u32 = 1_000_000;
/// Largest `udp.maxSessions` (and so of `udp.maxSessionsPerSource`).
pub const MAX_UDP_SESSIONS: u32 = 1_000_000;
/// Smallest `udp.idleMs`.
pub const MIN_UDP_IDLE_MS: u32 = 1_000;
/// Largest `udp.idleMs`.
pub const MAX_UDP_IDLE_MS: u32 = 3_600_000;
/// Smallest `connReserveBytes`: the two 4 KiB buffers a raw connection always holds, so a
/// raw connection whose 64 KiB growth cannot be reserved still stays inside its reservation
/// (contract amendment A4).
pub const MIN_CONN_RESERVE_BYTES: u32 = 8 * 1024;
/// Default `SO_SNDBUF` and `SO_RCVBUF` asked for on client and upstream TCP sockets: the
/// kernel doubles it, so one socket buffer holds at most 64 KiB, the size of the proxy's own
/// largest buffer per direction.
pub const DEFAULT_SOCKET_BUFFER_BYTES: u32 = 32 * 1024;
/// Smallest `budget.socketBufferBytes`.
pub const MIN_SOCKET_BUFFER_BYTES: u32 = 4 * 1024;
/// Largest `budget.socketBufferBytes`.
pub const MAX_SOCKET_BUFFER_BYTES: u32 = 4 * 1024 * 1024;
/// Default number of silent connections one source (IPv6 per /64) may hold on a listener.
pub const DEFAULT_MAX_SILENT_PER_SOURCE: u32 = 16;

/// A namespaced object name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NsNameIr {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
}

impl fmt::Display for NsNameIr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// `GW_SETTINGS`: per-Gateway data-plane settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GwSettingsIr {
    /// The Gateway this snapshot is for.
    pub gateway: GatewayRefIr,
    /// Memory budget and admission (GW-9, GW-10).
    pub budget: BudgetIr,
    /// Staged drain (GW-12).
    pub drain: DrainIr,
    /// TLS listener hardening (GW-14).
    pub tls: TlsTimeoutsIr,
    /// UDP session defaults (GW-26).
    pub udp: UdpDefaultsIr,
    /// Upstream connect and retry (GW-20).
    pub upstream: UpstreamIr,
    /// The WAF part of this snapshot; required with an HTTP or HTTPS listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafRefIr>,
    /// The proxy's own requests, for signing keys and identity providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch: Option<crate::http::FetchIr>,
}

/// The WAF objects of a gateway snapshot: what `settings` and `bindings` are in a WAF manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafRefIr {
    /// `SETTINGS` digest.
    pub settings: Digest,
    /// `BINDINGS` digest.
    pub bindings: Digest,
}

impl GwSettingsIr {
    /// Default settings for `gateway`.
    pub fn new(gateway: GatewayRefIr) -> Self {
        GwSettingsIr {
            gateway,
            budget: BudgetIr::default(),
            drain: DrainIr::default(),
            tls: TlsTimeoutsIr::default(),
            udp: UdpDefaultsIr::default(),
            upstream: UpstreamIr::default(),
            waf: None,
            fetch: None,
        }
    }
}

/// The Gateway object a snapshot belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayRefIr {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.generation`.
    pub generation: i64,
}

/// Memory budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetIr {
    /// Pod budget in bytes; `None` means 70% of the cgroup `memory.max`.
    pub pod_bytes: Option<u64>,
    /// Bytes reserved per accepted connection (default 32 KiB).
    pub conn_reserve_bytes: u32,
    /// How long a connection may wait for budget before it closes (default 30 s).
    pub read_stall_ms: u32,
    /// `SO_SNDBUF` and `SO_RCVBUF` asked for on every client and upstream TCP socket; absent
    /// means [`DEFAULT_SOCKET_BUFFER_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_buffer_bytes: Option<u32>,
}

impl BudgetIr {
    /// The socket buffer size to ask the kernel for.
    pub fn socket_buffer(&self) -> u32 {
        self.socket_buffer_bytes
            .unwrap_or(DEFAULT_SOCKET_BUFFER_BYTES)
    }
}

impl Default for BudgetIr {
    fn default() -> Self {
        BudgetIr {
            pod_bytes: None,
            conn_reserve_bytes: 32 * 1024,
            read_stall_ms: 30_000,
            socket_buffer_bytes: None,
        }
    }
}

/// Staged drain timing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrainIr {
    /// Listeners keep accepting this long after SIGTERM (5 s).
    pub accept_grace_ms: u32,
    /// Sessions are closed over this window (30 s).
    pub window_ms: u32,
    /// Each session flushes its out-queue for at most this long (2 s).
    pub flush_ms: u32,
}

impl Default for DrainIr {
    fn default() -> Self {
        DrainIr {
            accept_grace_ms: 5_000,
            window_ms: 30_000,
            flush_ms: 2_000,
        }
    }
}

/// TLS listener hardening.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsTimeoutsIr {
    /// First record within (1 s).
    pub first_byte_ms: u32,
    /// Handshake within (5 s).
    pub handshake_ms: u32,
    /// Concurrent handshakes per listener (1024).
    pub max_handshakes: u32,
    /// Concurrent handshakes per source, IPv6 per /64 (8).
    pub max_handshakes_per_source: u32,
}

impl Default for TlsTimeoutsIr {
    fn default() -> Self {
        TlsTimeoutsIr {
            first_byte_ms: 1_000,
            handshake_ms: 5_000,
            max_handshakes: 1_024,
            max_handshakes_per_source: 8,
        }
    }
}

/// UDP session defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpDefaultsIr {
    /// Sessions per listener (10 000).
    pub max_sessions: u32,
    /// Sessions per source (64).
    pub max_sessions_per_source: u32,
    /// Idle timeout (30 s).
    pub idle_ms: u32,
    /// Larger datagrams are dropped (8 KiB).
    pub max_datagram: u32,
    /// Anti-amplification: bytes to the client ≤ `replyRatio` × bytes from it + `replyAllowance`.
    pub reply_ratio: u32,
    /// See `replyRatio` (4 KiB). Granted only to a confirmed session; before that the client
    /// gets at most 3 × the bytes received from it (`replyRatio` when lower).
    pub reply_allowance: u32,
    /// Sessions per listener that are not confirmed yet (no client datagram after the
    /// backend's first reply); absent means a quarter of `maxSessions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unconfirmed_sessions: Option<u32>,
}

impl UdpDefaultsIr {
    /// Problems with these settings, each prefixed `udp.`.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.max_sessions == 0 {
            out.push("udp.maxSessions is 0".to_owned());
        } else if self.max_sessions > MAX_UDP_SESSIONS {
            out.push(format!("udp.maxSessions above {MAX_UDP_SESSIONS}"));
        }
        if self.max_sessions_per_source == 0 || self.max_sessions_per_source > self.max_sessions {
            out.push("udp.maxSessionsPerSource must be 1..=maxSessions".to_owned());
        }
        if self.idle_ms == 0 {
            out.push("udp.idleMs is 0".to_owned());
        } else if !(MIN_UDP_IDLE_MS..=MAX_UDP_IDLE_MS).contains(&self.idle_ms) {
            out.push(format!(
                "udp.idleMs must be {MIN_UDP_IDLE_MS}..={MAX_UDP_IDLE_MS}"
            ));
        }
        if self.max_datagram == 0 || self.max_datagram > MAX_UDP_DATAGRAM {
            out.push("udp.maxDatagram must be 1..=65507".to_owned());
        }
        if self.reply_ratio == 0 {
            out.push("udp.replyRatio is 0".to_owned());
        }
        if let Some(n) = self.max_unconfirmed_sessions
            && (n == 0 || n > self.max_sessions)
        {
            out.push("udp.maxUnconfirmedSessions must be 1..=maxSessions".to_owned());
        }
        out
    }

    /// Unconfirmed sessions allowed per listener.
    pub fn unconfirmed_cap(&self) -> u32 {
        self.max_unconfirmed_sessions
            .unwrap_or((self.max_sessions / 4).max(1))
    }
}

impl Default for UdpDefaultsIr {
    fn default() -> Self {
        UdpDefaultsIr {
            max_sessions: 10_000,
            max_sessions_per_source: 64,
            idle_ms: 30_000,
            max_datagram: 8_192,
            reply_ratio: 3,
            reply_allowance: 4_096,
            max_unconfirmed_sessions: None,
        }
    }
}

/// Upstream connect and retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamIr {
    /// Connect timeout per attempt (1 s).
    pub connect_timeout_ms: u32,
    /// Further backendRefs tried before any byte was forwarded (2).
    pub retries: u32,
    /// All attempts within (3 s).
    pub retry_budget_ms: u32,
}

impl Default for UpstreamIr {
    fn default() -> Self {
        UpstreamIr {
            connect_timeout_ms: 1_000,
            retries: 2,
            retry_budget_ms: 3_000,
        }
    }
}

/// `GW_TOPOLOGY`: listeners and routes, each sorted by id.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GwTopologyIr {
    /// Listeners, sorted by id.
    pub listeners: Vec<ListenerIr>,
    /// L4 routes, sorted by id.
    pub routes: Vec<RouteIr>,
    /// `HTTPRoute`s and `GRPCRoute`s, sorted by id; ids are unique across both lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_routes: Vec<HttpRouteIr>,
}

/// Listener protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum L4Protocol {
    /// `TCP`.
    Tcp,
    /// `TLS`.
    Tls,
    /// `UDP`.
    Udp,
    /// `HTTP`.
    Http,
    /// `HTTPS`.
    Https,
}

impl L4Protocol {
    /// `HTTP` or `HTTPS`.
    pub fn is_http(self) -> bool {
        matches!(self, L4Protocol::Http | L4Protocol::Https)
    }

    /// `TLS` or `HTTPS`: connections start with a TLS hello, and listeners may share a port.
    pub fn is_tls(self) -> bool {
        matches!(self, L4Protocol::Tls | L4Protocol::Https)
    }
}

/// Listener enforcement mode (GW-15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ListenerMode {
    /// Policy applies.
    #[default]
    Enforce,
    /// Frames are enforced; policy denials are logged and not applied.
    Observe,
    /// No parsing; L4 limits only.
    Passthrough,
}

/// One Gateway listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerIr {
    /// Id.
    pub id: ListenerId,
    /// `spec.listeners[].name`.
    pub name: String,
    /// Port, 1-65535.
    pub port: u16,
    /// Protocol.
    pub protocol: L4Protocol,
    /// `spec.listeners[].hostname`.
    pub hostname: Option<String>,
    /// TLS settings; set exactly on `TLS` and `HTTPS` listeners, `HTTPS` always terminates.
    pub tls: Option<ListenerTlsIr>,
    /// Mode; anything but `ENFORCE` comes from a `FastWafListenerOverride`.
    pub mode: ListenerMode,
    /// End of the override in unix seconds; set with a non-default mode.
    pub override_until: Option<i64>,
    /// L4 limits.
    pub limits: ListenerLimitsIr,
    /// HTTP settings; set exactly on `HTTP` and `HTTPS` listeners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpListenerIr>,
}

impl ListenerIr {
    /// The mode at `now_unix` (unix seconds): an override ends when `overrideUntil` is
    /// reached, so the listener enforces from then on even without a new snapshot.
    pub fn mode_at(&self, now_unix: i64) -> ListenerMode {
        match self.override_until {
            Some(until) if now_unix >= until => ListenerMode::Enforce,
            _ => self.mode,
        }
    }

    /// [`ListenerIr::mode_at`] on the system clock.
    pub fn current_mode(&self) -> ListenerMode {
        self.mode_at(unix_now())
    }
}

/// The system clock in unix seconds.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Most source rules of one listener.
pub const MAX_SOURCE_RULES: usize = 16;

/// A rule of a listener on the country and the network of its clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceRuleIr {
    /// Name, for the audit log.
    pub name: String,
    /// Which clients.
    #[serde(flatten)]
    pub of: PlaceConditions,
    /// Refuse them; otherwise their connections are only logged.
    pub block: bool,
}

/// L4 limits of one listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerLimitsIr {
    /// Open connections (10 000).
    pub max_connections: u32,
    /// Open connections per source, IPv6 per /64 (256).
    pub max_connections_per_source: u32,
    /// New connections per source (GCRA); the key is the source address.
    pub conn_rate_per_source: Option<RateLimitIr>,
    /// When non-empty, only these sources are accepted.
    pub allow_cidrs: Vec<IpNet>,
    /// Sources refused right after `accept`, checked before `allowCidrs`.
    pub deny_cidrs: Vec<IpNet>,
    /// Checked for the sources that the CIDR lists let in; every rule that matches acts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_rules: Vec<SourceRuleIr>,
    /// A connection with no byte in either direction for this long is closed (10 min).
    pub idle_timeout_ms: u32,
    /// An out-queue without write progress for this long closes the connection (30 s).
    pub write_stall_ms: u32,
    /// UDP session settings of this listener, replacing `GwSettingsIr.udp` (only on `UDP`
    /// listeners; absent keeps the Gateway's settings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<UdpDefaultsIr>,
    /// `SO_SNDBUF` and `SO_RCVBUF` of this listener's client and upstream sockets, replacing
    /// `budget.socketBufferBytes` (absent keeps the Gateway's value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_buffer_bytes: Option<u32>,
    /// Silent connections one source may hold on this listener; absent means
    /// [`DEFAULT_MAX_SILENT_PER_SOURCE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_silent_per_source: Option<u32>,
    /// Percent of the pod's memory budget that the HTTP requests of one source may hold;
    /// absent means [`DEFAULT_MEMORY_PERCENT_PER_SOURCE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_percent_per_source: Option<u8>,
}

impl ListenerLimitsIr {
    /// The socket buffer size of this listener, `gateway` when the listener sets none.
    pub fn socket_buffer(&self, gateway: &BudgetIr) -> u32 {
        self.socket_buffer_bytes
            .unwrap_or_else(|| gateway.socket_buffer())
    }

    /// Silent connections one source may hold on this listener.
    pub fn silent_per_source(&self) -> u32 {
        self.max_silent_per_source
            .unwrap_or(DEFAULT_MAX_SILENT_PER_SOURCE)
    }

    /// Percent of the memory budget that the HTTP requests of one source may hold.
    pub fn memory_percent_per_source(&self) -> u8 {
        self.max_memory_percent_per_source
            .unwrap_or(DEFAULT_MEMORY_PERCENT_PER_SOURCE)
    }

    /// Problems with these limits.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.max_connections == 0 {
            out.push("maxConnections is 0".to_owned());
        } else if self.max_connections > MAX_LISTENER_CONNECTIONS {
            out.push(format!("maxConnections above {MAX_LISTENER_CONNECTIONS}"));
        }
        if self.max_connections_per_source == 0
            || self.max_connections_per_source > self.max_connections
        {
            out.push("maxConnectionsPerSource must be 1..=maxConnections".to_owned());
        }
        if self.write_stall_ms == 0 {
            out.push("writeStallMs is 0".to_owned());
        }
        if let Some(rate) = &self.conn_rate_per_source
            && (rate.requests == 0 || rate.period_ms == 0)
        {
            out.push("connRatePerSource with zero requests or period".to_owned());
        }
        if self.source_rules.len() > MAX_SOURCE_RULES {
            out.push(format!("more than {MAX_SOURCE_RULES} sourceRules"));
        }
        if let Some(r) = self.source_rules.iter().find(|r| !r.of.usable()) {
            out.push(format!("sourceRules {}: no usable condition", r.name));
        }
        if self
            .socket_buffer_bytes
            .is_some_and(|b| !(MIN_SOCKET_BUFFER_BYTES..=MAX_SOCKET_BUFFER_BYTES).contains(&b))
        {
            out.push(format!(
                "socketBufferBytes must be {MIN_SOCKET_BUFFER_BYTES}..={MAX_SOCKET_BUFFER_BYTES}"
            ));
        }
        if self
            .max_silent_per_source
            .is_some_and(|n| n == 0 || n > MAX_LISTENER_CONNECTIONS)
        {
            out.push(format!(
                "maxSilentPerSource must be 1..={MAX_LISTENER_CONNECTIONS}"
            ));
        }
        if !(1..=100).contains(&self.memory_percent_per_source()) {
            out.push("maxMemoryPercentPerSource must be 1..=100".to_owned());
        }
        if let Some(udp) = &self.udp {
            out.extend(udp.problems());
        }
        out
    }
}

impl Default for ListenerLimitsIr {
    fn default() -> Self {
        ListenerLimitsIr {
            max_connections: 10_000,
            max_connections_per_source: 256,
            conn_rate_per_source: None,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            source_rules: Vec::new(),
            idle_timeout_ms: 600_000,
            write_stall_ms: 30_000,
            udp: None,
            socket_buffer_bytes: None,
            max_silent_per_source: None,
            max_memory_percent_per_source: None,
        }
    }
}

/// TLS mode of a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TlsMode {
    /// The proxy terminates TLS.
    Terminate,
    /// The proxy peeks SNI and forwards the TLS stream.
    Passthrough,
}

/// Client certificate requirement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ClientAuth {
    /// No client certificate is requested.
    #[default]
    None,
    /// A client certificate is verified when presented.
    Optional,
    /// A verified client certificate is required.
    Required,
}

/// TLS settings of a `TLS` listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerTlsIr {
    /// Terminate or passthrough.
    pub mode: TlsMode,
    /// `GW_TLS_CERT` digests, selected by SNI against each certificate's `dnsNames`.
    pub certificates: Vec<Digest>,
    /// `GW_CLIENT_CA` digest.
    pub client_ca: Option<Digest>,
    /// Accepted client certificate DNS SANs; empty accepts any SAN the CA signed.
    pub client_sans: Vec<String>,
    /// Client certificate requirement.
    pub client_auth: ClientAuth,
}

/// Route kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RouteKindIr {
    /// `TLSRoute`.
    Tls,
    /// `TCPRoute`.
    Tcp,
    /// `UDPRoute`.
    Udp,
    /// `HTTPRoute`, only in `GwTopologyIr.httpRoutes`.
    Http,
    /// `GRPCRoute`, only in `GwTopologyIr.httpRoutes`.
    Grpc,
}

impl RouteKindIr {
    /// Whether routes of this kind attach to listeners of `protocol`.
    pub fn attaches_to(self, protocol: L4Protocol) -> bool {
        match self {
            RouteKindIr::Tls => protocol == L4Protocol::Tls,
            RouteKindIr::Tcp => protocol == L4Protocol::Tcp,
            RouteKindIr::Udp => protocol == L4Protocol::Udp,
            RouteKindIr::Http | RouteKindIr::Grpc => protocol.is_http(),
        }
    }

    /// `HTTPRoute` or `GRPCRoute`.
    pub fn is_http(self) -> bool {
        matches!(self, RouteKindIr::Http | RouteKindIr::Grpc)
    }

    /// The kind in WAF binding keys, `None` for an L4 route.
    pub fn binding_kind(self) -> Option<RouteKind> {
        match self {
            RouteKindIr::Http => Some(RouteKind::HttpRoute),
            RouteKindIr::Grpc => Some(RouteKind::GrpcRoute),
            RouteKindIr::Tls | RouteKindIr::Tcp | RouteKindIr::Udp => None,
        }
    }
}

/// One route attached to the Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteIr {
    /// Id.
    pub id: RouteId,
    /// Kind.
    pub kind: RouteKindIr,
    /// Route namespace.
    pub namespace: String,
    /// Route name.
    pub name: String,
    /// Listeners where this route carries traffic (the oldest route wins a TCP or UDP
    /// listener).
    pub listeners: Vec<ListenerId>,
    /// `TLSRoute` hostnames, already intersected with the listener; empty for TCP and UDP.
    pub hostnames: Vec<String>,
    /// Backends.
    pub backends: Vec<BackendIr>,
    /// Protocol inspection; `None` is raw L4.
    pub protocol: Option<ProtocolIr>,
}

/// One backendRef.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendIr {
    /// `GW_ENDPOINTS` digest.
    pub endpoints: Digest,
    /// Weight; 0 never receives traffic.
    pub weight: u32,
    /// TLS to the backend, from its `BackendTLSPolicy`; `None` forwards the bytes as they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<BackendTlsIr>,
}

/// Protocol inspection of a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum ProtocolIr {
    /// MQTT 3.1.1 and 5.
    Mqtt {
        /// `GW_POLICY` digest.
        policy: Digest,
        /// Codec caps.
        limits: MqttLimitsIr,
    },
}

/// MQTT codec caps; mirrors `fastwaf_mqtt::Limits` field by field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttLimitsIr {
    /// Largest frame before CONNACK success (16 KiB).
    pub max_packet_pre_auth: u32,
    /// Largest frame after it (256 KiB).
    pub max_packet: u32,
    /// Longest topic in bytes (1024).
    pub max_topic_len: u16,
    /// Most topic levels (32).
    pub max_topic_levels: u16,
    /// Longest client id (128).
    pub max_client_id_len: u16,
    /// Most properties per packet (32).
    pub max_properties: u16,
    /// Most user properties per packet (16).
    pub max_user_properties: u16,
    /// Most property bytes per packet (8 KiB).
    pub max_property_bytes: u32,
    /// Most filters per SUBSCRIBE (32).
    pub max_filters_per_subscribe: u16,
    /// Most topic aliases per direction (64).
    pub max_topic_aliases: u16,
    /// Most tracked packet ids per direction (1024).
    pub max_inflight: u16,
    /// Most AUTH packets before CONNACK (4).
    pub max_auth_steps: u8,
    /// CONNECT deadline (5 s).
    pub connect_timeout_ms: u32,
    /// Bytes of client packets held between CONNECT and CONNACK (64 KiB, at most 1 MiB); 0
    /// keeps the strict GW-7 rule.
    #[serde(default = "default_pre_connack_bytes")]
    pub max_pre_connack_bytes: u32,
    /// Client packets held between CONNECT and CONNACK (32, at most 1024); 0 keeps the strict
    /// GW-7 rule.
    #[serde(default = "default_pre_connack_packets")]
    pub max_pre_connack_packets: u16,
}

/// Largest `maxPreConnackBytes`.
pub const MAX_PRE_CONNACK_BYTES: u32 = 1024 * 1024;
/// Largest `maxPreConnackPackets`.
pub const MAX_PRE_CONNACK_PACKETS: u16 = 1024;

fn default_pre_connack_bytes() -> u32 {
    64 * 1024
}

fn default_pre_connack_packets() -> u16 {
    32
}

impl Default for MqttLimitsIr {
    fn default() -> Self {
        MqttLimitsIr {
            max_packet_pre_auth: 16 * 1024,
            max_packet: 256 * 1024,
            max_topic_len: 1024,
            max_topic_levels: 32,
            max_client_id_len: 128,
            max_properties: 32,
            max_user_properties: 16,
            max_property_bytes: 8 * 1024,
            max_filters_per_subscribe: 32,
            max_topic_aliases: 64,
            max_inflight: 1024,
            max_auth_steps: 4,
            connect_timeout_ms: 5_000,
            max_pre_connack_bytes: default_pre_connack_bytes(),
            max_pre_connack_packets: default_pre_connack_packets(),
        }
    }
}

impl MqttLimitsIr {
    /// Problems with these caps: zero caps, and caps above the codec maxima.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.max_packet > MQTT_MAX_REMAINING_LENGTH + 5 {
            out.push(format!(
                "maxPacket {} above the MQTT maximum {}",
                self.max_packet,
                MQTT_MAX_REMAINING_LENGTH + 5
            ));
        }
        if self.max_packet_pre_auth > self.max_packet {
            out.push(format!(
                "maxPacketPreAuth {} above maxPacket {}",
                self.max_packet_pre_auth, self.max_packet
            ));
        }
        if self.max_packet_pre_auth < 2 {
            out.push("maxPacketPreAuth below 2".into());
        }
        for (name, value) in [
            ("maxTopicLen", u32::from(self.max_topic_len)),
            ("maxTopicLevels", u32::from(self.max_topic_levels)),
            ("maxClientIdLen", u32::from(self.max_client_id_len)),
            (
                "maxFiltersPerSubscribe",
                u32::from(self.max_filters_per_subscribe),
            ),
            ("maxInflight", u32::from(self.max_inflight)),
            ("connectTimeoutMs", self.connect_timeout_ms),
        ] {
            if value == 0 {
                out.push(format!("{name} is 0"));
            }
        }
        if self.max_user_properties > self.max_properties {
            out.push("maxUserProperties above maxProperties".into());
        }
        if self.max_pre_connack_bytes > MAX_PRE_CONNACK_BYTES {
            out.push(format!(
                "maxPreConnackBytes {} above {MAX_PRE_CONNACK_BYTES}",
                self.max_pre_connack_bytes
            ));
        }
        if self.max_pre_connack_packets > MAX_PRE_CONNACK_PACKETS {
            out.push(format!(
                "maxPreConnackPackets {} above {MAX_PRE_CONNACK_PACKETS}",
                self.max_pre_connack_packets
            ));
        }
        out
    }
}

/// `GW_ENDPOINTS`: where one backend Service is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointsIr {
    /// The Service.
    pub service: NsNameIr,
    /// Service port.
    pub port: u16,
    /// Addresses to dial; spike 1: `[ClusterIP:port]`.
    pub addresses: Vec<SocketAddr>,
}

/// `GW_POLICY`: one attached protocol policy, tagged by protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum GwPolicyIr {
    /// An MQTT policy.
    Mqtt(MqttPolicyIr),
}

/// Allow or deny.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyAction {
    /// Allow.
    Allow,
    /// Deny.
    #[default]
    Deny,
}

/// MQTT operation a topic rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TopicOperation {
    /// Client to broker PUBLISH.
    Publish,
    /// SUBSCRIBE filter.
    Subscribe,
    /// Broker to client PUBLISH.
    Deliver,
    /// Will topic of a CONNECT.
    Will,
}

/// An MQTT broker policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttPolicyIr {
    /// Decision when no rule matches.
    pub default: PolicyAction,
    /// Client id and username allow and deny lists.
    pub clients: ClientRulesIr,
    /// Topic rules; deny overrides allow.
    pub rules: Vec<TopicRuleIr>,
    /// Highest QoS allowed on PUBLISH, SUBSCRIBE and the Will (0-2).
    pub max_qos: u8,
    /// Whether retained messages are allowed.
    pub allow_retain: bool,
    /// Publish rate limits, counted per PUBLISH.
    pub rate_limits: Vec<MqttRateLimitIr>,
    /// Audit settings.
    pub audit: AuditIr,
    /// Binding of the client to its verified certificate; absent means the client id and
    /// username are taken as the client sends them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityIr>,
}

/// The field of the verified client certificate that names the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CertField {
    /// The subject common names.
    Cn,
    /// The DNS subject alternative names.
    Dns,
    /// The URI subject alternative names.
    Uri,
}

/// Certificate identity of an MQTT client (contract amendment on identity binding).
///
/// The identity is a value of `source` in the verified client certificate: the one equal to the
/// client id when `bindClientId` is set, else the one equal to the username when
/// `bindUsername` is set, else the first. A client whose certificate has no value in `source`
/// is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityIr {
    /// Which certificate field names the client.
    pub source: CertField,
    /// The CONNECT client id must equal a value of `source`.
    #[serde(default)]
    pub bind_client_id: bool,
    /// The CONNECT username must equal a value of `source`.
    #[serde(default)]
    pub bind_username: bool,
    /// When not empty, a value of `source` must match one of these (exact or trailing `*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Certificate identities that are refused: a client with a value of `source` matching
    /// one of these is refused at CONNECT and closed at its next message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

/// Client identity rules. Entries are exact, or a prefix with a trailing `*`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientRulesIr {
    /// When non-empty, only these client ids may connect.
    pub allow_ids: Vec<String>,
    /// Client ids that may not connect.
    pub deny_ids: Vec<String>,
    /// When non-empty, only these usernames may connect.
    pub allow_usernames: Vec<String>,
    /// Usernames that may not connect.
    pub deny_usernames: Vec<String>,
}

/// One topic rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicRuleIr {
    /// Unique name within the policy (audit).
    pub name: String,
    /// Allow or deny.
    pub action: PolicyAction,
    /// Operations the rule applies to.
    pub operations: Vec<TopicOperation>,
    /// MQTT topic filters; `%c` is the client id and `%u` the username.
    pub topics: Vec<String>,
    /// Client ids the rule is limited to (exact or trailing `*`); `None` is every client.
    pub clients: Option<Vec<String>>,
}

/// What an MQTT rate limit is counted per.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MqttRateKey {
    /// Per MQTT client id.
    ClientId,
    /// Per source address (IPv6 per /64).
    SourceIp,
}

/// One MQTT publish rate limit. The fields other than `key` are those of
/// [`fastwaf_core::RateLimitIr`]; [`MqttRateLimitIr::limiter_rule`] gives the rule a
/// `fastwaf_engine::ratelimit::LocalLimiter` is built from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttRateLimitIr {
    /// Unique name within the policy.
    pub name: String,
    /// What the limit is counted per.
    pub key: MqttRateKey,
    /// Publishes allowed per period.
    pub requests: u32,
    /// Period in milliseconds.
    pub period_ms: u64,
    /// Burst size.
    pub burst: u32,
}

impl MqttRateLimitIr {
    /// The GCRA rule for the limiter table. The limiter does not read the key kind; the caller
    /// builds each `LimitKey` from the client id or the source address.
    pub fn limiter_rule(&self) -> RateLimitIr {
        RateLimitIr {
            name: self.name.clone(),
            key: RateLimitKey::ClientIp,
            requests: self.requests,
            period_ms: self.period_ms,
            burst: self.burst,
        }
    }
}

/// Audit settings of a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditIr {
    /// Whether allowed messages are audited too (sampled).
    pub allows: bool,
    /// Sample rate of audited allows, per mille.
    pub sample_permille: u16,
}

/// `GW_CLIENT_CA`: one CA bundle, for client certificates or for a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientCaIr {
    /// Source ConfigMap or Secret.
    pub source: NsNameIr,
    /// PEM bundle.
    pub bundle_pem: String,
}

/// `GW_TLS_CERT`: one listener certificate and its key. Secret (GW-18): `Debug` never shows
/// the key, and the data plane keeps these objects out of the object cache.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsCertIr {
    /// 32 hex digits, random per (Secret uid, resourceVersion, leader epoch), so the digest is
    /// not a stable fingerprint of the key.
    pub salt: String,
    /// Source Secret.
    pub source: NsNameIr,
    /// PEM certificate chain, leaf first.
    pub chain_pem: String,
    /// PEM private key.
    pub key_pem: String,
    /// DNS names of the leaf.
    pub dns_names: Vec<String>,
    /// Leaf `notAfter`, unix seconds.
    pub not_after: i64,
}

impl fmt::Debug for TlsCertIr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCertIr")
            .field("source", &self.source)
            .field("dns_names", &self.dns_names)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

fn transport(p: L4Protocol) -> &'static str {
    match p {
        L4Protocol::Tcp | L4Protocol::Tls | L4Protocol::Http | L4Protocol::Https => "tcp",
        L4Protocol::Udp => "udp",
    }
}

pub(crate) struct Problems(Vec<Diagnostic>);

impl Problems {
    pub(crate) fn push(&mut self, code: &'static str, message: String) {
        self.0.push(Diagnostic::error(code, message));
    }

    pub(crate) fn reference(
        &mut self,
        manifest: &Manifest,
        digest: &Digest,
        kind: ObjectKind,
        what: &str,
    ) {
        match manifest.object(digest).map(|o| o.kind) {
            Some(k) if k == kind => {}
            Some(k) => self.push(
                codes::REFERENCE,
                format!("{what}: {digest} is {k:?}, expected {kind:?}"),
            ),
            None => self.push(codes::REFERENCE, format!("{what}: {digest} is not listed")),
        }
    }
}

/// Checks the cross-object rules of a gateway snapshot (§4.3). `manifest` must already have
/// passed `Manifest::verify_gateway`. All problems are reported together as one
/// `SnapshotError::Compile` against the topology object.
pub fn validate(
    manifest: &Manifest,
    settings: &GwSettingsIr,
    topology: &GwTopologyIr,
) -> Result<(), SnapshotError> {
    let mut p = Problems(Vec::new());
    validate_settings(settings, &mut p);

    let mut listeners: HashMap<ListenerId, &ListenerIr> = HashMap::new();
    let mut ports: HashMap<(&'static str, u16), Vec<&ListenerIr>> = HashMap::new();
    let mut previous: Option<ListenerId> = None;
    for l in &topology.listeners {
        let what = format!("listener {} ({})", l.id.0, l.name);
        if previous.is_some_and(|prev| prev >= l.id) {
            p.push(
                codes::LISTENER,
                format!("{what}: ids not unique or not sorted"),
            );
        }
        previous = Some(l.id);
        listeners.insert(l.id, l);
        if l.port == 0 {
            p.push(codes::LISTENER, format!("{what}: port 0"));
        } else {
            let sharing = ports.entry((transport(l.protocol), l.port)).or_default();
            let host = l.hostname.as_deref().and_then(normalize_host);
            if sharing
                .iter()
                .any(|o| !crate::http::may_share_port(l.protocol, o.protocol))
            {
                p.push(
                    codes::LISTENER,
                    format!(
                        "{what}: {} port {} used twice",
                        transport(l.protocol),
                        l.port
                    ),
                );
            } else if sharing
                .iter()
                .any(|o| o.hostname.as_deref().and_then(normalize_host) == host)
            {
                p.push(
                    codes::LISTENER,
                    format!(
                        "{what}: hostname {} used twice on {} port {}",
                        host.as_deref().unwrap_or("(none)"),
                        transport(l.protocol),
                        l.port
                    ),
                );
            }
            sharing.push(l);
        }
        if l.mode != ListenerMode::Enforce && l.override_until.is_none() {
            p.push(
                codes::LISTENER,
                format!("{what}: mode {:?} without overrideUntil", l.mode),
            );
        }
        validate_listener_limits(&what, &l.limits, &mut p);
        match (l.protocol, &l.tls) {
            (L4Protocol::Tls, None) => p.push(codes::LISTENER, format!("{what}: TLS without tls")),
            (L4Protocol::Https, None) => {
                p.push(codes::LISTENER, format!("{what}: HTTPS without tls"));
            }
            (L4Protocol::Tcp | L4Protocol::Udp | L4Protocol::Http, Some(_)) => p.push(
                codes::LISTENER,
                format!("{what}: tls on a {:?} listener", l.protocol),
            ),
            (_, Some(tls)) => {
                if l.protocol == L4Protocol::Https && tls.mode != TlsMode::Terminate {
                    p.push(
                        codes::LISTENER,
                        format!("{what}: HTTPS without termination"),
                    );
                }
                validate_listener_tls(manifest, &what, tls, &mut p);
            }
            (_, None) => {}
        }
        crate::http::validate_http_listener(&what, l, &mut p);
        if l.protocol.is_http() && l.mode == ListenerMode::Passthrough {
            p.push(
                codes::LISTENER,
                format!("{what}: PASSTHROUGH on an HTTP listener"),
            );
        }
    }

    let mut previous: Option<RouteId> = None;
    let mut l4_owner: HashMap<ListenerId, RouteId> = HashMap::new();
    for r in &topology.routes {
        let what = format!("route {} ({}/{})", r.id.0, r.namespace, r.name);
        if previous.is_some_and(|prev| prev >= r.id) {
            p.push(
                codes::ROUTE,
                format!("{what}: ids not unique or not sorted"),
            );
        }
        previous = Some(r.id);
        if r.kind.is_http() {
            p.push(codes::ROUTE, format!("{what}: HTTP route among L4 routes"));
        }
        if r.kind != RouteKindIr::Tls && !r.hostnames.is_empty() {
            p.push(
                codes::ROUTE,
                format!("{what}: hostnames on a {:?} route", r.kind),
            );
        }
        let mut seen = HashSet::new();
        for id in &r.listeners {
            if !seen.insert(*id) {
                p.push(codes::ROUTE, format!("{what}: listener {} twice", id.0));
                continue;
            }
            let Some(l) = listeners.get(id) else {
                p.push(codes::ROUTE, format!("{what}: listener {} not found", id.0));
                continue;
            };
            if !r.kind.attaches_to(l.protocol) {
                p.push(
                    codes::ROUTE,
                    format!(
                        "{what}: {:?} route on {:?} listener {}",
                        r.kind, l.protocol, id.0
                    ),
                );
            }
            if r.protocol.is_some()
                && l.tls
                    .as_ref()
                    .is_some_and(|t| t.mode == TlsMode::Passthrough)
            {
                p.push(
                    codes::ROUTE,
                    format!(
                        "{what}: protocol inspection on passthrough listener {}",
                        id.0
                    ),
                );
            }
            if l.protocol != L4Protocol::Tls
                && let Some(owner) = l4_owner.insert(*id, r.id)
            {
                p.push(
                    codes::ROUTE,
                    format!(
                        "{what}: listener {} already carries route {}",
                        id.0, owner.0
                    ),
                );
            }
        }
        for (i, b) in r.backends.iter().enumerate() {
            p.reference(
                manifest,
                &b.endpoints,
                ObjectKind::GwEndpoints,
                &format!("{what} backend {i}"),
            );
            if b.weight > MAX_WEIGHT {
                p.push(
                    codes::ROUTE,
                    format!("{what} backend {i}: weight {} above {MAX_WEIGHT}", b.weight),
                );
            }
            if let Some(tls) = &b.tls {
                let what = format!("{what} backend {i}");
                if r.kind == RouteKindIr::Udp {
                    p.push(codes::ROUTE, format!("{what}: TLS on a UDP route"));
                }
                crate::http::validate_backend_tls(manifest, &what, tls, &mut p);
            }
        }
        match &r.protocol {
            None => {}
            Some(_) if r.kind == RouteKindIr::Udp => {
                p.push(codes::ROUTE, format!("{what}: protocol on a UDP route"));
            }
            Some(ProtocolIr::Mqtt { policy, limits }) => {
                p.reference(
                    manifest,
                    policy,
                    ObjectKind::GwPolicy,
                    &format!("{what} policy"),
                );
                for problem in limits.problems() {
                    p.push(codes::MQTT_LIMITS, format!("{what}: {problem}"));
                }
            }
        }
    }

    let l4_routes: HashSet<RouteId> = topology.routes.iter().map(|r| r.id).collect();
    crate::http::validate_http_routes(
        manifest,
        &listeners,
        &l4_routes,
        &topology.http_routes,
        &mut p,
    );
    validate_waf(manifest, settings, topology, &mut p);

    if p.0.is_empty() {
        Ok(())
    } else {
        Err(SnapshotError::Compile {
            object: manifest.bindings.to_string(),
            diagnostics: p.0,
        })
    }
}

fn validate_waf(
    manifest: &Manifest,
    settings: &GwSettingsIr,
    topology: &GwTopologyIr,
    p: &mut Problems,
) {
    match &settings.waf {
        Some(waf) => {
            for (digest, kind) in [
                (&waf.settings, ObjectKind::Settings),
                (&waf.bindings, ObjectKind::Bindings),
            ] {
                p.reference(manifest, digest, kind, "waf");
            }
        }
        None => {
            if let Some(l) = topology.listeners.iter().find(|l| l.protocol.is_http()) {
                p.push(
                    codes::WAF,
                    format!(
                        "listener {} ({}): {:?} without a WAF part",
                        l.id.0, l.name, l.protocol
                    ),
                );
            }
            if let Some(o) = manifest.objects.iter().find(|o| !o.kind.is_gateway()) {
                p.push(
                    codes::WAF,
                    format!("{:?} object {} without a WAF part", o.kind, o.digest),
                );
            }
        }
    }
}

fn validate_settings(s: &GwSettingsIr, p: &mut Problems) {
    let mut bad = |cond: bool, message: &str| {
        if cond {
            p.push(codes::SETTINGS, message.to_owned());
        }
    };
    bad(
        s.budget.conn_reserve_bytes < MIN_CONN_RESERVE_BYTES,
        "budget.connReserveBytes below 8192",
    );
    bad(s.budget.pod_bytes == Some(0), "budget.podBytes is 0");
    bad(
        s.budget
            .socket_buffer_bytes
            .is_some_and(|b| !(MIN_SOCKET_BUFFER_BYTES..=MAX_SOCKET_BUFFER_BYTES).contains(&b)),
        "budget.socketBufferBytes must be 4096..=4194304",
    );
    bad(s.drain.window_ms == 0, "drain.windowMs is 0");
    bad(s.tls.first_byte_ms == 0, "tls.firstByteMs is 0");
    bad(s.tls.handshake_ms == 0, "tls.handshakeMs is 0");
    bad(s.tls.max_handshakes == 0, "tls.maxHandshakes is 0");
    bad(
        s.tls.max_handshakes_per_source == 0
            || s.tls.max_handshakes_per_source > s.tls.max_handshakes,
        "tls.maxHandshakesPerSource must be 1..=maxHandshakes",
    );
    for problem in s.udp.problems() {
        bad(true, &problem);
    }
    bad(
        s.upstream.connect_timeout_ms == 0,
        "upstream.connectTimeoutMs is 0",
    );
    bad(
        s.upstream.retry_budget_ms < s.upstream.connect_timeout_ms,
        "upstream.retryBudgetMs below connectTimeoutMs",
    );
}

fn validate_listener_limits(what: &str, l: &ListenerLimitsIr, p: &mut Problems) {
    for problem in l.problems() {
        p.push(codes::LISTENER, format!("{what}: {problem}"));
    }
}

fn validate_listener_tls(manifest: &Manifest, what: &str, tls: &ListenerTlsIr, p: &mut Problems) {
    match tls.mode {
        TlsMode::Terminate => {
            if tls.certificates.is_empty() {
                p.push(
                    codes::LISTENER,
                    format!("{what}: Terminate without certificates"),
                );
            }
            for (i, d) in tls.certificates.iter().enumerate() {
                p.reference(
                    manifest,
                    d,
                    ObjectKind::GwTlsCert,
                    &format!("{what} certificate {i}"),
                );
            }
            if let Some(ca) = &tls.client_ca {
                p.reference(
                    manifest,
                    ca,
                    ObjectKind::GwClientCa,
                    &format!("{what} client CA"),
                );
            }
            if tls.client_auth != ClientAuth::None && tls.client_ca.is_none() {
                p.push(
                    codes::LISTENER,
                    format!(
                        "{what}: client auth {:?} without a client CA",
                        tls.client_auth
                    ),
                );
            }
            if !tls.client_sans.is_empty() && tls.client_auth == ClientAuth::None {
                p.push(
                    codes::LISTENER,
                    format!("{what}: clientSans without client auth"),
                );
            }
        }
        TlsMode::Passthrough => {
            if !tls.certificates.is_empty()
                || tls.client_ca.is_some()
                || !tls.client_sans.is_empty()
                || tls.client_auth != ClientAuth::None
            {
                p.push(
                    codes::LISTENER,
                    format!("{what}: certificates or client auth on a Passthrough listener"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_and_tags_serialise_as_specified() {
        fn s<T: Serialize>(v: &T) -> String {
            serde_json::to_string(v).unwrap()
        }
        assert_eq!(s(&L4Protocol::Tls), "\"TLS\"");
        assert_eq!(s(&ListenerMode::Passthrough), "\"PASSTHROUGH\"");
        assert_eq!(s(&TlsMode::Terminate), "\"TERMINATE\"");
        assert_eq!(s(&ClientAuth::Required), "\"REQUIRED\"");
        assert_eq!(s(&RouteKindIr::Udp), "\"UDP\"");
        assert_eq!(s(&PolicyAction::Allow), "\"ALLOW\"");
        assert_eq!(s(&TopicOperation::Deliver), "\"DELIVER\"");
        assert_eq!(s(&MqttRateKey::ClientId), "\"CLIENT_ID\"");
        let d = Digest::sha256(b"p");
        let proto = ProtocolIr::Mqtt {
            policy: d,
            limits: MqttLimitsIr::default(),
        };
        let v = serde_json::to_value(&proto).unwrap();
        assert_eq!(v["protocol"], "mqtt");
        assert_eq!(v["policy"], d.to_string());
        assert_eq!(v["limits"]["maxPacketPreAuth"], 16384);
        assert_eq!(serde_json::from_value::<ProtocolIr>(v).unwrap(), proto);

        let policy = GwPolicyIr::Mqtt(MqttPolicyIr {
            default: PolicyAction::Deny,
            clients: ClientRulesIr::default(),
            rules: vec![],
            max_qos: 1,
            allow_retain: false,
            rate_limits: vec![],
            audit: AuditIr::default(),
            identity: None,
        });
        let v = serde_json::to_value(&policy).unwrap();
        assert_eq!(v["protocol"], "mqtt");
        assert_eq!(v["maxQos"], 1);
        assert_eq!(serde_json::from_value::<GwPolicyIr>(v).unwrap(), policy);
    }

    #[test]
    fn tls_cert_debug_hides_the_key() {
        let c = TlsCertIr {
            salt: "00".repeat(16),
            source: NsNameIr {
                namespace: "iot".into(),
                name: "broker-tls".into(),
            },
            chain_pem: "chain".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----secret".into(),
            dns_names: vec!["mqtt.example.com".into()],
            not_after: 1,
        };
        let text = format!("{c:?}");
        assert!(
            !text.contains("PRIVATE KEY") && !text.contains("secret"),
            "{text}"
        );
        assert!(text.contains("mqtt.example.com"));
    }

    #[test]
    fn limits_problems() {
        assert!(MqttLimitsIr::default().problems().is_empty());
        let mut l = MqttLimitsIr {
            max_packet: MQTT_MAX_REMAINING_LENGTH + 6,
            ..MqttLimitsIr::default()
        };
        assert_eq!(l.problems().len(), 1);
        l.max_packet = 1024;
        l.max_packet_pre_auth = 2048;
        l.max_inflight = 0;
        assert_eq!(l.problems().len(), 2);
        let mut q = MqttLimitsIr {
            max_pre_connack_bytes: 0,
            max_pre_connack_packets: 0,
            ..MqttLimitsIr::default()
        };
        assert!(q.problems().is_empty(), "0 keeps the strict GW-7 rule");
        q.max_pre_connack_bytes = MAX_PRE_CONNACK_BYTES + 1;
        q.max_pre_connack_packets = MAX_PRE_CONNACK_PACKETS + 1;
        assert_eq!(q.problems().len(), 2);
    }

    #[test]
    fn listener_and_udp_limit_bounds() {
        assert!(ListenerLimitsIr::default().problems().is_empty());
        assert!(UdpDefaultsIr::default().problems().is_empty());
        let l = ListenerLimitsIr {
            max_connections: MAX_LISTENER_CONNECTIONS + 1,
            max_connections_per_source: 0,
            ..ListenerLimitsIr::default()
        };
        assert_eq!(l.problems().len(), 2, "{:?}", l.problems());
        let l = ListenerLimitsIr {
            max_connections: 20_000,
            max_connections_per_source: 20_000,
            ..ListenerLimitsIr::default()
        };
        assert!(l.problems().is_empty());
        let u = UdpDefaultsIr {
            max_sessions: MAX_UDP_SESSIONS + 1,
            idle_ms: 999,
            ..UdpDefaultsIr::default()
        };
        assert_eq!(u.problems().len(), 2, "{:?}", u.problems());
        let u = UdpDefaultsIr {
            max_sessions_per_source: 0,
            idle_ms: MAX_UDP_IDLE_MS + 1,
            ..UdpDefaultsIr::default()
        };
        assert_eq!(u.problems().len(), 2, "{:?}", u.problems());
    }

    #[test]
    fn an_override_ends_at_its_override_until() {
        let mut l = ListenerIr {
            id: ListenerId(1),
            name: "l".into(),
            port: 1883,
            protocol: L4Protocol::Tcp,
            hostname: None,
            tls: None,
            mode: ListenerMode::Observe,
            override_until: Some(1_000),
            limits: ListenerLimitsIr::default(),
            http: None,
        };
        assert_eq!(l.mode_at(999), ListenerMode::Observe);
        assert_eq!(l.mode_at(1_000), ListenerMode::Enforce);
        assert_eq!(l.mode_at(5_000), ListenerMode::Enforce);
        l.mode = ListenerMode::Passthrough;
        assert_eq!(l.mode_at(999), ListenerMode::Passthrough);
        assert_eq!(l.mode_at(1_001), ListenerMode::Enforce);
        l.override_until = Some(i64::MAX);
        assert_eq!(l.current_mode(), ListenerMode::Passthrough);
        l.override_until = Some(unix_now() - 1);
        assert_eq!(l.current_mode(), ListenerMode::Enforce);
        l.mode = ListenerMode::Enforce;
        l.override_until = None;
        assert_eq!(l.mode_at(i64::MAX), ListenerMode::Enforce);
    }

    #[test]
    fn listener_udp_settings_are_optional_and_checked() {
        let plain = serde_json::to_value(ListenerLimitsIr::default()).unwrap();
        assert!(plain.get("udp").is_none(), "absent udp keeps the encoding");
        let back: ListenerLimitsIr = serde_json::from_value(plain).unwrap();
        assert_eq!(back, ListenerLimitsIr::default());
        let l = ListenerLimitsIr {
            udp: Some(UdpDefaultsIr {
                max_sessions: 10,
                max_sessions_per_source: 11,
                ..UdpDefaultsIr::default()
            }),
            ..ListenerLimitsIr::default()
        };
        assert_eq!(l.problems().len(), 1, "{:?}", l.problems());
        let v = serde_json::to_value(&l).unwrap();
        assert_eq!(v["udp"]["maxSessions"], 10);
    }

    #[test]
    fn listener_socket_buffer_and_silent_cap_are_optional_and_checked() {
        let plain = serde_json::to_value(ListenerLimitsIr::default()).unwrap();
        assert!(plain.get("socketBufferBytes").is_none());
        assert!(plain.get("maxSilentPerSource").is_none());
        let budget = BudgetIr {
            socket_buffer_bytes: Some(8_192),
            ..BudgetIr::default()
        };
        let l = ListenerLimitsIr::default();
        assert_eq!(
            l.socket_buffer(&BudgetIr::default()),
            DEFAULT_SOCKET_BUFFER_BYTES
        );
        assert_eq!(l.socket_buffer(&budget), 8_192);
        assert_eq!(l.silent_per_source(), DEFAULT_MAX_SILENT_PER_SOURCE);
        let own = ListenerLimitsIr {
            socket_buffer_bytes: Some(16_384),
            max_silent_per_source: Some(100),
            ..ListenerLimitsIr::default()
        };
        assert!(own.problems().is_empty());
        assert_eq!(own.socket_buffer(&budget), 16_384);
        assert_eq!(own.silent_per_source(), 100);
        let v = serde_json::to_value(&own).unwrap();
        assert_eq!(v["socketBufferBytes"], 16_384);
        assert_eq!(v["maxSilentPerSource"], 100);
        let bad = ListenerLimitsIr {
            socket_buffer_bytes: Some(MAX_SOCKET_BUFFER_BYTES + 1),
            max_silent_per_source: Some(0),
            ..ListenerLimitsIr::default()
        };
        assert_eq!(bad.problems().len(), 2, "{:?}", bad.problems());
        let low = ListenerLimitsIr {
            socket_buffer_bytes: Some(MIN_SOCKET_BUFFER_BYTES - 1),
            ..ListenerLimitsIr::default()
        };
        assert_eq!(low.problems().len(), 1);
    }

    #[test]
    fn mqtt_limits_without_pre_connack_fields_take_the_defaults() {
        let mut v = serde_json::to_value(MqttLimitsIr::default()).unwrap();
        let o = v.as_object_mut().unwrap();
        assert!(o.remove("maxPreConnackBytes").is_some());
        assert!(o.remove("maxPreConnackPackets").is_some());
        let l: MqttLimitsIr = serde_json::from_value(v).unwrap();
        assert_eq!(l, MqttLimitsIr::default());
    }
}
