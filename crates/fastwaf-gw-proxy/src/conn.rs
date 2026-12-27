//! Open connections, per-listener L4 counters and limits (GW-10, GW-14, GW-25).
//!
//! The handshake slots, the per-/64 source key and the eviction of the oldest silent
//! connection are copied from `fastwaf-dataplane/src/gateway_tls.rs` (contract §3.1: copied,
//! not linked), generalised to every TCP and TLS listener and made to read their limits from
//! the current snapshot instead of constants.
//!
//! A connection is silent until the first byte in either direction (a backend that speaks
//! first, or a client that only receives, is not silent). A source holds at most
//! [`MAX_SILENT_PER_SOURCE`] connections that have been silent for [`SILENT_GRACE`] (a new one
//! evicts the source's oldest; younger ones are left alone, so a burst of new connections that
//! are about to speak is not cut).
//!
//! When a listener is full, [`ConnTable::make_room`] closes one connection for the new one: a
//! silent one, or one without a byte in either direction for [`min_idle`] ([`crate::evict`] has
//! the exact order). When the pod memory budget is spent, [`ConnTable::make_room_in_pod`] does
//! the same with the listener's connections, else with those of a listener that holds more than
//! its share of the pod's. A connection that has ended and that only unsent data keeps
//! ([`crate::linger`]) goes before all of them. Without such a connection the new one is refused. Every step is
//! O(log n) in the number of connections.
//!
//! Locks: a listener's connections, those of them that only unsent data keeps, the listener list, the pod's pressure and the displacement
//! table have a lock each, and no code holds two of them at once.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Instant;

use fastwaf_core::{Digest, LimitKey, LimitOutcome, RateLimitIr};
use fastwaf_engine::ratelimit::LocalLimiter;
use fastwaf_gw_model::ir::{L4Protocol, ListenerIr, ListenerLimitsIr, NsNameIr};
use fastwaf_gw_model::{CompiledListener, GatewaySnapshot, ListenerId, RouteId};
use ipnet::IpNet;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::evict::{
    Candidate, Displaced, EvictIndex, FRESH_FLOOR, MAX_STEPS, MinIdle, Now, Pressure, Room, Search,
    Victim,
};
use crate::memguard::Closes;
use crate::metrics::{Metrics, l1};
use crate::mqtt::PeerTls;

/// Keys a bound socket: the port and the listener protocol, with `TLS` for `HTTPS` listeners
/// too ([`BindKey::of`]). TCP and TLS share the TCP port space; the snapshot validation lets
/// only listeners with distinct hostnames share one: `HTTP` ones, or `TLS` and `HTTPS` ones.
/// `HTTPS` is the UDP socket for the HTTP/3 of a port ([`BindKey::quic`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BindKey {
    /// Port.
    pub port: u16,
    /// Protocol.
    pub protocol: L4Protocol,
}

impl BindKey {
    /// The socket of a listener.
    pub fn of(l: &ListenerIr) -> Self {
        BindKey {
            port: l.port,
            protocol: match l.protocol {
                L4Protocol::Https => L4Protocol::Tls,
                p => p,
            },
        }
    }

    /// The UDP socket for the HTTP/3 of the HTTPS listeners on `port`.
    pub fn quic(port: u16) -> Self {
        BindKey {
            port,
            protocol: L4Protocol::Https,
        }
    }

    /// Whether the listener is served on this socket.
    pub fn serves(self, l: &ListenerIr) -> bool {
        if self.protocol != L4Protocol::Https {
            return Self::of(l) == self;
        }
        l.port == self.port
            && l.protocol == L4Protocol::Https
            && l.http.as_ref().is_some_and(|h| h.http3.is_some())
    }

    /// The listeners of this socket, by id.
    pub fn listeners(self, snap: &GatewaySnapshot) -> impl Iterator<Item = &CompiledListener> {
        snap.listeners.iter().filter(move |l| self.serves(&l.ir))
    }

    /// Metric label of the protocol.
    pub fn protocol_label(self) -> &'static str {
        match self.protocol {
            L4Protocol::Https => "HTTP3",
            p => protocol_label(p),
        }
    }
}

/// Metric label of a listener protocol.
pub fn protocol_label(protocol: L4Protocol) -> &'static str {
    match protocol {
        L4Protocol::Tcp => "TCP",
        L4Protocol::Tls => "TLS",
        L4Protocol::Udp => "UDP",
        L4Protocol::Http => "HTTP",
        L4Protocol::Https => "HTTPS",
    }
}

/// Most keys a per-listener connection-rate table holds.
pub const RATE_KEYS: usize = 65_536;
/// Silent connections one source (IPv6 per /64) may hold on a listener by default
/// (`limits.maxSilentPerSource` replaces it).
pub const MAX_SILENT_PER_SOURCE: usize =
    fastwaf_gw_model::ir::DEFAULT_MAX_SILENT_PER_SOURCE as usize;
/// How long a connection must have been silent before the per-source cap evicts it.
pub const SILENT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Longest time without a byte in either direction that keeps a connection from being closed for
/// a new one: one and a half times the 60 s keep-alive interval most clients use.
pub const EVICT_IDLE_MS: u64 = 90_000;
/// The same after a lasting shortage of room.
pub const EVICT_IDLE_FLOOR_MS: u64 = 10_000;

/// How long a connection must have carried no byte before it may be closed for a new one:
/// [`EVICT_IDLE_MS`], or half of the listener's `idleTimeoutMs` when that is shorter; lowered
/// towards [`EVICT_IDLE_FLOOR_MS`] while there is no room.
pub fn min_idle(limits: &ListenerLimitsIr) -> MinIdle {
    MinIdle::new(
        (u64::from(limits.idle_timeout_ms) / 2).clamp(1, EVICT_IDLE_MS),
        EVICT_IDLE_FLOOR_MS,
    )
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ms_since(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The source key of a peer: the IPv4 address, or the /64 of an IPv6 address.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// CIDR deny, then CIDR allow (an empty allow list allows every address).
pub fn cidr_allowed(limits: &ListenerLimitsIr, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let hit = |nets: &[IpNet]| nets.iter().any(|n| n.contains(&ip));
    if hit(&limits.deny_cidrs) {
        return false;
    }
    limits.allow_cidrs.is_empty() || hit(&limits.allow_cidrs)
}

/// One open connection.
#[derive(Debug)]
pub struct ConnInfo {
    /// Unique id.
    pub id: u64,
    /// Bound socket it was accepted on.
    pub key: BindKey,
    /// Name of the listener the connection was admitted on (metric label of
    /// `fastwaf_gw_connections_open`); on a port shared by several TLS listeners, the port's
    /// first listener.
    pub listener: String,
    /// Peer address.
    pub source: IpAddr,
    /// The client a trusted proxy named in its PROXY header.
    proxied: OnceLock<IpAddr>,
    listener_id: AtomicU32,
    selected: Mutex<Option<String>>,
    route: AtomicU64,
    service: Mutex<Option<(NsNameIr, u16)>>,
    silent: AtomicBool,
    owner: OnceLock<Weak<ListenerState>>,
    raw_on_parsed: AtomicBool,
    drain_scheduled: AtomicBool,
    buffered: AtomicU64,
    peak: AtomicU64,
    buf_capacity: AtomicU64,
    state_bytes: AtomicU64,
    opened: u64,
    last_activity: AtomicU64,
    /// Since when the write of each direction makes no progress; 0 without one.
    blocked: [AtomicU64; 2],
    reset: AtomicBool,
    stalled: AtomicBool,
    /// Since when only unsent data keeps the connection; 0 before.
    leaving: AtomicU64,
    sockets: Mutex<Vec<TcpStream>>,
    epoch: Instant,
    peer_tls: Mutex<Option<PeerTls>>,
    close_reason: Mutex<Option<&'static str>>,
    /// Certificates of the listener at the handshake, when a change of them ends the
    /// connection.
    certificates: OnceLock<Vec<Digest>>,
    /// Staged drain: stop reading from the client, flush, close.
    pub drain: CancellationToken,
    /// Immediate close (eviction, listener gone during a handshake).
    pub kill: CancellationToken,
}

/// Close reason of a connection the memory guard closed ([`crate::memguard`]).
pub const MEMORY: &str = "memory";
/// A write without progress for this long is blocked ([`ConnTable::shed`]).
pub const BLOCKED_MS: u64 = 1_000;
/// Close reason of a connection whose client certificate expired.
pub const CLIENT_CERT_EXPIRED: &str = "client_cert_expired";
/// Close reason of an idle connection or confirmed UDP session closed to make room on a full
/// listener.
pub const EVICTED_IDLE: &str = "evicted_idle";

const NO_ROUTE: u64 = u64::MAX;

impl ConnInfo {
    /// The listener serving the connection: the one it was admitted on, or the one its SNI
    /// selected on a shared port.
    pub fn listener_id(&self) -> ListenerId {
        ListenerId(self.listener_id.load(Ordering::Acquire))
    }

    /// Whether a trusted proxy has named the client.
    pub fn is_proxied(&self) -> bool {
        self.proxied.get().is_some()
    }

    /// The address the CIDR lists of the serving listener judge: the client that a trusted
    /// proxy named, otherwise the peer.
    pub fn client_ip(&self) -> IpAddr {
        self.proxied.get().copied().unwrap_or(self.source)
    }

    /// Records the client a trusted proxy named.
    pub fn set_proxied(&self, client: IpAddr) {
        let _ = self.proxied.set(client);
    }

    /// Records the listener the SNI selected on a shared port.
    pub fn set_listener(&self, id: ListenerId, name: &str) {
        self.listener_id.store(id.0, Ordering::Release);
        *lock(&self.selected) = Some(name.to_owned());
    }

    /// Name of the serving listener (metric label of closes and traffic).
    pub fn listener_name(&self) -> String {
        lock(&self.selected)
            .clone()
            .unwrap_or_else(|| self.listener.clone())
    }

    /// The route the connection was matched to.
    pub fn route(&self) -> Option<RouteId> {
        match self.route.load(Ordering::Acquire) {
            NO_ROUTE => None,
            v => u32::try_from(v).ok().map(RouteId),
        }
    }

    /// Records the route and the backend Service.
    pub fn set_route(&self, route: RouteId, service: Option<(NsNameIr, u16)>) {
        self.route.store(u64::from(route.0), Ordering::Release);
        *lock(&self.service) = service;
    }

    /// The backend Service the connection was forwarded to.
    pub fn service(&self) -> Option<(NsNameIr, u16)> {
        lock(&self.service).clone()
    }

    /// True until the first byte in either direction.
    pub fn is_silent(&self) -> bool {
        self.silent.load(Ordering::Acquire)
    }

    /// A byte went through in either direction: the connection is no longer silent.
    pub fn mark_spoke(&self) {
        if !self.silent.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Some(state) = self.owner.get().and_then(Weak::upgrade) {
            lock(&state.room)
                .index
                .settle(self.id, self.last_traffic_ms());
        }
    }

    fn state_now(&self) -> Now {
        if self.kill.is_cancelled() || self.drain.is_cancelled() {
            Now::Gone
        } else if self.is_silent() {
            Now::Fresh(self.opened)
        } else {
            Now::LastTraffic(self.last_traffic_ms())
        }
    }

    /// The connection is forwarded raw on a route that inspects its protocol (a `passthrough`
    /// override); it is drained when the override ends.
    pub fn set_raw_on_parsed(&self) {
        self.raw_on_parsed.store(true, Ordering::Release);
    }

    /// See [`ConnInfo::set_raw_on_parsed`].
    pub fn is_raw_on_parsed(&self) -> bool {
        self.raw_on_parsed.load(Ordering::Acquire)
    }

    /// Marks the connection for a staged drain; `false` when it already was, so one
    /// connection is scheduled once.
    pub fn schedule_drain(&self) -> bool {
        !self.drain_scheduled.swap(true, Ordering::AcqRel)
    }

    /// Whether the SNI selected a listener on a shared port.
    pub fn is_selected(&self) -> bool {
        lock(&self.selected).is_some()
    }

    /// Records traffic now.
    pub fn touch(&self) {
        self.last_activity
            .store(ms_since(self.epoch), Ordering::Relaxed);
    }

    /// When the connection last carried traffic, else when it was accepted, on the clock of
    /// [`ConnTable::now_ms`].
    pub fn last_traffic_ms(&self) -> u64 {
        self.last_activity.load(Ordering::Relaxed)
    }

    /// Both sockets are to be reset, not closed in order: after an orderly close the
    /// kernel keeps unsent data, and the memory it takes, for minutes when the peer does not
    /// read it.
    pub fn reset_on_close(&self) {
        self.reset.store(true, Ordering::Release);
    }

    /// See [`ConnInfo::reset_on_close`].
    pub fn is_reset(&self) -> bool {
        self.reset.load(Ordering::Acquire)
    }

    /// Keeps a closed socket for [`crate::linger::finish`].
    pub fn keep_socket(&self, stream: TcpStream) {
        lock(&self.sockets).push(stream);
    }

    /// The sockets kept by [`ConnInfo::keep_socket`].
    pub fn take_sockets(&self) -> Vec<TcpStream> {
        std::mem::take(&mut lock(&self.sockets))
    }

    /// Only unsent data keeps the connection from now on.
    pub fn leave(&self) {
        self.leaving.store(self.clock(), Ordering::Release);
        if let Some(state) = self.owner.get().and_then(Weak::upgrade) {
            lock(&state.room).index.remove(self.id);
        }
    }

    /// The connection is among the first to make room from now on.
    pub fn offer(self: &Arc<Self>) {
        if let Some(state) = self.owner.get().and_then(Weak::upgrade) {
            lock(&state.leaving).insert(self.id, Arc::downgrade(self));
        }
    }

    /// Since when only unsent data keeps the connection, when that is at least
    /// [`crate::linger::GRACE`] at `at`.
    fn leaving_since(&self, at: u64) -> Option<u64> {
        let since = self.leaving.load(Ordering::Acquire);
        let grace = crate::linger::GRACE.as_millis();
        (since > 0 && u128::from(at.saturating_sub(since)) >= grace).then_some(since)
    }

    /// A write ended because its peer took nothing for [`BLOCKED_MS`] or longer.
    pub fn is_stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    /// A write in one direction begins; it lasts until the value is dropped.
    pub fn writing(&self) -> Writing<'_> {
        let since = self.blocked.iter().find(|b| {
            b.compare_exchange(0, self.clock(), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        });
        Writing { conn: self, since }
    }

    fn clock(&self) -> u64 {
        ms_since(self.epoch).max(1)
    }

    /// Since when a write has made no progress, when that is at least [`BLOCKED_MS`] at `at`.
    fn blocked_since(&self, at: u64) -> Option<u64> {
        self.blocked
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .filter(|since| *since > 0 && at.saturating_sub(*since) >= BLOCKED_MS)
            .min()
    }

    /// Milliseconds since the last traffic.
    pub fn idle_ms(&self) -> u64 {
        ms_since(self.epoch).saturating_sub(self.last_traffic_ms())
    }

    /// Adds bytes to the live buffer accounting.
    pub fn add_buffered(&self, n: u64) {
        let now = self.buffered.fetch_add(n, Ordering::AcqRel) + n;
        self.peak.fetch_max(now, Ordering::AcqRel);
    }

    /// Removes bytes from the live buffer accounting.
    pub fn sub_buffered(&self, n: u64) {
        self.buffered.fetch_sub(n, Ordering::AcqRel);
    }

    /// Bytes buffered now (`fastwaf_gw_conn_buffered_bytes`).
    pub fn buffered(&self) -> u64 {
        self.buffered.load(Ordering::Acquire)
    }

    /// The largest buffered value this connection reached.
    pub fn buffered_peak(&self) -> u64 {
        self.peak.load(Ordering::Acquire)
    }

    /// Allocated capacity of the connection's read buffers now
    /// (`fastwaf_gw_conn_buffer_capacity_bytes`), as kept by [`CapacityShare`]s.
    pub fn buf_capacity(&self) -> u64 {
        self.buf_capacity.load(Ordering::Acquire)
    }

    /// Records the MQTT session state bytes (`Session::state_bytes`) of the connection.
    pub fn set_state_bytes(&self, n: u64) {
        self.state_bytes.store(n, Ordering::Release);
    }

    /// The MQTT session state bytes last recorded (`fastwaf_gw_mqtt_session_state_bytes`).
    pub fn state_bytes(&self) -> u64 {
        self.state_bytes.load(Ordering::Acquire)
    }

    /// Keeps the verified client of a raw TLS-terminated connection, re-checked at every apply
    /// ([`ConnInfo::peer_still_verifies`]).
    pub fn set_peer_tls(&self, peer: Option<PeerTls>) {
        *lock(&self.peer_tls) = peer;
    }

    /// Whether the kept client chain passes the client authentication of `listener` now. When
    /// the listener's client CA, `clientSans` or client authentication changed since the chain
    /// was last verified, it is verified again and the new state is kept when it passes. True
    /// when no chain is kept or the listener is gone (the drain handles that).
    pub fn peer_still_verifies(&self, listener: Option<&CompiledListener>) -> bool {
        let mut slot = lock(&self.peer_tls);
        let (Some(peer), Some(listener)) = (slot.as_mut(), listener) else {
            return true;
        };
        peer.still_valid(listener)
    }

    /// The connection ends when its listener no longer has exactly these certificates.
    pub fn set_certificates(&self, certificates: Vec<Digest>) {
        let _ = self.certificates.set(certificates);
    }

    /// See [`ConnInfo::set_certificates`].
    pub fn certificates_kept(&self, listener: &ListenerIr) -> bool {
        let now = listener.tls.as_ref().map(|t| &t.certificates);
        self.certificates.get().is_none_or(|c| Some(c) == now)
    }

    /// Closes the connection at once and counts the close under `reason` instead of
    /// `evicted`.
    pub fn close_now(&self, reason: &'static str) {
        lock(&self.close_reason).get_or_insert(reason);
        self.kill.cancel();
    }

    /// Asks the connection to close through its drain path (a raw stream stops reading and
    /// flushes, an MQTT session says goodbye) and counts the close under `reason` instead of
    /// `drain`. `false` when it is closing already. [`ConnInfo::overdue`] bounds how long it
    /// may take.
    pub fn close_soon(&self, reason: &'static str) -> bool {
        if self.drain.is_cancelled() || self.kill.is_cancelled() {
            return false;
        }
        lock(&self.close_reason).get_or_insert(reason);
        self.drain.cancel();
        true
    }

    /// Resolves when a connection asked to close by [`ConnInfo::close_soon`] has not done so
    /// `grace` later.
    pub async fn overdue(&self, grace: impl FnOnce() -> std::time::Duration) {
        self.drain.cancelled().await;
        if self.close_reason().is_none() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(grace()).await;
    }

    /// The reason given to [`ConnInfo::close_now`] or [`ConnInfo::close_soon`].
    pub fn close_reason(&self) -> Option<&'static str> {
        *lock(&self.close_reason)
    }
}

/// One owner's share of [`ConnInfo::buf_capacity`]: [`CapacityShare::set`] replaces the
/// share, and dropping it removes the share, so the connection's total stays right on every
/// exit path.
#[derive(Debug)]
pub struct CapacityShare<'a> {
    conn: &'a ConnInfo,
    bytes: u64,
}

impl<'a> CapacityShare<'a> {
    /// A share of `bytes`.
    pub fn new(conn: &'a ConnInfo, bytes: u64) -> Self {
        conn.buf_capacity.fetch_add(bytes, Ordering::AcqRel);
        CapacityShare { conn, bytes }
    }

    /// Replaces the share with `bytes`.
    pub fn set(&mut self, bytes: u64) {
        if bytes > self.bytes {
            self.conn
                .buf_capacity
                .fetch_add(bytes - self.bytes, Ordering::AcqRel);
        } else if bytes < self.bytes {
            self.conn
                .buf_capacity
                .fetch_sub(self.bytes - bytes, Ordering::AcqRel);
        }
        self.bytes = bytes;
    }
}

impl Drop for CapacityShare<'_> {
    fn drop(&mut self) {
        self.conn
            .buf_capacity
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// A write in progress ([`ConnInfo::writing`]).
#[derive(Debug)]
pub struct Writing<'a> {
    conn: &'a ConnInfo,
    since: Option<&'a AtomicU64>,
}

impl Writing<'_> {
    /// The peer took some of the data.
    pub fn progress(&self) {
        if let Some(s) = self.since {
            s.store(self.conn.clock(), Ordering::Relaxed);
        }
    }

    /// The write failed because the peer took nothing. After [`BLOCKED_MS`] it is not going to
    /// read the rest either, and the socket is reset ([`crate::memguard::Socket`]).
    pub fn stalled(&self) {
        if self.conn.blocked_since(self.conn.clock()).is_some() {
            self.conn.stalled.store(true, Ordering::Release);
        }
    }
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        if let Some(s) = self.since {
            s.store(0, Ordering::Relaxed);
        }
    }
}

fn entry_now(w: &Weak<ConnInfo>) -> Now {
    w.upgrade().map_or(Now::Gone, |c| c.state_now())
}

/// Closes the connection chosen to make room: a silent one is cut (`evicted`), an idle one is
/// asked to close ([`EVICTED_IDLE`]). `reset`: its sockets are reset.
fn close_victim(victim: &Victim<Weak<ConnInfo>>, reset: bool) -> Option<Arc<ConnInfo>> {
    let conn = victim.value.upgrade()?;
    if reset {
        conn.reset_on_close();
    }
    if victim.fresh {
        conn.kill.cancel();
    } else {
        conn.close_soon(EVICTED_IDLE);
    }
    Some(conn)
}

/// The connection that goes first: of the listener `own`, else of the others.
fn find_room(
    searches: &mut [(Arc<ListenerState>, Search)],
    own: BindKey,
) -> Option<(Arc<ListenerState>, Candidate)> {
    [true, false].into_iter().find_map(|first| {
        searches
            .iter_mut()
            .filter(|(s, _)| (s.key == own) == first)
            .filter_map(|(s, q)| {
                let c = lock(&s.room).index.find(q, entry_now)?;
                Some((Arc::clone(s), c))
            })
            .min_by_key(|(_, c)| c.rank())
    })
}

/// A new connection's claim to room. Its source counts as holding its other connections, or
/// the idle connections of others it displaced recently when those are more. Those closed for
/// this very connection do not count, so that it can get the memory it needs, except the one
/// that was its source's only one: a connection closes at most one such.
#[derive(Clone, Copy, Debug)]
pub struct Claim {
    source: IpAddr,
    registered: bool,
    closed: usize,
}

impl Claim {
    /// The claim of a connection of `source` that is not registered yet.
    pub fn new(source: IpAddr) -> Self {
        Claim {
            source,
            registered: false,
            closed: 0,
        }
    }

    /// The source.
    pub fn source(&self) -> IpAddr {
        self.source
    }

    /// The same claim once the connection is registered.
    pub fn registered(self) -> Self {
        Claim {
            registered: true,
            ..self
        }
    }
}

/// Closes a silent connection to make room.
fn evict_silent(w: &Weak<ConnInfo>) -> bool {
    match w.upgrade() {
        Some(c) if c.is_silent() && !c.kill.is_cancelled() => {
            c.kill.cancel();
            true
        }
        _ => false,
    }
}

/// Per-listener state: open connections, per source, the order in which they make room,
/// handshakes and the connection-rate table.
#[derive(Debug)]
pub struct ListenerState {
    /// The bound socket.
    pub key: BindKey,
    open: AtomicU32,
    per_source: Mutex<HashMap<IpAddr, u32>>,
    room: Mutex<Room<Weak<ConnInfo>>>,
    /// Connections that only unsent data keeps ([`ConnInfo::offer`]).
    leaving: Mutex<BTreeMap<u64, Weak<ConnInfo>>>,
    handshakes: Arc<SourceSlots>,
    rate: Mutex<Option<(RateLimitIr, Arc<LocalLimiter>)>>,
}

/// Why a connection was refused at accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// CIDR deny or not in the allow list.
    Denied,
    /// Per-source connection rate.
    Limited,
    /// `maxConnectionsPerSource`.
    SourceFull,
    /// `maxConnections`, and no connection that may be closed for the new one.
    ListenerFull,
    /// The pod memory budget.
    Admission,
}

impl Refusal {
    /// Metric label (`fastwaf_gw_connections_total{result}`).
    pub fn label(self) -> &'static str {
        match self {
            Refusal::Denied => "denied",
            Refusal::Limited => "limited",
            Refusal::SourceFull => "source_full",
            Refusal::ListenerFull => "listener_full",
            Refusal::Admission => "admission",
        }
    }
}

/// Which cap of [`SourceSlots`] left no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotsFull {
    /// The source's cap.
    Source,
    /// The cap of all sources together.
    All,
}

/// Slots with a cap for all sources together and one per source.
#[derive(Debug, Default)]
pub struct SourceSlots(Mutex<(usize, HashMap<IpAddr, usize>)>);

impl SourceSlots {
    /// A slot for `source`. When both caps are reached, the source's own is reported.
    pub fn take(
        self: &Arc<Self>,
        max: usize,
        per_source: usize,
        source: IpAddr,
    ) -> Result<SourceSlot, SlotsFull> {
        let mut h = lock(&self.0);
        if h.1.get(&source).copied().unwrap_or(0) >= per_source {
            return Err(SlotsFull::Source);
        }
        if h.0 >= max {
            return Err(SlotsFull::All);
        }
        h.0 += 1;
        *h.1.entry(source).or_insert(0) += 1;
        Ok(SourceSlot {
            slots: Arc::clone(self),
            source,
        })
    }
}

/// Holds one connection slot of a listener (and its source) until dropped.
#[derive(Debug)]
pub struct SlotGuard {
    state: Arc<ListenerState>,
    source: IpAddr,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.state.open.fetch_sub(1, Ordering::AcqRel);
        let mut map = lock(&self.state.per_source);
        if let Some(n) = map.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.source);
            }
        }
    }
}

/// Holds one slot of [`SourceSlots`] until dropped.
#[derive(Debug)]
pub struct SourceSlot {
    slots: Arc<SourceSlots>,
    source: IpAddr,
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut h = lock(&self.slots.0);
        h.0 -= 1;
        if let Some(n) = h.1.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                h.1.remove(&self.source);
            }
        }
    }
}

impl ListenerState {
    /// Fresh counters for a bound socket.
    pub fn new(key: BindKey) -> Arc<Self> {
        Arc::new(ListenerState {
            key,
            open: AtomicU32::new(0),
            per_source: Mutex::new(HashMap::new()),
            room: Mutex::new(Room::default()),
            leaving: Mutex::default(),
            handshakes: Arc::default(),
            rate: Mutex::new(None),
        })
    }

    /// Open connections.
    pub fn open(&self) -> u32 {
        self.open.load(Ordering::Acquire)
    }

    /// Whether `source` has a connection.
    pub fn holds(&self, source: IpAddr) -> bool {
        lock(&self.per_source).contains_key(&source)
    }

    /// Counts one connection attempt against the per-source rate; `false` when limited. The
    /// table is rebuilt (fresh state) when the rule changes.
    pub fn rate_allows(&self, rule: Option<&RateLimitIr>, source: IpAddr) -> bool {
        let Some(rule) = rule else {
            *lock(&self.rate) = None;
            return true;
        };
        let limiter = {
            let mut slot = lock(&self.rate);
            match slot.as_ref() {
                Some((r, l)) if r == rule => Arc::clone(l),
                _ => {
                    let l = Arc::new(LocalLimiter::new(rule, RATE_KEYS));
                    *slot = Some((rule.clone(), Arc::clone(&l)));
                    l
                }
            }
        };
        let key = match source {
            IpAddr::V4(v4) => LimitKey(bytes::Bytes::copy_from_slice(&v4.octets())),
            IpAddr::V6(v6) => LimitKey(bytes::Bytes::copy_from_slice(&v6.octets())),
        };
        !matches!(
            limiter.check_at(&key, limiter.now()),
            LimitOutcome::Limited { .. }
        )
    }

    /// Takes a connection slot of `source` (`maxConnectionsPerSource`). The flag is true when
    /// the listener was at `maxConnections`: the caller then needs [`ConnTable::make_room`],
    /// or gives the slot back.
    pub fn take_slot(
        self: &Arc<Self>,
        limits: &ListenerLimitsIr,
        source: IpAddr,
    ) -> Result<(SlotGuard, bool), Refusal> {
        {
            let mut map = lock(&self.per_source);
            let n = map.entry(source).or_insert(0);
            if *n >= limits.max_connections_per_source {
                if *n == 0 {
                    map.remove(&source);
                }
                return Err(Refusal::SourceFull);
            }
            *n += 1;
        }
        let guard = SlotGuard {
            state: Arc::clone(self),
            source,
        };
        let full = self.open.fetch_add(1, Ordering::AcqRel) >= limits.max_connections;
        Ok((guard, full))
    }

    /// Registers a new connection, silent for now. When its source then holds more than `cap`
    /// silent connections, the source's oldest one is closed if it has been silent for
    /// [`SILENT_GRACE`]; returns `true` when one was closed.
    pub fn register(self: &Arc<Self>, conn: &Arc<ConnInfo>, cap: u32) -> bool {
        self.register_after(conn, cap, SILENT_GRACE)
    }

    /// [`ListenerState::register`] with the grace `grace`.
    pub fn register_after(
        self: &Arc<Self>,
        conn: &Arc<ConnInfo>,
        cap: u32,
        grace: std::time::Duration,
    ) -> bool {
        let cap = usize::try_from(cap.max(1)).unwrap_or(usize::MAX);
        let grace = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        let source = source_key(conn.source);
        let mut room = lock(&self.room);
        let idx = &mut room.index;
        let _ = conn.owner.set(Arc::downgrade(self));
        idx.insert(conn.id, source, Arc::downgrade(conn));
        let mut evicted = false;
        while idx.fresh_of(source) > cap {
            let Some(oldest) = idx.oldest_fresh_of(source, conn.id) else {
                break;
            };
            let young = idx.get(oldest).and_then(Weak::upgrade).is_some_and(|c| {
                ms_since(c.epoch).saturating_sub(c.opened) < grace && !c.kill.is_cancelled()
            });
            if young {
                break;
            }
            evicted |= idx.remove(oldest).is_some_and(|w| evict_silent(&w));
        }
        evicted
    }

    /// Removes a connection that has closed.
    pub fn unregister(&self, conn: &ConnInfo) {
        lock(&self.room).index.remove(conn.id);
        lock(&self.leaving).remove(&conn.id);
    }

    /// Resets the oldest connection that only unsent data keeps, and returns it.
    fn reset_leaving(&self) -> Option<Arc<ConnInfo>> {
        let mut leaving = lock(&self.leaving);
        while let Some((_, w)) = leaving.pop_first() {
            if let Some(conn) = w.upgrade().filter(|c| !c.kill.is_cancelled()) {
                conn.kill.cancel();
                return Some(conn);
            }
        }
        None
    }

    /// Silent connections now.
    pub fn silent_count(&self) -> usize {
        lock(&self.room).index.fresh_len()
    }

    /// Closes the oldest silent connection of any source; `true` when one was found.
    pub fn evict_oldest_silent(&self) -> bool {
        self.evict_oldest_silent_except(u64::MAX)
    }

    /// [`ListenerState::evict_oldest_silent`], never evicting connection `keep`.
    pub fn evict_oldest_silent_except(&self, keep: u64) -> bool {
        self.evict_silent_while(|idx| idx.oldest_fresh(keep))
    }

    /// Closes the oldest silent connection of `source`, never connection `keep`; `true` when
    /// one was found.
    pub fn evict_oldest_silent_of(&self, source: IpAddr, keep: u64) -> bool {
        self.evict_silent_while(|idx| idx.oldest_fresh_of(source, keep))
    }

    fn evict_silent_while(
        &self,
        next: impl Fn(&EvictIndex<Weak<ConnInfo>>) -> Option<u64>,
    ) -> bool {
        let mut room = lock(&self.room);
        let idx = &mut room.index;
        while let Some(id) = next(idx) {
            let Some(conn) = idx.get(id).and_then(Weak::upgrade) else {
                idx.remove(id);
                continue;
            };
            if !conn.is_silent() {
                idx.settle(id, conn.last_traffic_ms());
                continue;
            }
            if idx.remove(id).is_some_and(|w| evict_silent(&w)) {
                return true;
            }
        }
        false
    }

    /// A handshake slot (`maxHandshakes` per listener, `maxHandshakesPerSource` per source).
    /// When both caps are reached, the source's own is reported.
    pub fn take_handshake(
        &self,
        max: u32,
        per_source: u32,
        source: IpAddr,
    ) -> Result<SourceSlot, SlotsFull> {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        let per_source = usize::try_from(per_source).unwrap_or(usize::MAX);
        self.handshakes.take(max, per_source, source)
    }
}

/// Every open connection of the pod.
#[derive(Debug)]
pub struct ConnTable {
    map: Mutex<HashMap<u64, Arc<ConnInfo>>>,
    next: AtomicU64,
    peak: AtomicU64,
    epoch: Instant,
    listeners: Mutex<Vec<Weak<ListenerState>>>,
    pressure: Mutex<Pressure>,
    displaced: Mutex<Displaced>,
    /// The memory guard holds: connections closed to make room are reset.
    pub(crate) tight: AtomicBool,
    /// Open UDP sessions.
    pub(crate) udp: Arc<AtomicUsize>,
    /// Largest `socketBufferBytes` a connection has had since the start.
    pub(crate) largest_buffer: AtomicU32,
    /// Reads send queues.
    pub probe: crate::linger::Probe,
}

impl Default for ConnTable {
    fn default() -> Self {
        ConnTable {
            map: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            epoch: Instant::now(),
            listeners: Mutex::new(Vec::new()),
            pressure: Mutex::new(Pressure::default()),
            displaced: Mutex::new(Displaced::default()),
            tight: AtomicBool::new(false),
            udp: Arc::default(),
            largest_buffer: AtomicU32::new(0),
            probe: Default::default(),
        }
    }
}

/// Removes a connection from the table when dropped.
#[derive(Debug)]
pub struct ConnGuard {
    table: Arc<ConnTable>,
    metrics: Arc<Metrics>,
    /// The connection.
    pub conn: Arc<ConnInfo>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(state) = self.conn.owner.get().and_then(Weak::upgrade) {
            state.unregister(&self.conn);
        }
        self.table
            .peak
            .fetch_max(self.conn.buffered_peak(), Ordering::AcqRel);
        lock(&self.table.map).remove(&self.conn.id);
        self.metrics
            .open
            .get_or_create(&l1("listener", self.conn.listener.clone()))
            .dec();
    }
}

impl ConnTable {
    /// Adds a listener whose connections [`ConnTable::make_room_in_pod`] may close.
    pub fn add_listener(&self, state: &Arc<ListenerState>) {
        let mut all = lock(&self.listeners);
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(state));
    }

    fn displaced(&self, claim: &Claim, at: u64) -> usize {
        lock(&self.displaced)
            .count(claim.source, at)
            .saturating_sub(claim.closed)
    }

    /// Closes the chosen connection; an idle one of another source counts against the claim's.
    /// `None` when it has ended meanwhile.
    fn close_for(
        &self,
        claim: &mut Claim,
        at: u64,
        victim: &Victim<Weak<ConnInfo>>,
    ) -> Option<Arc<ConnInfo>> {
        let conn = close_victim(victim, self.tight.load(Ordering::Acquire))?;
        if !victim.fresh && source_key(conn.source) != claim.source {
            lock(&self.displaced).add(claim.source, at);
            claim.closed += usize::from(victim.held > 1);
        }
        Some(conn)
    }

    /// Closes one connection of a full listener so that a new one fits, and returns it. `None`
    /// when no connection may be closed for it. One that only unsent data keeps goes first. While the listener holds
    /// more than `maxConnections` (the limit was lowered), only a silent one goes, so the number
    /// falls to the limit as connections end.
    pub fn make_room(
        &self,
        state: &ListenerState,
        claim: &mut Claim,
        limits: &ListenerLimitsIr,
    ) -> Option<Arc<ConnInfo>> {
        if let Some(conn) = state.reset_leaving() {
            return Some(conn);
        }
        let at = self.now_ms();
        let held = self.displaced(claim, at);
        let max = usize::try_from(limits.max_connections).unwrap_or(usize::MAX);
        let victim = {
            let mut room = lock(&state.room);
            let idle = (room.index.len() <= max).then(|| min_idle(limits));
            room.choose(claim.source, held, at, idle, entry_now)
        }?;
        self.close_for(claim, at, &victim)
    }

    /// Closes one TCP or TLS connection so that its memory becomes free for a new one on the
    /// listener `own`, and returns it. One that only unsent data keeps goes first, on whichever
    /// listener. Then the listener's own connections go first. Those of another
    /// one go only while it holds more than its share: the connections of all listeners, the new
    /// one included, divided by the number of listeners that hold any. The new one's source
    /// counts as holding what it holds on every listener together. `limits` gives the limits of a
    /// listener, `None` when it is gone. The listeners share [`MAX_STEPS`].
    pub fn make_room_in_pod(
        &self,
        own: BindKey,
        claim: &mut Claim,
        limits: impl Fn(BindKey) -> Option<MinIdle>,
    ) -> Option<Arc<ConnInfo>> {
        let at = self.now_ms();
        let listeners: Vec<_> = lock(&self.listeners)
            .iter()
            .filter_map(Weak::upgrade)
            .filter_map(|s| limits(s.key).map(|m| (s, m)))
            .collect();
        for first in [true, false] {
            let mut of = listeners.iter().filter(|(s, _)| (s.key == own) == first);
            if let Some(conn) = of.find_map(|(s, _)| s.reset_leaving()) {
                return Some(conn);
            }
        }
        let new = usize::from(!claim.registered);
        let (mut held, mut total) = (0, 0);
        let mut open = Vec::with_capacity(listeners.len());
        for (s, _) in &listeners {
            let index = &lock(&s.room).index;
            let n = index.len() + if s.key == own { new } else { 0 };
            held += index.held_by(claim.source);
            total += n;
            open.push(n);
        }
        let held = held
            .saturating_sub(usize::from(claim.registered))
            .max(self.displaced(claim, at));
        let holding = open.iter().filter(|n| **n > 0).count();
        let share = u32::try_from(listeners.len().max(1)).unwrap_or(u32::MAX);
        let steps = (MAX_STEPS / share).max(16);
        let level = lock(&self.pressure).level(at);
        let mut searches: Vec<(Arc<ListenerState>, Search)> = listeners
            .into_iter()
            .zip(open)
            .filter(|((s, _), n)| s.key == own || n * holding > total)
            .map(|((s, min_idle), _)| {
                let q = Search {
                    newcomer: claim.source,
                    held,
                    at,
                    level,
                    min_idle: Some(min_idle),
                    steps,
                };
                (s, q)
            })
            .collect();
        loop {
            let mut found = find_room(&mut searches, own);
            if found.as_ref().is_none_or(|(_, c)| c.is_short()) {
                let lowered = {
                    let mut p = lock(&self.pressure);
                    p.shortage(at).then(|| p.level(at))
                };
                if let Some(level) = lowered {
                    for (_, q) in &mut searches {
                        (q.level, q.steps) = (level, steps);
                    }
                    found = find_room(&mut searches, own);
                }
            }
            let (state, candidate) = found?;
            let victim = lock(&state.room).index.take(&candidate);
            if let Some(conn) = victim.and_then(|v| self.close_for(claim, at, &v)) {
                return Some(conn);
            }
        }
    }

    /// Closes up to `closes.any` connections for the memory guard and returns them, in this
    /// order:
    ///
    /// 1. those that only unsent data keeps ([`crate::linger`]), then those with a blocked write
    ///    ([`BLOCKED_MS`]), of the largest source first;
    /// 2. those of the largest source, as long as it holds more than [`FRESH_FLOOR`]: its silent
    ///    ones, those without traffic for [`EVICT_IDLE_FLOOR_MS`], then the others;
    /// 3. silent ones of the other sources, then idle ones, then the others.
    ///
    /// A source's size is the number of its open connections, counted anew after every close.
    /// Of connections in the same state the one that has been in it for longest at `at`
    /// ([`ConnTable::now_ms`]) goes first. A connection of the last two kinds goes only as one of
    /// the first `closes.quiet`, one that moves data only as one of the first `closes.active`;
    /// when it is the next one after that, the search ends, so that sources with fewer
    /// connections do not pay in its place.
    pub fn shed(&self, closes: Closes, at: u64) -> Vec<Arc<ConnInfo>> {
        if closes.any == 0 {
            return Vec::new();
        }
        const BLOCKED: u8 = 1;
        const ACTIVE: u8 = 4;
        let mut held: HashMap<IpAddr, usize> = HashMap::new();
        let mut order: Vec<_> = self
            .all()
            .into_iter()
            .filter(|c| !c.kill.is_cancelled())
            .map(|c| {
                let last = c.last_traffic_ms();
                let (class, since) = match (c.leaving_since(at), c.blocked_since(at)) {
                    (Some(since), _) => (0, since),
                    (_, Some(since)) => (BLOCKED, since),
                    _ if c.is_silent() => (2, c.opened),
                    _ if at.saturating_sub(last) >= EVICT_IDLE_FLOOR_MS => (3, last),
                    _ => (ACTIVE, last),
                };
                let source = source_key(c.source);
                *held.entry(source).or_default() += 1;
                (class, 0, since, source, c)
            })
            .collect();
        order.sort_unstable_by_key(|(class, _, since, _, c)| (*class, *since, c.id));
        for (_, size, _, source, _) in &mut order {
            let n = held.entry(*source).or_default();
            *size = *n;
            *n -= 1;
        }
        order.sort_unstable_by_key(|(class, size, since, _, c)| {
            let rank = usize::MAX - *size;
            let (group, first, second) = match *class {
                class if class <= BLOCKED => (0, usize::from(class), rank),
                class if *size > FRESH_FLOOR => (1, rank, usize::from(class)),
                class => (2, usize::from(class), rank),
            };
            (group, first, second, *since, c.id)
        });
        order
            .into_iter()
            .take(closes.any)
            .enumerate()
            .take_while(|(i, (class, ..))| match *class {
                class if class <= BLOCKED => true,
                ACTIVE => *i < closes.active,
                _ => *i < closes.quiet,
            })
            .map(|(_, (.., c))| {
                c.reset_on_close();
                c.close_now(MEMORY);
                c
            })
            .collect()
    }

    /// Registers a new connection.
    pub fn register(
        self: &Arc<Self>,
        key: BindKey,
        (id, listener): (ListenerId, &str),
        source: IpAddr,
        metrics: &Arc<Metrics>,
    ) -> ConnGuard {
        let now = self.now_ms();
        let conn = Arc::new(ConnInfo {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            key,
            listener: listener.to_owned(),
            source,
            listener_id: AtomicU32::new(id.0),
            selected: Mutex::new(None),
            route: AtomicU64::new(NO_ROUTE),
            service: Mutex::new(None),
            silent: AtomicBool::new(true),
            owner: OnceLock::new(),
            proxied: OnceLock::new(),
            raw_on_parsed: AtomicBool::new(false),
            drain_scheduled: AtomicBool::new(false),
            buffered: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            buf_capacity: AtomicU64::new(0),
            state_bytes: AtomicU64::new(0),
            opened: now,
            last_activity: AtomicU64::new(now),
            blocked: Default::default(),
            reset: AtomicBool::new(false),
            stalled: AtomicBool::new(false),
            leaving: AtomicU64::new(0),
            sockets: Mutex::default(),
            epoch: self.epoch,
            peer_tls: Mutex::new(None),
            close_reason: Mutex::new(None),
            certificates: OnceLock::new(),
            drain: CancellationToken::new(),
            kill: CancellationToken::new(),
        });
        lock(&self.map).insert(conn.id, Arc::clone(&conn));
        metrics
            .open
            .get_or_create(&l1("listener", listener.to_owned()))
            .inc();
        ConnGuard {
            table: Arc::clone(self),
            metrics: Arc::clone(metrics),
            conn,
        }
    }

    /// Milliseconds on the clock of [`ConnInfo::last_traffic_ms`].
    pub fn now_ms(&self) -> u64 {
        ms_since(self.epoch)
    }

    /// Every open connection.
    pub fn all(&self) -> Vec<Arc<ConnInfo>> {
        lock(&self.map).values().cloned().collect()
    }

    /// Open connections.
    pub fn len(&self) -> usize {
        lock(&self.map).len()
    }

    /// True when no connection is open.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sums over the open connections: read-buffer capacity and MQTT session state bytes.
    pub fn capacity_totals(&self) -> (u64, u64) {
        lock(&self.map).values().fold((0, 0), |(c, s), conn| {
            (c + conn.buf_capacity(), s + conn.state_bytes())
        })
    }

    /// The largest buffer accounting any connection (open or closed) reached.
    pub fn peak_buffered(&self) -> u64 {
        let open = lock(&self.map)
            .values()
            .map(|c| c.buffered_peak())
            .max()
            .unwrap_or(0);
        open.max(self.peak.load(Ordering::Acquire))
    }
}

/// The first listener (lowest id) of a bound socket: the only one, except on a port shared
/// by several TLS listeners.
pub fn listener_for_key(
    snapshot: &fastwaf_gw_model::GatewaySnapshot,
    key: BindKey,
) -> Option<ListenerId> {
    key.listeners(snapshot).next().map(|l| l.ir.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: u32 = fastwaf_gw_model::ir::DEFAULT_MAX_SILENT_PER_SOURCE;

    #[test]
    fn ipv6_sources_share_a_64() {
        let a: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        let v4: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(source_key(v4), "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn deny_before_allow() {
        let mut l = ListenerLimitsIr::default();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(cidr_allowed(&l, ip));
        l.allow_cidrs = vec!["198.51.100.0/24".parse().unwrap()];
        assert!(cidr_allowed(&l, ip));
        assert!(!cidr_allowed(&l, "203.0.113.1".parse().unwrap()));
        l.deny_cidrs = vec!["198.51.100.7/32".parse().unwrap()];
        assert!(!cidr_allowed(&l, ip));
    }

    /// Admission as the accept loop does it.
    fn admit(
        table: &ConnTable,
        state: &Arc<ListenerState>,
        limits: &ListenerLimitsIr,
        source: IpAddr,
    ) -> Result<SlotGuard, Refusal> {
        let (slot, full) = state.take_slot(limits, source)?;
        if full
            && table
                .make_room(state, &mut Claim::new(source), limits)
                .is_none()
        {
            return Err(Refusal::ListenerFull);
        }
        Ok(slot)
    }

    #[test]
    fn slots_per_source_and_eviction() {
        let state = ListenerState::new(BindKey {
            port: 1,
            protocol: L4Protocol::Tcp,
        });
        let limits = ListenerLimitsIr {
            max_connections: 2,
            max_connections_per_source: 1,
            ..ListenerLimitsIr::default()
        };
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        let c: IpAddr = "198.51.100.3".parse().unwrap();
        let table = Arc::new(ConnTable::default());
        let g1 = admit(&table, &state, &limits, a).unwrap();
        assert_eq!(
            admit(&table, &state, &limits, a).unwrap_err(),
            Refusal::SourceFull
        );
        let _g2 = admit(&table, &state, &limits, b).unwrap();
        assert_eq!(
            admit(&table, &state, &limits, c).unwrap_err(),
            Refusal::ListenerFull
        );
        let metrics = Arc::new(Metrics::default());
        let conn = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        state.register(&conn.conn, CAP);
        let g3 = admit(&table, &state, &limits, c).unwrap();
        assert!(conn.conn.kill.is_cancelled());
        drop((g1, g3));
        assert_eq!(state.open(), 1);
    }

    fn table_and_state() -> (Arc<ConnTable>, Arc<Metrics>, Arc<ListenerState>) {
        (
            Arc::new(ConnTable::default()),
            Arc::new(Metrics::default()),
            ListenerState::new(BindKey {
                port: 1,
                protocol: L4Protocol::Tcp,
            }),
        )
    }

    #[test]
    fn connections_that_make_room_at_once_each_find_another_one() {
        const THREADS: u8 = 8;
        const EACH: u8 = 8;
        for _ in 0..50 {
            let (table, metrics, state) = table_and_state();
            table.add_listener(&state);
            let open: Vec<_> = (0..THREADS * EACH)
                .map(|n| {
                    let source = IpAddr::from([198, 51, 100, n]);
                    let g = table.register(state.key, (ListenerId(1), "l"), source, &metrics);
                    state.register(&g.conn, CAP);
                    g
                })
                .collect();
            let start = std::sync::Barrier::new(usize::from(THREADS));
            let limits = ListenerLimitsIr::default();
            let room = &|thread: u8| {
                let mut claim = Claim::new(IpAddr::from([203, 0, 113, thread]));
                start.wait();
                (0..EACH)
                    .filter(|_| {
                        table
                            .make_room_in_pod(state.key, &mut claim, |_| Some(min_idle(&limits)))
                            .is_some()
                    })
                    .count()
            };
            let made: usize = std::thread::scope(|s| {
                let threads: Vec<_> = (0..THREADS).map(|t| s.spawn(move || room(t))).collect();
                threads.into_iter().map(|t| t.join().unwrap()).sum()
            });
            assert_eq!(made, open.len());
            assert!(open.iter().all(|g| g.conn.kill.is_cancelled()));
        }
    }

    #[test]
    fn the_memory_guard_closes_connections_of_small_sources_by_their_state() {
        let (table, metrics, state) = table_and_state();
        let at = 100_000;
        let conn = |source: u8, last: u64| {
            let source = IpAddr::from([198, 51, 100, source]);
            let g = table.register(state.key, (ListenerId(1), "l"), source, &metrics);
            g.conn.silent.store(last == 0, Ordering::Release);
            g.conn.last_activity.store(last, Ordering::Release);
            g
        };
        let blocked = |source: u8, since: u64| {
            let g = conn(source, at);
            g.conn.blocked[1].store(since, Ordering::Release);
            g
        };
        let active = [
            conn(1, at),
            conn(1, at - 1),
            blocked(2, at - BLOCKED_MS + 1),
        ];
        let draining = conn(6, at);
        draining.conn.drain.cancel();
        draining.conn.leaving.store(at - 1_000, Ordering::Release);
        let idle = conn(1, at - EVICT_IDLE_FLOOR_MS);
        let silent = conn(2, 0);
        let slow = [
            blocked(3, 50_000),
            blocked(3, 40_000),
            blocked(3, 60_000),
            blocked(4, 10_000),
            blocked(5, 20_000),
        ];
        let closes = |any, active| Closes {
            any,
            quiet: any,
            active,
        };
        let ids = |any, active| -> Vec<u64> {
            let closed = table.shed(closes(any, active), at);
            assert!(closed.iter().all(|c| c.close_reason() == Some(MEMORY)));
            closed.iter().map(|c| c.id).collect()
        };
        let id = |g: &ConnGuard| g.conn.id;
        assert!(ids(0, 0).is_empty());
        assert_eq!(ids(1, 0), [id(&draining)], "only unsent data keeps it");
        assert_eq!(ids(2, 0), [id(&slow[1]), id(&slow[0])], "largest first");
        slow[2].conn.drain.cancel();
        assert_eq!(
            ids(9, 0),
            [&slow[3], &slow[4], &slow[2], &silent, &idle].map(id),
            "one each: by age; the active ones stay"
        );
        assert_eq!(ids(9, 1), [id(&active[1])]);
        assert!(!active[0].conn.kill.is_cancelled());
    }

    #[test]
    fn the_memory_guard_closes_connections_of_large_sources_first() {
        use crate::memguard::{Guard, Open, Sample, State};
        let (table, metrics, state) = table_and_state();
        let at = 100_000;
        let conn = |last_byte: u8, last: u64| {
            let source = IpAddr::from([198, 51, 100, last_byte]);
            let g = table.register(state.key, (ListenerId(1), "l"), source, &metrics);
            g.conn.silent.store(last == 0, Ordering::Release);
            g.conn.last_activity.store(last, Ordering::Release);
            g
        };
        let idle: Vec<_> = (100..200).map(|source| conn(source, 1_000)).collect();
        let mut large: Vec<_> = (0..200).map(|i| conn(1 + i % 2, at - 1)).collect();
        let quiet = [conn(3, 0), conn(3, 1_000)];
        large.extend((0..18).map(|_| conn(3, at)));

        const MIB: u64 = 1024 * 1024;
        let mut guard = Guard::default();
        let mut used = 890;
        for _ in 0..40 {
            let m = Sample {
                used: used * MIB,
                limit: 1_000 * MIB,
                anon: 300 * MIB,
            };
            let closes = guard.step(m, Open::of(table.len()));
            let closed = table.shed(closes, at);
            guard.closed(closed.len());
            used -= closed.len() as u64;
            for c in &closed {
                assert_ne!(
                    c.last_traffic_ms(),
                    1_000,
                    "idle ones of small sources stay"
                );
                lock(&table.map).remove(&c.id);
            }
        }
        assert!(idle.iter().all(|g| !g.conn.kill.is_cancelled()));
        assert!(quiet.iter().all(|g| !g.conn.kill.is_cancelled()));
        assert!(
            (865..=870).contains(&used),
            "down to the second mark: {used}"
        );
        assert_eq!(guard.state(), State::Hold);

        let closes = Closes {
            any: 400,
            quiet: 400,
            active: 400,
        };
        let order: Vec<_> = table
            .shed(closes, at)
            .iter()
            .map(|c| (c.source, c.id))
            .collect();
        let source = |i: usize| order[i].0;
        let third = IpAddr::from([198, 51, 100, 3]);
        let first = order.iter().position(|(s, _)| *s == third).unwrap();
        assert_eq!(order[first].1, quiet[0].conn.id, "silent, then idle");
        assert_eq!(
            order.iter().filter(|(s, _)| *s == third).nth(1).unwrap().1,
            quiet[1].conn.id
        );
        let large_part = order
            .iter()
            .position(|(s, _)| idle.iter().any(|g| g.conn.source == *s))
            .unwrap();
        assert!((0..large_part).all(|i| source(i) < IpAddr::from([198, 51, 100, 4])));
        assert_eq!(
            order.len() - large_part,
            100 + 3 * FRESH_FLOOR,
            "at the floor they are small sources"
        );
        assert!(
            order[large_part..large_part + 100]
                .iter()
                .all(|(s, _)| *s >= IpAddr::from([198, 51, 100, 100])),
            "idle ones before active ones"
        );
    }

    #[test]
    fn a_source_keeps_at_most_its_cap_of_silent_connections() {
        let (table, metrics, state) = table_and_state();
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::7".parse().unwrap();
        let b2: IpAddr = "2001:db8:1:2::8".parse().unwrap();
        let now = std::time::Duration::ZERO;
        let mut held = Vec::new();
        for _ in 0..MAX_SILENT_PER_SOURCE {
            let g = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
            assert!(!state.register_after(&g.conn, CAP, now));
            held.push(g);
        }
        let other = table.register(state.key, (ListenerId(1), "l"), b, &metrics);
        assert!(!state.register_after(&other.conn, CAP, now));
        let young = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(
            !state.register(&young.conn, CAP),
            "connections younger than the grace stay"
        );
        assert!(held.iter().all(|g| !g.conn.kill.is_cancelled()));
        drop(young);
        let next = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(
            state.register_after(&next.conn, CAP, now),
            "the source's oldest goes"
        );
        assert!(held[0].conn.kill.is_cancelled());
        assert!(held[1..].iter().all(|g| !g.conn.kill.is_cancelled()));
        assert!(!other.conn.kill.is_cancelled());
        held[1].conn.mark_spoke();
        let again = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(
            !state.register_after(&again.conn, CAP, now),
            "a connection that saw a byte no longer counts"
        );
        for _ in 0..MAX_SILENT_PER_SOURCE - 1 {
            let g = table.register(state.key, (ListenerId(1), "l"), b2, &metrics);
            assert!(!state.register_after(&g.conn, CAP, now));
            held.push(g);
        }
        let over = table.register(state.key, (ListenerId(1), "l"), b2, &metrics);
        assert!(
            state.register_after(&over.conn, CAP, now),
            "IPv6 counts per /64"
        );
        assert!(other.conn.kill.is_cancelled());
    }

    #[test]
    fn a_configured_silent_cap_replaces_the_default() {
        let (table, metrics, state) = table_and_state();
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let now = std::time::Duration::ZERO;
        let mut held = Vec::new();
        for _ in 0..40 {
            let g = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
            assert!(!state.register_after(&g.conn, 40, now));
            held.push(g);
        }
        assert!(held.iter().all(|g| !g.conn.kill.is_cancelled()));
        let over = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(state.register_after(&over.conn, 40, now));
        assert!(held[0].conn.kill.is_cancelled());
        let (table, metrics, state) = table_and_state();
        let first = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(!state.register_after(&first.conn, 1, now));
        let second = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(state.register_after(&second.conn, 1, now));
        assert!(first.conn.kill.is_cancelled());
        assert!(!second.conn.kill.is_cancelled());
    }

    #[test]
    fn eviction_takes_the_oldest_silent_and_skips_connections_that_saw_bytes() {
        let (table, metrics, state) = table_and_state();
        let mut conns = Vec::new();
        for i in 1..=5_u8 {
            let g = table.register(
                state.key,
                (ListenerId(1), "l"),
                IpAddr::from([198, 51, 100, i]),
                &metrics,
            );
            state.register(&g.conn, CAP);
            conns.push(g);
        }
        conns[0].conn.mark_spoke();
        drop(conns.remove(1));
        assert_eq!(state.silent_count(), 3);
        assert!(state.evict_oldest_silent_except(conns[1].conn.id));
        assert!(!conns[1].conn.kill.is_cancelled());
        assert!(conns[2].conn.kill.is_cancelled());
        assert!(state.evict_oldest_silent());
        assert!(conns[1].conn.kill.is_cancelled());
        assert!(state.evict_oldest_silent());
        assert!(!state.evict_oldest_silent());
        assert!(!conns[0].conn.kill.is_cancelled(), "it spoke");
        assert_eq!(state.silent_count(), 0);
    }

    #[test]
    fn silent_index_stays_logarithmic_with_many_connections() {
        let (table, metrics, state) = table_and_state();
        let n = 50_000_u32;
        let start = std::time::Instant::now();
        let mut conns = Vec::with_capacity(n as usize);
        for i in 0..n {
            let g = table.register(
                state.key,
                (ListenerId(1), "l"),
                IpAddr::from(i.to_be_bytes()),
                &metrics,
            );
            state.register(&g.conn, CAP);
            conns.push(g);
        }
        for g in conns.iter().step_by(2) {
            g.conn.mark_spoke();
        }
        let mut evicted = 0;
        while state.evict_oldest_silent() {
            evicted += 1;
        }
        let took = start.elapsed();
        eprintln!(
            "NUMBERS silent_index: {n} connections registered, {evicted} evicted in {took:?}"
        );
        assert_eq!(evicted, n / 2);
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    #[test]
    fn capacity_shares_add_up_and_leave_on_drop() {
        let table = Arc::new(ConnTable::default());
        let metrics = Arc::new(Metrics::default());
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let key = BindKey {
            port: 1,
            protocol: L4Protocol::Tcp,
        };
        let g = table.register(key, (ListenerId(1), "l"), a, &metrics);
        let conn = Arc::clone(&g.conn);
        {
            let mut up = CapacityShare::new(&conn, 4096);
            let mut down = CapacityShare::new(&conn, 4096);
            assert_eq!(conn.buf_capacity(), 8192);
            up.set(65536);
            down.set(1024);
            assert_eq!(conn.buf_capacity(), 66560);
            conn.set_state_bytes(300);
            assert_eq!(table.capacity_totals(), (66560, 300));
            up.set(4096);
            assert_eq!(conn.buf_capacity(), 5120);
        }
        assert_eq!(conn.buf_capacity(), 0);
        drop(g);
        assert_eq!(table.capacity_totals(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_connection_asked_to_close_becomes_overdue() {
        let (table, metrics, state) = table_and_state();
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let grace = std::time::Duration::from_secs(3);
        let g = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        assert!(g.conn.close_soon("why"));
        assert!(!g.conn.close_soon("again"));
        assert_eq!(g.conn.close_reason(), Some("why"));
        let start = tokio::time::Instant::now();
        g.conn.overdue(|| grace).await;
        assert_eq!(start.elapsed(), grace);
        let g = table.register(state.key, (ListenerId(1), "l"), a, &metrics);
        g.conn.drain.cancel();
        assert!(!g.conn.close_soon("late"));
        assert!(
            tokio::time::timeout(grace * 10, g.conn.overdue(|| grace))
                .await
                .is_err(),
            "a staged drain has its own window"
        );
    }

    #[test]
    fn handshake_slots() {
        let state = ListenerState::new(BindKey {
            port: 1,
            protocol: L4Protocol::Tls,
        });
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        let h1 = state.take_handshake(2, 1, a).unwrap();
        assert_eq!(
            state.take_handshake(2, 1, a).unwrap_err(),
            SlotsFull::Source
        );
        let _h2 = state.take_handshake(2, 1, b).unwrap();
        assert_eq!(state.take_handshake(2, 2, a).unwrap_err(), SlotsFull::All);
        assert_eq!(
            state.take_handshake(2, 1, a).unwrap_err(),
            SlotsFull::Source
        );
        drop(h1);
        assert!(state.take_handshake(2, 1, a).is_ok());
    }

    #[test]
    fn connection_rate_per_source() {
        let state = ListenerState::new(BindKey {
            port: 1,
            protocol: L4Protocol::Tcp,
        });
        let rule = RateLimitIr {
            name: "conn".into(),
            key: fastwaf_core::RateLimitKey::ClientIp,
            requests: 3,
            period_ms: 60_000,
            burst: 3,
        };
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        let allowed = (0..10)
            .filter(|_| state.rate_allows(Some(&rule), a))
            .count();
        assert_eq!(allowed, 3);
        assert!(state.rate_allows(Some(&rule), b));
        assert!(state.rate_allows(None, a));
    }
}
