//! The listener manager and the per-connection handlers (contract §3.4, GW-2, GW-3).
//!
//! After every swap, [`ListenerManager::sync`] diffs the `(port, protocol)` set of the current
//! snapshot against the bound sockets:
//!
//! - a removed listener, or one whose port or protocol changed, stops accepting first, then
//!   its open connections go through the staged drain; other ports are untouched;
//! - a new listener is bound (a failure is reported as a `bind` error and leaves the others
//!   serving; it is retried on the next sync and on a timer, 1 s after the failure, then with
//!   the delay doubling up to 60 s, until it binds or a snapshot no longer wants it; the
//!   current failures are published to the snapshot sink, which reports a change to the
//!   controller, so the warning clears when the retry binds);
//! - every open connection whose route is gone, no longer attaches to its listener, or no
//!   longer has the backend Service the connection uses (or has it only as an unresolved
//!   reference without an address), goes through the staged drain;
//! - every raw TLS-terminated connection whose listener's client CA, `clientSans` or client
//!   authentication changed has its kept client chain verified again; one that no longer
//!   passes is closed at once (`client_cert_recheck` audit event, close reason
//!   `client_cert`), the others stay open (MQTT connections re-check at their next message);
//! - every open connection whose client certificate expires is asked to close then, on the
//!   system clock (`client_cert_expired` audit event and close reason); a resumed session is
//!   verified again before it is accepted;
//! - every open connection whose source the listener's CIDR lists or source rules now
//!   refuses is closed at once (`l4_refused` audit event with mode `close`, close reason
//!   `denied`);
//! - a listener under an `observe` or `passthrough` override gets a timer for its
//!   `overrideUntil`: from then on the proxy enforces on its own clock, with no new snapshot
//!   (`override_expired` audit event, `fastwaf_gw_override_active` back to 0; amendment A20);
//! - when a listener is no longer under a `passthrough` override (it expired, or a snapshot
//!   cleared it), its connections forwarded raw on routes that inspect MQTT go through the
//!   staged drain (drain reason `override_end`), so clients reconnect and are parsed again;
//! - everything else (new routes, weights, other backends, settings) only affects new
//!   connections.
//!
//! Admission happens on the accept loop, before any read: CIDR deny/allow, the per-source
//! connection rate, `maxConnectionsPerSource`, the pod budget (`connReserveBytes`), then
//! `maxConnections`. A full listener closes a silent or idle connection for the new one
//! ([`crate::conn::ConnTable::make_room`]), or refuses it. When the pod budget is spent, a
//! connection of the listener, or of one that holds more than its share, makes room
//! ([`crate::conn::ConnTable::make_room_in_pod`]) and the new one waits up to [`ROOM_WAIT`] for
//! the memory, off the accept loop; the TLS share of a handshake is reserved the same way. At
//! most [`ROOM_WAITERS`] connections wait at once, [`ROOM_WAITERS_PER_SOURCE`] of one source;
//! the others are refused. A refusal writes an
//! `l4_refused` audit event, an idle connection closed for a new one `l4_evicted`.
//! An admitted connection counts as silent until its first byte in either direction, and a
//! source keeps at most `limits.maxSilentPerSource` (default
//! [`crate::conn::MAX_SILENT_PER_SOURCE`]) silent connections. Its socket buffers are capped at
//! the listener's `limits.socketBufferBytes`, else `budget.socketBufferBytes`. A Terminate
//! connection reserves the rustls share ([`crate::tls::TLS_CONN_RESERVE`]) on top when its
//! handshake starts, and the client chain when it presents one; when that fails it closes with
//! `admission`.
//!
//! One socket serves each `(port, protocol)`. Several TLS listeners with distinct hostnames
//! may share it (contract amendment A2): the ClientHello is peeked, its SNI selects the
//! listener ([`fastwaf_gw_model::GatewaySnapshot::listener_for`]), and the connection is
//! passed through or terminated with that listener's configuration. HTTPS listeners belong to
//! the same socket. HTTP listeners share a port too; the `Host` of each request selects one
//! ([`crate::http`]). HTTPS listeners with `http3` have a UDP socket as well
//! ([`crate::quic`]).

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, ListenerMode, TlsMode};
use fastwaf_gw_model::{CompiledListener, GatewaySnapshot, ListenerId};
use fastwaf_http_core::{ConnectionInfo, Protocol, TlsScope, is_trusted, read_proxy_header};
use fastwaf_snapshot::proto::ApplyError;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::Ctx;
use crate::audit::AuditEvent;
use crate::budget::Reservation;
use crate::conn::{
    BindKey, CLIENT_CERT_EXPIRED, Claim, ConnGuard, ConnInfo, EVICTED_IDLE, ListenerState, Refusal,
    SlotGuard, SlotsFull, SourceSlot, cidr_allowed, min_idle, protocol_label, source_key,
};
use crate::forward::{FwdSettings, dial, forward};
use crate::http::Watched;
use crate::linger::Ended;
use crate::memguard::Socket;
use crate::metrics::{l1, l2};
use crate::sources::Refused;
use crate::tls::{
    CLIENT_AUTH_HANDSHAKE_RESERVE, HandshakeResult, Prefixed, TLS_CONN_RESERVE,
    client_chain_reserve, client_san_allowed, first_byte, peer_sans, read_client_hello, terminate,
};

/// The name and the protocol of a listener.
type Labels = (String, &'static str);

/// Listen backlog.
pub const BACKLOG: u32 = 1024;
/// Delay of the first bind retry after a failed bind.
pub const BIND_RETRY_FIRST: Duration = Duration::from_secs(1);
/// Longest delay between two bind retries.
pub const BIND_RETRY_MAX: Duration = Duration::from_secs(60);
/// Longest sleep of a timer on the system clock (an override's end, a client certificate's
/// expiry) before it reads the clock again.
pub const CLOCK_STEP: Duration = Duration::from_secs(60);
/// How much longer than `drain.flushMs` a connection asked to close may take.
pub(crate) const CLOSE_GRACE: Duration = Duration::from_millis(500);
/// Connections of the pod that may wait at once for the memory of a closed one.
pub const ROOM_WAITERS: usize = 256;
/// Those of one source.
pub const ROOM_WAITERS_PER_SOURCE: usize = 8;
/// Most connections closed for one reservation.
const ROOM_CLOSES: usize = 4;
/// How long a reservation waits for the memory of the closed connections.
pub const ROOM_WAIT: Duration = Duration::from_secs(1);

/// The delay before bind retry number `attempt` (0 first): 1 s, doubled each time, at most
/// 60 s.
pub fn bind_retry_delay(attempt: u32) -> Duration {
    BIND_RETRY_FIRST
        .checked_mul(1_u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .unwrap_or(BIND_RETRY_MAX)
        .min(BIND_RETRY_MAX)
}

/// Waits until the system clock reaches `until_ms` (unix milliseconds), reading it again at
/// least every [`CLOCK_STEP`] so a changed clock is noticed.
pub(crate) async fn clock_reaches(until_ms: u64) {
    loop {
        let left = until_ms.saturating_sub(crate::audit::now_ms());
        if left == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(left).min(CLOCK_STEP)).await;
    }
}

struct Bound {
    /// Name and protocol label of each listener.
    names: Vec<(String, &'static str)>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

/// A listener that could not be bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindFailure {
    /// Listener id.
    pub listener: ListenerId,
    /// Listener name.
    pub name: String,
    /// The OS error.
    pub message: String,
}

impl BindFailure {
    /// As an `Applied.errors` entry (code `bind`).
    pub fn to_apply_error(&self) -> ApplyError {
        ApplyError {
            object: format!("listener/{}", self.listener.0),
            code: "bind".into(),
            message: format!(
                "listener {} ({}): {}",
                self.listener.0, self.name, self.message
            ),
        }
    }
}

/// Binds the listener sockets of the current snapshot and reconciles open connections.
pub struct ListenerManager {
    ctx: Arc<Ctx>,
    bound: tokio::sync::Mutex<HashMap<BindKey, Bound>>,
    me: Weak<ListenerManager>,
    retry: std::sync::Mutex<Option<CancellationToken>>,
    warnings: watch::Sender<Vec<ApplyError>>,
    overrides: std::sync::Mutex<OverrideTimers>,
}

type OverrideKey = (String, ListenerMode, i64);

#[derive(Default)]
struct OverrideTimers {
    armed: HashMap<OverrideKey, CancellationToken>,
    expired: HashSet<OverrideKey>,
}

impl std::fmt::Debug for ListenerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerManager").finish_non_exhaustive()
    }
}

fn bind_tcp(ip: IpAddr, port: u16) -> std::io::Result<TcpListener> {
    let sock = if ip.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    sock.set_reuseaddr(true)?;
    sock.bind(SocketAddr::new(ip, port))?;
    sock.listen(BACKLOG)
}

fn bind_udp(ip: IpAddr, port: u16) -> std::io::Result<UdpSocket> {
    let std = std::net::UdpSocket::bind(SocketAddr::new(ip, port))?;
    std.set_nonblocking(true)?;
    UdpSocket::from_std(std)
}

/// Whether an open connection may stay under `snap` (reload matrix).
fn conn_still_valid(snap: &GatewaySnapshot, conn: &ConnInfo) -> bool {
    let lid = conn.listener_id();
    let same_socket = snap
        .listener(lid)
        .is_some_and(|l| conn.key.serves(&l.ir) && conn.certificates_kept(&l.ir));
    if !same_socket {
        return false;
    }
    let Some(route_id) = conn.route() else {
        return true;
    };
    let Some(route) = snap.route(route_id) else {
        return false;
    };
    if !route.ir.listeners.contains(&lid) {
        return false;
    }
    match conn.service() {
        None => true,
        Some((svc, port)) => route
            .backends
            .iter()
            .any(|(e, _)| e.service == svc && e.port == port && !e.addresses.is_empty()),
    }
}

/// Whether the listener's CIDR lists and source rules still admit an open connection's source. Before the SNI
/// selects a listener on a shared port, any listener of the port may admit it.
fn source_still_allowed(ctx: &Ctx, snap: &GatewaySnapshot, conn: &ConnInfo) -> bool {
    let Some(l) = snap.listener(conn.listener_id()) else {
        return true;
    };
    let ip = conn.client_ip();
    if !conn.is_proxied() && takes_proxy_header(snap, conn.key) {
        return refused_peer(ctx, snap, conn.key, ip).is_none();
    }
    if ctx.refusal(&l.ir.limits, ip).is_none() {
        return true;
    }
    !conn.is_selected() && refused_on(ctx, snap, conn.key, ip).is_none()
}

/// Whether a connection forwarded raw on a route that inspects MQTT should now be parsed:
/// its listener is no longer under a `passthrough` override and its route still inspects.
fn raw_should_parse(snap: &GatewaySnapshot, conn: &ConnInfo) -> bool {
    if !conn.is_raw_on_parsed() {
        return false;
    }
    let lid = conn.listener_id();
    let passthrough = snap
        .listener(lid)
        .is_none_or(|l| l.ir.current_mode() == ListenerMode::Passthrough);
    let inspected = conn
        .route()
        .and_then(|r| snap.route(r))
        .is_some_and(|r| r.ir.protocol.is_some());
    !passthrough && inspected
}

/// Starts a staged drain of `conns` (reason `why`) on its own task.
fn spawn_drain(
    ctx: &Arc<Ctx>,
    snap: &GatewaySnapshot,
    conns: Vec<Arc<ConnInfo>>,
    why: &'static str,
) {
    if conns.is_empty() {
        return;
    }
    let window = Duration::from_millis(u64::from(snap.settings.drain.window_ms));
    let ctx = Arc::clone(ctx);
    tokio::spawn(async move {
        crate::drain::run(
            conns,
            window,
            ctx.seed,
            Arc::clone(&ctx.metrics),
            ctx.audit.clone(),
            why,
        )
        .await;
    });
}

impl ListenerManager {
    /// A manager with nothing bound.
    pub fn new(ctx: Arc<Ctx>) -> Arc<Self> {
        Arc::new_cyclic(|me| ListenerManager {
            ctx,
            bound: tokio::sync::Mutex::new(HashMap::new()),
            me: me.clone(),
            retry: std::sync::Mutex::new(None),
            warnings: watch::channel(Vec::new()).0,
            overrides: std::sync::Mutex::new(OverrideTimers::default()),
        })
    }

    /// The bind failures of the current snapshot as `Applied.errors` entries (code `bind`),
    /// updated by every sync and every bind retry.
    pub fn warnings(&self) -> watch::Receiver<Vec<ApplyError>> {
        self.warnings.subscribe()
    }

    /// Reconciles the bound sockets and the open connections with the current snapshot, and
    /// retries failed binds on a timer ([`bind_retry_delay`]) until they bind, the next sync
    /// or the drain.
    pub async fn sync(&self) -> Vec<BindFailure> {
        let failures = self.reconcile().await;
        self.schedule_retry(!failures.is_empty());
        failures
    }

    fn schedule_retry(&self, needed: bool) {
        let mut slot = crate::conn::lock(&self.retry);
        if let Some(old) = slot.take() {
            old.cancel();
        }
        if !needed {
            return;
        }
        let stop = CancellationToken::new();
        *slot = Some(stop.clone());
        let me = self.me.clone();
        tokio::spawn(async move {
            let mut attempt = 0_u32;
            loop {
                let delay = bind_retry_delay(attempt);
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(delay) => {}
                }
                let Some(manager) = me.upgrade() else { return };
                if manager.ctx.readiness.is_draining() {
                    return;
                }
                let failures = manager.reconcile().await;
                if failures.is_empty() {
                    tracing::info!(attempt = attempt + 1, "failed listeners bound on retry");
                    return;
                }
                attempt = attempt.saturating_add(1);
                tracing::warn!(
                    listeners = failures.len(),
                    next_retry_ms =
                        u64::try_from(bind_retry_delay(attempt).as_millis()).unwrap_or(u64::MAX),
                    "listener bind retry failed"
                );
            }
        });
    }

    /// Bound `(port, protocol)` pairs.
    pub async fn bound(&self) -> Vec<BindKey> {
        let mut keys: Vec<_> = self.bound.lock().await.keys().copied().collect();
        keys.sort_by_key(|k| (k.port, k.protocol_label()));
        keys
    }

    async fn reconcile(&self) -> Vec<BindFailure> {
        let Some(snap) = self.ctx.store.load() else {
            return Vec::new();
        };
        if self.ctx.readiness.is_draining() {
            return Vec::new();
        }
        let mut bound = self.bound.lock().await;
        let mut wanted: HashMap<BindKey, Vec<(ListenerId, Labels)>> = HashMap::new();
        for l in &snap.listeners {
            wanted
                .entry(BindKey::of(&l.ir))
                .or_default()
                .push((l.ir.id, (l.ir.name.clone(), protocol_label(l.ir.protocol))));
            let quic = BindKey::quic(l.ir.port);
            if quic.serves(&l.ir) {
                let labels = (l.ir.name.clone(), quic.protocol_label());
                wanted.entry(quic).or_default().push((l.ir.id, labels));
            }
        }
        let bound_gauge = |(name, protocol): &(String, &'static str), v: i64| {
            self.ctx
                .metrics
                .listener_bound
                .get_or_create(&l2("listener", name.clone(), "protocol", *protocol))
                .set(v);
        };
        let removed: Vec<BindKey> = bound
            .keys()
            .filter(|k| !wanted.contains_key(k))
            .copied()
            .collect();
        for key in &removed {
            if let Some(b) = bound.remove(key) {
                b.stop.cancel();
                let _ = b.task.await;
                for name in &b.names {
                    bound_gauge(name, 0);
                }
            }
        }
        let mut failures = Vec::new();
        let mut keys: Vec<_> = wanted.keys().copied().collect();
        keys.sort_by_key(|k| (k.port, k.protocol_label()));
        for key in keys {
            let group = &wanted[&key];
            let names: Vec<(String, &'static str)> = group.iter().map(|(_, n)| n.clone()).collect();
            if let Some(b) = bound.get_mut(&key) {
                for gone in b.names.iter().filter(|n| !names.contains(n)) {
                    bound_gauge(gone, 0);
                }
                for name in &names {
                    bound_gauge(name, 1);
                }
                b.names = names;
                continue;
            }
            match self.spawn_listener(key) {
                Ok(b) => {
                    for name in &names {
                        bound_gauge(name, 1);
                    }
                    tracing::info!(listeners = ?names, port = key.port, protocol = key.protocol_label(), "listener bound");
                    bound.insert(key, Bound { names, ..b });
                }
                Err(e) => {
                    tracing::warn!(listeners = ?names, port = key.port, error = %e, "listener bind failed");
                    for (id, name) in group {
                        bound_gauge(name, 0);
                        failures.push(BindFailure {
                            listener: *id,
                            name: name.0.clone(),
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
        drop(bound);
        let open = self.ctx.conns.all();
        let mut rechecked = 0;
        let mut denied = 0;
        for c in &open {
            if c.kill.is_cancelled() {
                continue;
            }
            if !source_still_allowed(&self.ctx, &snap, c) {
                self.ctx.audit.emit(AuditEvent {
                    kind: "l4_refused",
                    listener: c.listener_name(),
                    route: c.route().map(|r| r.0),
                    source: Some(c.source),
                    mode: Some("close"),
                    reason: Some(Refusal::Denied.label().into()),
                    ..AuditEvent::default()
                });
                c.close_now(Refusal::Denied.label());
                denied += 1;
            } else if !c.peer_still_verifies(snap.listener(c.listener_id())) {
                close_client_cert(&self.ctx.audit, c);
                rechecked += 1;
            }
        }
        if denied > 0 {
            tracing::info!(
                connections = denied,
                "closed connections whose source the listener now refuses"
            );
        }
        if rechecked > 0 {
            tracing::info!(
                connections = rechecked,
                "closed raw TLS connections whose client certificate no longer verifies"
            );
        }
        let live = |c: &&Arc<ConnInfo>| !c.drain.is_cancelled() && !c.kill.is_cancelled();
        let stale: Vec<Arc<ConnInfo>> = open
            .iter()
            .filter(live)
            .filter(|c| !conn_still_valid(&snap, c) && c.schedule_drain())
            .cloned()
            .collect();
        let reparse: Vec<Arc<ConnInfo>> = open
            .iter()
            .filter(live)
            .filter(|c| raw_should_parse(&snap, c) && c.schedule_drain())
            .cloned()
            .collect();
        self.sync_overrides(&snap);
        for l in &snap.listeners {
            if let Some(tls) = &l.ir.tls {
                let earliest = tls
                    .certificates
                    .iter()
                    .filter_map(|d| self.ctx.keys.get(d))
                    .map(|c| c.not_after)
                    .min();
                if let Some(t) = earliest {
                    self.ctx
                        .metrics
                        .cert_not_after
                        .get_or_create(&l1("listener", l.ir.name.clone()))
                        .set(t);
                }
            }
        }
        self.ctx.readiness.set_listeners_ok(failures.is_empty());
        let errors: Vec<ApplyError> = failures.iter().map(BindFailure::to_apply_error).collect();
        self.warnings.send_if_modified(|current| {
            if *current == errors {
                false
            } else {
                *current = errors;
                true
            }
        });
        if !stale.is_empty() {
            tracing::info!(
                connections = stale.len(),
                "draining connections the new snapshot no longer carries"
            );
        }
        if !reparse.is_empty() {
            tracing::info!(
                connections = reparse.len(),
                "draining raw connections of MQTT routes after the passthrough override ended"
            );
        }
        spawn_drain(&self.ctx, &snap, stale, "reload");
        spawn_drain(&self.ctx, &snap, reparse, "override_end");
        failures
    }

    fn sync_overrides(&self, snap: &GatewaySnapshot) {
        let mut timers = crate::conn::lock(&self.overrides);
        let mut wanted = HashSet::new();
        for l in &snap.listeners {
            let mode = crate::mode_label(l.ir.current_mode());
            for m in ["OBSERVE", "PASSTHROUGH"] {
                self.ctx
                    .metrics
                    .override_active
                    .get_or_create(&l2("listener", l.ir.name.clone(), "mode", m))
                    .set(i64::from(mode == m));
            }
            if let (ListenerMode::Observe | ListenerMode::Passthrough, Some(until)) =
                (l.ir.mode, l.ir.override_until)
            {
                wanted.insert((l.ir.name.clone(), l.ir.mode, until));
            }
        }
        timers.armed.retain(|key, stop| {
            let keep = wanted.contains(key);
            if !keep {
                stop.cancel();
            }
            keep
        });
        timers.expired.retain(|key| wanted.contains(key));
        for key in wanted {
            if timers.armed.contains_key(&key) || timers.expired.contains(&key) {
                continue;
            }
            let stop = CancellationToken::new();
            timers.armed.insert(key.clone(), stop.clone());
            let me = self.me.clone();
            tokio::spawn(async move {
                let until_ms = u64::try_from(key.2.saturating_mul(1000)).unwrap_or(0);
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = clock_reaches(until_ms) => {}
                }
                if let Some(manager) = me.upgrade() {
                    manager.override_expired(&key);
                }
            });
        }
    }

    fn override_expired(&self, key: &OverrideKey) {
        let mut timers = crate::conn::lock(&self.overrides);
        if timers.armed.remove(key).is_none() {
            return;
        }
        timers.expired.insert(key.clone());
        let (name, mode, until) = key;
        let mode = crate::mode_label(*mode);
        self.ctx
            .metrics
            .override_active
            .get_or_create(&l2("listener", name.clone(), "mode", mode))
            .set(0);
        drop(timers);
        self.ctx.audit.emit(AuditEvent {
            kind: "override_expired",
            listener: name.clone(),
            mode: Some(mode),
            reason: Some(format!("overrideUntil {until}")),
            ..AuditEvent::default()
        });
        tracing::info!(listener = %name, mode, until, "listener override expired, enforcing");
        if let Some(snap) = self.ctx.store.load() {
            let reparse: Vec<Arc<ConnInfo>> = self
                .ctx
                .conns
                .all()
                .into_iter()
                .filter(|c| {
                    !c.drain.is_cancelled()
                        && !c.kill.is_cancelled()
                        && raw_should_parse(&snap, c)
                        && c.schedule_drain()
                })
                .collect();
            if !reparse.is_empty() {
                tracing::info!(
                    listener = %name,
                    connections = reparse.len(),
                    "draining raw connections of MQTT routes after the passthrough override expired"
                );
            }
            spawn_drain(&self.ctx, &snap, reparse, "override_end");
        }
    }

    fn spawn_listener(&self, key: BindKey) -> std::io::Result<Bound> {
        let stop = CancellationToken::new();
        let state = ListenerState::new(key);
        let ctx = Arc::clone(&self.ctx);
        let task = match key.protocol {
            L4Protocol::Udp => {
                let sock = Arc::new(bind_udp(self.ctx.bind_ip, key.port)?);
                tokio::spawn(crate::udp::serve(sock, key, state, ctx, stop.clone()))
            }
            L4Protocol::Https => {
                let sock = std::net::UdpSocket::bind(SocketAddr::new(self.ctx.bind_ip, key.port))?;
                self.ctx.conns.add_listener(&state);
                tokio::spawn(crate::quic::serve(sock, key, state, ctx, stop.clone()));
                // The socket stays for the open connections; nobody waits for them here.
                let stop = stop.clone();
                tokio::spawn(async move { stop.cancelled().await })
            }
            _ => {
                let listener = bind_tcp(self.ctx.bind_ip, key.port)?;
                self.ctx.conns.add_listener(&state);
                tokio::spawn(accept_loop(listener, key, state, ctx, stop.clone()))
            }
        };
        Ok(Bound {
            names: Vec::new(),
            stop,
            task,
        })
    }

    /// Stops every accept loop (shutdown, after `acceptGrace`). Open connections stay.
    pub async fn close_all(&self) {
        let mut bound = self.bound.lock().await;
        for (_, b) in bound.drain() {
            b.stop.cancel();
            let _ = b.task.await;
            for (name, protocol) in b.names {
                self.ctx
                    .metrics
                    .listener_bound
                    .get_or_create(&l2("listener", name, "protocol", protocol))
                    .set(0);
            }
        }
    }
}

/// Closes a raw TLS-terminated connection whose client chain no longer verifies against its
/// listener (`client_cert_recheck` audit event, close reason `client_cert`).
fn close_client_cert(audit: &crate::audit::Audit, conn: &ConnInfo) {
    audit.emit(AuditEvent {
        kind: "client_cert_recheck",
        listener: conn.listener_name(),
        route: conn.route().map(|r| r.0),
        source: Some(conn.source),
        mode: Some("close"),
        reason: Some("client_cert".into()),
        enforced: Some(true),
        ..AuditEvent::default()
    });
    conn.close_now("client_cert");
}

/// Keeps the verified client of a TLS-terminated connection that is forwarded raw, so every
/// apply re-checks it (reload matrix, client CA row; contract amendment A15-P), and checks it
/// once against the current snapshot, which may have changed during the handshake. Returns
/// `false` when the chain no longer verifies; the connection is then closed.
pub fn hold_peer_for_recheck(
    store: &fastwaf_gw_model::GatewayStore,
    audit: &crate::audit::Audit,
    conn: &ConnInfo,
    peer: Option<crate::mqtt::PeerTls>,
) -> bool {
    if peer.is_none() {
        return true;
    }
    conn.set_peer_tls(peer);
    let snap = store.load();
    if conn.peer_still_verifies(snap.as_ref().and_then(|s| s.listener(conn.listener_id()))) {
        return true;
    }
    close_client_cert(audit, conn);
    false
}

/// An admitted connection: its slot, its budget reservation and its table entry.
pub(crate) struct Admitted {
    /// The socket's first listener (the only one unless TLS listeners share the port).
    listener: ListenerId,
    pub(crate) name: String,
    mode: ListenerMode,
    /// Several TLS listeners share the port: the SNI selects the listener.
    pub(crate) shared: bool,
    /// Socket buffer size of the admitting listener (`limits.socketBufferBytes`, else
    /// `budget.socketBufferBytes`) in the snapshot that admitted the connection.
    socket_buffer: u32,
    _slot: SlotGuard,
    pub(crate) reservation: Reservation,
    claim: Claim,
    pub(crate) guard: ConnGuard,
}

pub(crate) fn override_audit(ctx: &Ctx, name: &str, mode: ListenerMode, ip: IpAddr) {
    if mode != ListenerMode::Enforce {
        ctx.audit.emit(AuditEvent {
            kind: "override_connection",
            listener: name.to_owned(),
            source: Some(ip),
            mode: Some(crate::mode_label(mode)),
            ..AuditEvent::default()
        });
    }
}

/// A turn to wait for the memory of a closed connection.
fn wait_turn(ctx: &Ctx, source: IpAddr) -> Option<SourceSlot> {
    ctx.room_waiters
        .take(ROOM_WAITERS, ROOM_WAITERS_PER_SOURCE, source)
        .ok()
}

/// Reserves `bytes` for the connection of `claim` on `key`. When the budget is spent, closes
/// connections to make room and waits for their memory. A budget that was lowered below what is
/// reserved closes nothing, nor does one the memory guard has closed.
async fn reserve_making_room(
    ctx: &Ctx,
    key: BindKey,
    claim: &mut Claim,
    bytes: u64,
) -> Option<Reservation> {
    if let Some(r) = ctx.budget.try_reserve(bytes) {
        return Some(r);
    }
    let _turn = wait_turn(ctx, claim.source())?;
    let step = ROOM_WAIT / u32::try_from(ROOM_CLOSES).unwrap_or(1);
    for _ in 0..ROOM_CLOSES {
        if !ctx.budget.can_make_room(bytes) {
            return None;
        }
        let closed = {
            let snap = ctx.store.load()?;
            ctx.conns.make_room_in_pod(key, claim, |key| {
                let l = key.listeners(&snap).next()?;
                Some(min_idle(&l.ir.limits))
            })
        }?;
        audit_evicted(ctx, &closed);
        if let Some(r) = ctx.budget.reserve_wait(bytes, step).await {
            return Some(r);
        }
    }
    None
}

fn audit_evicted(ctx: &Ctx, closed: &ConnInfo) {
    if closed.close_reason() == Some(EVICTED_IDLE) {
        ctx.audit.evicted(
            &closed.listener_name(),
            closed.route(),
            closed.source,
            EVICTED_IDLE,
        );
    }
}

/// A connection that holds its slot, before its memory is reserved.
pub(crate) struct Slotted {
    key: BindKey,
    state: Arc<ListenerState>,
    ip: IpAddr,
    claim: Claim,
    slot: SlotGuard,
    pub(crate) full: bool,
}

fn transport(protocol: L4Protocol) -> &'static str {
    if protocol == L4Protocol::Tls {
        "tls"
    } else {
        "tcp"
    }
}

pub(crate) fn refuse(ctx: &Ctx, name: &str, ip: IpAddr, r: Refusal) {
    ctx.metrics.connection(name, r.label());
    ctx.audit.refused(name, ip, r.label());
    ctx.audit.connection("tcp", name, ip, None, Some(r.label()));
    if r == Refusal::Admission {
        ctx.metrics
            .admission_refused
            .get_or_create(&l1("listener", name))
            .inc();
    }
}

/// The listener whose caps and rate count on a bound socket, and whether others share it.
pub(crate) fn first_on(snap: &GatewaySnapshot, key: BindKey) -> Option<(&CompiledListener, bool)> {
    let mut on = key.listeners(snap);
    let first = on.next()?;
    Some((first, on.next().is_some()))
}

/// Why no listener on the socket lets `ip` in: what the first of them says. `None` when at least
/// one does.
pub(crate) fn refused_on(
    ctx: &Ctx,
    snap: &GatewaySnapshot,
    key: BindKey,
    ip: IpAddr,
) -> Option<Refused> {
    let mut first = None;
    for l in key.listeners(snap) {
        let why = ctx.refusal(&l.ir.limits, ip)?;
        first.get_or_insert(why);
    }
    first
}

/// Why the socket refuses a new connection of `ip`. When a proxy in front names the client in a
/// PROXY header, the source rules wait for that address: the country of the proxy means nothing.
fn refused_peer(ctx: &Ctx, snap: &GatewaySnapshot, key: BindKey, ip: IpAddr) -> Option<Refused> {
    if !takes_proxy_header(snap, key) {
        return refused_on(ctx, snap, key, ip);
    }
    let allowed = key.listeners(snap).any(|l| cidr_allowed(&l.ir.limits, ip));
    (!allowed).then_some(Refused::Address)
}

/// Logs the source rules that match a new connection. Of several TLS listeners on the socket the
/// one the client asks for does so once it is known.
fn log_sources(ctx: &Ctx, snap: &GatewaySnapshot, key: BindKey, ip: IpAddr) {
    if key.protocol != L4Protocol::Http && key.listeners(snap).nth(1).is_some() {
        return;
    }
    for l in key.listeners(snap) {
        ctx.log_source(&l.ir.limits, &l.ir.name, ip);
    }
}

/// Admission before any read (GW-10, GW-25), up to the connection slot. On a port shared by
/// several TLS listeners the peer must be allowed by the CIDR lists of at least one of them,
/// and the caps and the rate come from the port's first listener; the selected listener's CIDR
/// lists are checked again after the SNI is known.
pub(crate) fn take_slot(
    ctx: &Ctx,
    snap: &GatewaySnapshot,
    key: BindKey,
    state: &Arc<ListenerState>,
    peer: SocketAddr,
) -> Option<Slotted> {
    let (l, _) = first_on(snap, key)?;
    let ip = peer.ip().to_canonical();
    let sk = source_key(ip);
    if let Some(why) = refused_peer(ctx, snap, key, ip) {
        ctx.refuse_source("tcp", &l.ir.name, ip, why);
        return None;
    }
    let taken = if !state.rate_allows(l.ir.limits.conn_rate_per_source.as_ref(), sk) {
        Err(Refusal::Limited)
    } else {
        state.take_slot(&l.ir.limits, sk)
    };
    match taken {
        Ok((slot, full)) => Some(Slotted {
            key,
            state: Arc::clone(state),
            ip,
            claim: Claim::new(sk),
            slot,
            full,
        }),
        Err(r) => {
            refuse(ctx, &l.ir.name, ip, r);
            None
        }
    }
}

/// Whether the client's address comes in a PROXY header.
fn takes_proxy_header(snap: &GatewaySnapshot, key: BindKey) -> bool {
    let http = key.listeners(snap).find_map(|l| l.ir.http.as_ref());
    http.is_some_and(|h| h.client_address.proxy_protocol)
}

/// The rest of the admission, once the connection's memory is reserved (`None`: the budget is
/// spent).
pub(crate) fn admit(
    ctx: &Ctx,
    snap: &GatewaySnapshot,
    mut s: Slotted,
    reservation: Option<Reservation>,
) -> Option<Admitted> {
    let (l, shared) = first_on(snap, s.key)?;
    let lid = l.ir.id;
    let name = l.ir.name.clone();
    let ip = s.ip;
    let Some(reservation) = reservation else {
        refuse(ctx, &name, ip, Refusal::Admission);
        return None;
    };
    if s.full {
        let Some(closed) = ctx.conns.make_room(&s.state, &mut s.claim, &l.ir.limits) else {
            refuse(ctx, &name, ip, Refusal::ListenerFull);
            return None;
        };
        audit_evicted(ctx, &closed);
    }
    let guard = ctx.conns.register(s.key, (lid, &name), ip, &ctx.metrics);
    if s.state
        .register(&guard.conn, l.ir.limits.silent_per_source())
    {
        tracing::debug!(listener = %name, "a source over its silent-connection cap: its oldest silent connection was closed");
    }
    let mode = l.ir.current_mode();
    if !shared {
        override_audit(ctx, &name, mode, ip);
    }
    if !takes_proxy_header(snap, s.key) {
        log_sources(ctx, snap, s.key, ip);
    }
    ctx.metrics.connection(&name, "accepted");
    Some(Admitted {
        listener: lid,
        name,
        mode,
        shared,
        socket_buffer: l.ir.limits.socket_buffer(&snap.settings.budget),
        claim: s.claim.registered(),
        _slot: s.slot,
        reservation,
        guard,
    })
}

/// [`admit`] for a connection that found the budget spent.
async fn admit_making_room(ctx: &Ctx, mut s: Slotted, bytes: u64) -> Option<Admitted> {
    let reservation = reserve_making_room(ctx, s.key, &mut s.claim, bytes).await;
    let snap = ctx.store.load()?;
    let (l, _) = first_on(&snap, s.key)?;
    if let Some(why) = refused_peer(ctx, &snap, s.key, s.ip) {
        ctx.refuse_source("tcp", &l.ir.name, s.ip, why);
        return None;
    }
    s.full = s.state.open() > l.ir.limits.max_connections;
    admit(ctx, &snap, s, reservation)
}

async fn accept_loop(
    listener: TcpListener,
    key: BindKey,
    state: Arc<ListenerState>,
    ctx: Arc<Ctx>,
    stop: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            () = stop.cancelled() => return,
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, port = key.port, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(snap) = ctx.store.load() else {
            continue;
        };
        let Some(slotted) = take_slot(&ctx, &snap, key, &state, peer) else {
            continue;
        };
        let bytes = u64::from(snap.settings.budget.conn_reserve_bytes);
        if let Some(r) = ctx.budget.try_reserve(bytes) {
            if let Some(adm) = admit(&ctx, &snap, slotted, Some(r)) {
                tokio::spawn(run_conn(Arc::clone(&ctx), Arc::clone(&state), adm, stream));
            }
            continue;
        }
        let ctx = Arc::clone(&ctx);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Some(adm) = admit_making_room(&ctx, slotted, bytes).await {
                run_conn(ctx, state, adm, stream).await;
            }
        });
    }
}

/// Serves an admitted connection, waits until its peers have taken their data
/// ([`crate::linger`]) and counts its close.
async fn run_conn(ctx: Arc<Ctx>, state: Arc<ListenerState>, adm: Admitted, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    crate::forward::cap_socket_buffers(&stream, adm.socket_buffer);
    let largest = &ctx.conns.largest_buffer;
    largest.fetch_max(adm.socket_buffer, std::sync::atomic::Ordering::Relaxed);
    let conn = Arc::clone(&adm.guard.conn);
    let stream = Socket::new(stream, &conn);
    let grace = || {
        let flush = ctx.store.load().map_or(0, |s| s.settings.drain.flush_ms);
        Duration::from_millis(u64::from(flush)) + CLOSE_GRACE
    };
    let label = tokio::select! {
        l = serve_conn(&ctx, &state, &adm, stream) => l,
        () = conn.kill.cancelled() => "evicted",
        () = conn.overdue(grace) => "drain",
    };
    let stall = ctx.store.load().map_or(Duration::ZERO, |s| {
        fwd_settings(&s, conn.listener_id()).write_stall
    });
    let label = match crate::linger::finish(&ctx.conns.probe, &conn, stall).await {
        Ended::Sent => label,
        Ended::Stalled if conn.close_reason().is_none() => "stalled",
        Ended::Stalled | Ended::Killed => "evicted",
    };
    let label = match conn.close_reason() {
        Some(reason) if matches!(label, "evicted" | "drain") => reason,
        _ => label,
    };
    ctx.metrics.close(&conn.listener_name(), label);
    ctx.audit.connection_closed(
        transport(conn.key.protocol),
        &conn.listener_name(),
        conn.source,
        label,
    );
    drop(adm);
}

fn fwd_settings(snap: &GatewaySnapshot, listener: ListenerId) -> FwdSettings {
    let limits = snap
        .listener(listener)
        .map(|l| l.ir.limits.clone())
        .unwrap_or_default();
    FwdSettings {
        idle: Duration::from_millis(u64::from(limits.idle_timeout_ms.max(1))),
        write_stall: Duration::from_millis(u64::from(limits.write_stall_ms.max(1))),
        read_stall: Duration::from_millis(u64::from(snap.settings.budget.read_stall_ms.max(1))),
        flush: Duration::from_millis(u64::from(snap.settings.drain.flush_ms)),
    }
}

/// What a TLS listener needs at handshake time, read from one snapshot.
struct TlsListener {
    id: ListenerId,
    mode: ListenerMode,
    tls_mode: Option<TlsMode>,
    client_sans: Vec<String>,
    client_auth: Option<crate::mqtt::ClientAuthState>,
    config: Option<Arc<rustls::ServerConfig>>,
}

impl TlsListener {
    fn of(l: &CompiledListener) -> Self {
        let tls = l.ir.tls.as_ref();
        TlsListener {
            id: l.ir.id,
            mode: l.ir.current_mode(),
            tls_mode: tls.map(|t| t.mode),
            client_sans: tls.map(|t| t.client_sans.clone()).unwrap_or_default(),
            client_auth: tls.map(crate::mqtt::ClientAuthState::of),
            config: l.tls.clone(),
        }
    }
}

enum Client {
    Plain(Socket, Vec<u8>),
    Tls(Box<tokio_rustls::server::TlsStream<Prefixed<Socket>>>),
}

/// The client side of an accepted connection, after TLS when there is TLS.
struct Accepted {
    client: Client,
    listener: ListenerId,
    mode: ListenerMode,
    sni: Option<String>,
    sans: Vec<String>,
    peer: Option<crate::mqtt::PeerTls>,
    peer_cert: Option<fastwaf_gw_model::policy::PeerCert>,
    /// `notAfter` of the client certificate, unix seconds.
    client_expires: Option<i64>,
    /// JA4 of the client of a Terminate connection.
    ja4: Option<fastwaf_core::Ja4>,
    /// The rustls share of a Terminate connection ([`crate::tls::TLS_CONN_RESERVE`]) and its
    /// client chain, held until the connection closes.
    _tls_budget: Option<Reservation>,
}

/// Handles one admitted TCP or TLS connection; returns the close label.
async fn serve_conn(
    ctx: &Arc<Ctx>,
    state: &Arc<ListenerState>,
    adm: &Admitted,
    stream: Socket,
) -> &'static str {
    let mut stream = stream;
    let client = match http_client(ctx, adm, &mut stream).await {
        Ok(c) => c,
        Err(label) => return label,
    };
    let accepted = if adm.guard.conn.key.protocol == L4Protocol::Tls {
        match accept_tls(ctx, state, adm, stream).await {
            Ok(a) => a,
            Err(label) => return label,
        }
    } else {
        Accepted {
            client: Client::Plain(stream, Vec::new()),
            listener: adm.listener,
            mode: adm.mode,
            sni: None,
            sans: Vec::new(),
            peer: None,
            peer_cert: None,
            client_expires: None,
            ja4: None,
            _tls_budget: None,
        }
    };
    let conn = &adm.guard.conn;
    let client_expires = accepted.client_expires;
    let serve = async {
        let protocol = ctx
            .store
            .load()
            .and_then(|s| s.listener(accepted.listener).map(|l| l.ir.protocol));
        match protocol {
            Some(L4Protocol::Http | L4Protocol::Https) => {
                serve_http(ctx, accepted, adm, client).await
            }
            Some(_) => forward_accepted(ctx, accepted, conn).await,
            None => "no_route",
        }
    };
    tokio::select! {
        label = serve => label,
        never = close_at_expiry(ctx, conn, client_expires) => match never {},
    }
}

/// The address of the client of an HTTP connection: the peer, or the one a trusted proxy in
/// front gives in its PROXY header. The header comes before TLS and before the listener is
/// known, so the first HTTP or HTTPS listener of the socket decides.
async fn http_client(
    ctx: &Ctx,
    adm: &Admitted,
    stream: &mut Socket,
) -> Result<SocketAddr, &'static str> {
    let conn = &adm.guard.conn;
    let peer = stream.peer_addr().map_err(|_| "client")?;
    let proxied = ctx.store.load().and_then(|snap| {
        let http = conn.key.listeners(&snap).find_map(|l| l.ir.http.clone())?;
        http.client_address.proxy_protocol.then_some(http)
    });
    let Some(http) = proxied else {
        return Ok(peer);
    };
    let trusted = &http.client_address.trusted_proxies;
    if !is_trusted(trusted, peer.ip()) {
        refuse(ctx, &adm.name, conn.source, Refusal::Denied);
        return Err("denied");
    }
    let within = Duration::from_millis(u64::from(http.timeouts.request_header_ms));
    let client = read_proxy_header(stream, peer, trusted, within)
        .await
        .map_err(|_| "proxy_header")?;
    conn.touch();
    let snap = ctx.store.load().ok_or("no_route")?;
    let ip = client.ip().to_canonical();
    if let Some(why) = refused_on(ctx, &snap, conn.key, ip) {
        ctx.refuse_source("tcp", &adm.name, ip, why);
        return Err("denied");
    }
    log_sources(ctx, &snap, conn.key, ip);
    conn.set_proxied(ip);
    Ok(client)
}

/// Whether a cleartext connection starts with the HTTP/2 preface; no HTTP/1.1 method starts
/// with `PRI`. `None` when the client sends nothing usable in time.
async fn starts_http2(stream: &Socket, within: Duration) -> Option<bool> {
    let mut start = [0_u8; 3];
    let read = async {
        loop {
            let n = stream.peek(&mut start).await.ok().filter(|n| *n > 0)?;
            if start[..n] != b"PRI"[..n] {
                return Some(false);
            }
            if n == start.len() {
                return Some(true);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(within, read).await.ok().flatten()
}

/// Serves an accepted HTTP or HTTPS connection with the HTTP core until it closes.
async fn serve_http(
    ctx: &Arc<Ctx>,
    a: Accepted,
    adm: &Admitted,
    client: SocketAddr,
) -> &'static str {
    let conn = &adm.guard.conn;
    let tls_budget = a._tls_budget;
    let Some(proxy) = ctx.http.proxy() else {
        return "no_route";
    };
    let (listener, protocol) = match &a.client {
        Client::Plain(stream, _) => {
            let head = ctx
                .store
                .load()
                .and_then(|s| {
                    let http = s.listener(a.listener)?.ir.http.as_ref()?;
                    Some(http.timeouts.request_header_ms)
                })
                .unwrap_or(1);
            let within = Duration::from_millis(u64::from(head));
            let protocol = tokio::select! {
                http2 = starts_http2(stream, within) => match http2 {
                    Some(true) => Protocol::Http2,
                    Some(false) => Protocol::Http1,
                    None => return "idle",
                },
                () = conn.drain.cancelled() => return "drain",
            };
            (ctx.http.on_port(conn.key.port), protocol)
        }
        Client::Tls(tls) => {
            let protocol = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                Protocol::Http2
            } else {
                Protocol::Http1
            };
            (ctx.http.on_listener(a.listener), protocol)
        }
    };
    let Some(listener) = listener else {
        return "no_route";
    };
    let needed = listener.connection_reserve(protocol == Protocol::Http2);
    let extra = needed.saturating_sub(adm.reservation.bytes());
    let tls = tls_budget.as_ref().map_or(0, Reservation::bytes);
    let Some(_share) = proxy.count_connection(&listener, client.ip(), needed + tls) else {
        refuse(ctx, &conn.listener_name(), conn.source, Refusal::Admission);
        return "admission";
    };
    let Some(_reservation) =
        reserve_making_room(ctx, conn.key, &mut adm.claim.clone(), extra).await
    else {
        refuse(ctx, &conn.listener_name(), conn.source, Refusal::Admission);
        return "admission";
    };
    if !hold_peer_for_recheck(&ctx.store, &ctx.audit, conn, a.peer) {
        return "client_cert";
    }
    let name = conn.listener_name();
    let bytes = |direction| {
        ctx.metrics
            .bytes
            .get_or_create(&l2("listener", name.clone(), "direction", direction))
            .clone()
    };
    let (up, down) = (bytes("up"), bytes("down"));
    // A client may reuse the connection for another host of the certificate (RFC 9110 §7.4);
    // one that belongs to another listener has to come on a connection of its own.
    let tls_scope = matches!(a.client, Client::Tls(_)).then(|| {
        let (ctx, port, own) = (Arc::clone(ctx), conn.key.port, a.listener);
        TlsScope::new(move |host: &str| {
            ctx.store.load().is_some_and(|s| {
                s.tls_listener_for(port, Some(host))
                    .is_some_and(|l| l.ir.id == own)
            })
        })
    });
    let info = ConnectionInfo {
        peer: client,
        local_port: conn.key.port,
        tls: matches!(a.client, Client::Tls(_)),
        tls_scope,
        tls_fingerprint: a.ja4.map(|j| j.as_str().into()),
    };
    let drain = conn.drain.clone();
    let summary = match a.client {
        Client::Plain(s, _) => {
            let io = Watched::new(s, conn, up, down);
            proxy.serve(io, info, protocol, listener, drain).await
        }
        Client::Tls(t) => {
            let io = Watched::new(*t, conn, up, down);
            proxy.serve(io, info, protocol, listener, drain).await
        }
    };
    match summary.reject {
        Some(_) => "http_rejected",
        None if conn.drain.is_cancelled() => "drain",
        None => "closed",
    }
}

pub(crate) fn unix_now() -> i64 {
    i64::try_from(crate::audit::now_ms() / 1000).unwrap_or(i64::MAX)
}

pub(crate) fn client_cert_expired(ctx: &Ctx, conn: &ConnInfo, mode: &'static str) {
    ctx.audit.emit(AuditEvent {
        kind: CLIENT_CERT_EXPIRED,
        listener: conn.listener_name(),
        route: conn.route().map(|r| r.0),
        source: Some(conn.source),
        mode: Some(mode),
        enforced: Some(true),
        ..AuditEvent::default()
    });
}

/// Asks the connection to close once its client certificate has expired (close reason
/// `client_cert_expired`, amendment A40-P), unless the listener asks for no client certificate
/// any more. Never returns: the connection ends through its drain.
pub(crate) async fn close_at_expiry(
    ctx: &Ctx,
    conn: &ConnInfo,
    expires: Option<i64>,
) -> Infallible {
    if let Some(last) = expires {
        let until_ms = u64::try_from(last.saturating_add(1).saturating_mul(1000)).unwrap_or(0);
        loop {
            clock_reaches(until_ms).await;
            let snap = ctx.store.load();
            let asks = snap
                .as_ref()
                .and_then(|s| s.listener(conn.listener_id()))
                .and_then(|l| l.ir.tls.as_ref())
                .is_none_or(|t| t.client_auth != ClientAuth::None);
            if asks {
                break;
            }
            drop(snap);
            tokio::time::sleep(CLOCK_STEP).await;
        }
        if conn.close_soon(CLIENT_CERT_EXPIRED) {
            client_cert_expired(ctx, conn, "close");
        }
    }
    std::future::pending().await
}

/// The TLS part of a connection (GW-14): handshake slots, the first byte, then either the
/// Passthrough peek or the Terminate handshake. On a port shared by several TLS listeners the
/// ClientHello is always peeked first and its SNI selects the listener (amendment A2).
async fn accept_tls(
    ctx: &Arc<Ctx>,
    state: &Arc<ListenerState>,
    adm: &Admitted,
    mut stream: Socket,
) -> Result<Accepted, &'static str> {
    let conn = &adm.guard.conn;
    let (tls_settings, first_listener) = {
        let snap = ctx.store.load().ok_or("no_route")?;
        let l = snap.listener(adm.listener).ok_or("no_route")?;
        (snap.settings.tls.clone(), TlsListener::of(l))
    };
    let handshake = |r: HandshakeResult| {
        ctx.metrics
            .handshakes
            .get_or_create(&l2("listener", adm.name.clone(), "result", r.as_str()))
            .inc();
    };
    let sk = source_key(conn.source);
    let take = || {
        state.take_handshake(
            tls_settings.max_handshakes,
            tls_settings.max_handshakes_per_source,
            sk,
        )
    };
    let mut hs = take();
    let made_room = match &hs {
        Ok(_) => false,
        Err(SlotsFull::Source) => state.evict_oldest_silent_of(sk, conn.id),
        Err(SlotsFull::All) => state.evict_oldest_silent_except(conn.id),
    };
    if made_room {
        let until = tokio::time::Instant::now() + Duration::from_millis(100);
        while hs.is_err() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
            hs = take();
        }
    }
    let Ok(_hs) = hs else {
        handshake(HandshakeResult::Limited);
        return Err("tls");
    };
    let first = Duration::from_millis(u64::from(tls_settings.first_byte_ms));
    if let Err(r) = first_byte(&stream, first).await {
        handshake(r);
        return Err("tls");
    }
    conn.mark_spoke();
    conn.touch();
    let (listener, prefix, peeked_sni) =
        if adm.shared || first_listener.tls_mode == Some(TlsMode::Passthrough) {
            let (prefix, sni) = match read_client_hello(&mut stream, first).await {
                Ok(p) => p,
                Err(r) => {
                    handshake(r);
                    return Err("tls");
                }
            };
            let listener = if adm.shared {
                let snap = ctx.store.load().ok_or("no_route")?;
                let Some(l) = snap.tls_listener_for(conn.key.port, sni.as_deref()) else {
                    handshake(HandshakeResult::Ok);
                    return Err("sni");
                };
                let ip = conn.client_ip();
                if let Some(why) = ctx.refusal(&l.ir.limits, ip) {
                    ctx.refuse_source(transport(conn.key.protocol), &l.ir.name, ip, why);
                    return Err("denied");
                }
                ctx.log_source(&l.ir.limits, &l.ir.name, ip);
                conn.set_listener(l.ir.id, &l.ir.name);
                override_audit(ctx, &l.ir.name, l.ir.current_mode(), conn.source);
                TlsListener::of(l)
            } else {
                first_listener
            };
            (listener, prefix, Some(sni))
        } else {
            (first_listener, Vec::new(), None)
        };
    let accepted = |client, sni, sans, peer, peer_cert, client_expires, tls_budget| Accepted {
        client,
        listener: listener.id,
        mode: listener.mode,
        sni,
        sans,
        peer,
        peer_cert,
        client_expires,
        ja4: None,
        _tls_budget: tls_budget,
    };
    if listener.tls_mode == Some(TlsMode::Passthrough) {
        handshake(HandshakeResult::Ok);
        let Some(Some(sni)) = peeked_sni else {
            return Err("sni");
        };
        return Ok(accepted(
            Client::Plain(stream, prefix),
            Some(sni),
            Vec::new(),
            None,
            None,
            None,
            None,
        ));
    }
    let Some(config) = listener.config.clone() else {
        return Err("tls");
    };
    let asks_client = listener
        .client_auth
        .as_ref()
        .is_some_and(|c| c.client_auth != ClientAuth::None);
    let handshake_reserve = if asks_client {
        TLS_CONN_RESERVE + CLIENT_AUTH_HANDSHAKE_RESERVE
    } else {
        TLS_CONN_RESERVE
    };
    let Some(mut tls_budget) =
        reserve_making_room(ctx, conn.key, &mut adm.claim.clone(), handshake_reserve).await
    else {
        ctx.metrics
            .admission_refused
            .get_or_create(&l1("listener", conn.listener_name()))
            .inc();
        return Err("admission");
    };
    let timeout = Duration::from_millis(u64::from(tls_settings.handshake_ms));
    let stream = Prefixed::new(prefix, stream).recording();
    let mut tls = match terminate(stream, config, timeout).await {
        Ok(t) => t,
        Err(r) => {
            handshake(r);
            return Err("tls");
        }
    };
    let ja4 = crate::ja4::of_records(&tls.get_mut().0.take_seen());
    let session = tls.get_ref().1;
    let chain = session.peer_certificates().unwrap_or_default();
    let client_expires = match chain.first().map(|leaf| crate::certid::not_after(leaf)) {
        None => None,
        Some(Some(t)) if unix_now() <= t => Some(t),
        Some(_) => {
            handshake(HandshakeResult::Expired);
            client_cert_expired(ctx, conn, "refuse");
            return Err(CLIENT_CERT_EXPIRED);
        }
    };
    let Some(names) = chain
        .first()
        .map_or(Some(0), |leaf| crate::certid::names_kept(leaf))
    else {
        handshake(HandshakeResult::CertNamesTooMany);
        return Err("client_cert");
    };
    if session.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
        && let Some(snap) = ctx.store.load()
        && let Some(l) = snap.listener(listener.id)
        && !crate::mqtt::chain_still_verifies(chain, l)
    {
        handshake(HandshakeResult::BadClientCert);
        return Err("client_cert");
    }
    if !client_san_allowed(&tls, &listener.client_sans) {
        handshake(HandshakeResult::SanMismatch);
        return Err("client_san");
    }
    handshake(HandshakeResult::Ok);
    let sni = session.server_name().map(str::to_owned);
    let sans = peer_sans(&tls);
    tls_budget.shrink_to(TLS_CONN_RESERVE + client_chain_reserve(chain, names));
    let peer_cert = chain.first().map(|leaf| crate::certid::peer_cert(leaf));
    let peer = listener
        .client_auth
        .clone()
        .map(|verified| crate::mqtt::PeerTls {
            chain: chain.to_vec(),
            verified,
        });
    Ok(Accepted {
        ja4,
        ..accepted(
            Client::Tls(Box::new(tls)),
            sni,
            sans,
            peer,
            peer_cert,
            client_expires,
            Some(tls_budget),
        )
    })
}

/// Routes an accepted connection and forwards it: raw, or through the MQTT host when the
/// route inspects MQTT and the listener is not under a `passthrough` override. A raw
/// connection dials its backend now; an MQTT connection dials once its CONNECT has been
/// accepted, and its client gets CONNACK Server unavailable when no upstream connection can be
/// made (amendment A14). A raw connection on a route that inspects MQTT (a `passthrough`
/// override) is marked so that the end of the override drains it.
async fn forward_accepted(ctx: &Arc<Ctx>, a: Accepted, conn: &Arc<ConnInfo>) -> &'static str {
    let transport_at = std::time::Instant::now();
    let _tls_budget = a._tls_budget;
    let Some(snap) = ctx.store.load() else {
        return "no_route";
    };
    let still_here = snap
        .listener(a.listener)
        .is_some_and(|l| BindKey::of(&l.ir) == conn.key);
    if !still_here {
        return "no_route";
    }
    let Some(route) = snap.route_for(a.listener, a.sni.as_deref()) else {
        return if conn.key.protocol == L4Protocol::Tls {
            "sni"
        } else {
            "no_route"
        };
    };
    let name = conn.listener_name();
    let upstream_settings = snap.settings.upstream.clone();
    let socket_buffer = snap.listener(a.listener).map_or_else(
        || snap.settings.budget.socket_buffer(),
        |l| l.ir.limits.socket_buffer(&snap.settings.budget),
    );
    let settings = fwd_settings(&snap, a.listener);
    let inspected = route.ir.protocol.is_some();
    let mqtt = match &route.ir.protocol {
        Some(fastwaf_gw_model::ir::ProtocolIr::Mqtt { limits, .. })
            if a.mode != ListenerMode::Passthrough =>
        {
            Some(crate::mqtt::limits(limits))
        }
        _ => None,
    };
    let route_id = route.ir.id;
    let up_bytes = ctx
        .metrics
        .bytes
        .get_or_create(&l2("listener", name.clone(), "direction", "up"))
        .clone();
    let down_bytes = ctx
        .metrics
        .bytes
        .get_or_create(&l2("listener", name.clone(), "direction", "down"))
        .clone();
    if let Some(limits) = mqtt {
        ctx.audit.connection(
            transport(conn.key.protocol),
            &name,
            conn.source,
            Some(&route.ir),
            None,
        );
        drop(snap);
        conn.set_route(route_id, None);
        let judge = crate::mqtt::SnapshotJudge {
            store: Arc::clone(&ctx.store),
            listener: a.listener,
            listener_name: name,
            route: route_id,
            source: conn.source,
            tls_peer_sans: a.sans,
            audit: ctx.audit.clone(),
            epoch: ctx.epoch,
            peer: a.peer,
            peer_cert: a.peer_cert,
        };
        let session = fastwaf_mqtt::Session::new(limits, transport_at);
        let counters = crate::mqtt::Counters {
            up: &up_bytes,
            down: &down_bytes,
        };
        let listener = a.listener;
        let dial = || async move {
            let snap = ctx.store.load().ok_or("no_route")?;
            let route = snap
                .route(route_id)
                .filter(|r| r.ir.listeners.contains(&listener))
                .ok_or("no_route")?;
            let up = snap.settings.upstream.clone();
            let buffer = snap.listener(listener).map_or_else(
                || snap.settings.budget.socket_buffer(),
                |l| l.ir.limits.socket_buffer(&snap.settings.budget),
            );
            let mut rng = crate::drain::SplitMix::new(ctx.rng().next_u64());
            let (stream, service) = dial(route, &up, buffer, conn, &ctx.budget, &mut rng)
                .await
                .map_err(|e| e.label())?;
            conn.set_route(route_id, Some(service));
            Ok::<_, &'static str>(stream)
        };
        return match a.client {
            Client::Plain(s, _) => {
                crate::mqtt::serve(
                    s,
                    dial,
                    session,
                    judge,
                    conn,
                    &ctx.budget,
                    settings,
                    counters,
                )
                .await
            }
            Client::Tls(t) => {
                crate::mqtt::serve(
                    *t,
                    dial,
                    session,
                    judge,
                    conn,
                    &ctx.budget,
                    settings,
                    counters,
                )
                .await
            }
        };
    }
    let dialed = {
        let mut rng = crate::drain::SplitMix::new(ctx.rng().next_u64());
        dial(
            route,
            &upstream_settings,
            socket_buffer,
            conn,
            &ctx.budget,
            &mut rng,
        )
        .await
    };
    if dialed.is_ok() {
        ctx.audit.connection(
            transport(conn.key.protocol),
            &name,
            conn.source,
            Some(&route.ir),
            None,
        );
    }
    drop(snap);
    let (mut upstream, service) = match dialed {
        Ok(dialed) => dialed,
        Err(e) => return e.label(),
    };
    conn.set_route(route_id, Some(service));
    if inspected {
        conn.set_raw_on_parsed();
    }
    if !hold_peer_for_recheck(&ctx.store, &ctx.audit, conn, a.peer) {
        return "client_cert";
    }
    let end = match a.client {
        Client::Plain(s, prefix) => {
            if !prefix.is_empty() {
                conn.add_buffered(prefix.len() as u64);
                if let Err(e) = crate::forward::write_all_stall(
                    &mut upstream,
                    &prefix,
                    settings.write_stall,
                    conn,
                )
                .await
                {
                    return e.label();
                }
            }
            drop(prefix);
            forward(
                s,
                upstream,
                conn,
                &ctx.budget,
                settings,
                &up_bytes,
                &down_bytes,
            )
            .await
        }
        Client::Tls(t) => {
            forward(
                *t,
                upstream,
                conn,
                &ctx.budget,
                settings,
                &up_bytes,
                &down_bytes,
            )
            .await
        }
    };
    end.label()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_retries_back_off_from_one_second_to_a_minute() {
        let delays: Vec<u64> = (0..9).map(|a| bind_retry_delay(a).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(bind_retry_delay(31), BIND_RETRY_MAX);
        assert_eq!(bind_retry_delay(u32::MAX), BIND_RETRY_MAX);
    }

    #[test]
    fn a_source_has_a_few_turns_to_wait_for_memory() {
        let proxy = crate::Proxy::new(crate::ProxyOptions::default());
        let ip = |n: u8| IpAddr::from([198, 51, 100, n]);
        let own: Vec<_> = (0..ROOM_WAITERS_PER_SOURCE)
            .map(|_| wait_turn(&proxy.ctx, ip(1)).unwrap())
            .collect();
        assert!(wait_turn(&proxy.ctx, ip(1)).is_none());
        let others: Vec<_> = (2..)
            .flat_map(|n| std::iter::repeat_n(ip(n), ROOM_WAITERS_PER_SOURCE))
            .map_while(|ip| wait_turn(&proxy.ctx, ip))
            .collect();
        assert_eq!(own.len() + others.len(), ROOM_WAITERS);
        drop(own);
        assert!(wait_turn(&proxy.ctx, ip(1)).is_some());
    }
}
