//! UDP listeners (GW-26).
//!
//! A session is keyed by the client address on the listener socket (the 5-tuple, since the
//! local address and protocol are fixed). A new session passes CIDR deny/allow, the per-source
//! rate, `maxSessionsPerSource` per source (IPv6 per /64), the listener's session caps and the
//! pod budget; it then gets its own connected upstream socket. Datagrams above `maxDatagram`
//! are dropped. Replies leave from the listener socket.
//!
//! A session is confirmed after a two-way exchange: a client datagram that arrives after the
//! backend's first reply. Until then it is unconfirmed: at most `maxUnconfirmedSessions` of
//! those exist per listener.
//!
//! When `maxUnconfirmedSessions` is reached, an unconfirmed session makes room for a new one
//! (closed with `evicted`). When `maxSessions` is reached, or the pod memory budget is spent, an
//! unconfirmed session does, and when there is none, a confirmed one without a datagram in either
//! direction for [`min_idle`] (`evicted_idle`); [`crate::evict`] has the exact order. Without
//! such a session the new one is refused (`listener_full`, `admission`). While there are more
//! sessions than a lowered `maxSessions`, no confirmed one is closed. A session only makes room
//! for sessions of its own listener: a datagram's source address can be forged, so it closes no
//! TCP connection, and displacements are not counted against it.
//!
//! Anti-amplification: an unconfirmed session sends its client at most
//! 3 × the bytes received from it (`replyRatio` when lower); a confirmed one at most
//! `replyRatio × bytes received + replyAllowance`.
//!
//! Memory: a session holds no receive buffer of its own. Its reply task waits for the upstream
//! socket to be readable and receives into a buffer of the worker thread (one 64 KiB buffer per
//! thread, not per session), so the per-session heap is the session record, the task and the
//! socket registration, at most [`UDP_SESSION_HEAP`]. [`UDP_SESSION_RESERVE`] covers that and
//! the kernel's own record of the socket. Datagrams the kernel queues on the upstream socket
//! are bounded by its `SO_RCVBUF`, set to `budget.socketBufferBytes` like the TCP sockets.
//!
//! An error the upstream socket reports (an ICMP error such as port unreachable while a backend
//! restarts), on a receive or on the next send, is counted and the session keeps going; a send
//! that reported such an error is tried once more, so the client's datagram is not lost. After
//! [`REPLY_ERROR_RETRIES`] errors without a reply in between, or on any other error, the
//! session ends and the client's next datagram opens a new one.
//!
//! Idle sessions (`idleMs`), sessions whose route is gone from the current snapshot and
//! sessions whose source new CIDR lists or source rules refuse are removed by a sweep,
//! which runs every 250 ms and right after a new snapshot is seen. Sessions do not survive a
//! pod restart.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fastwaf_gw_model::ir::{NsNameIr, UdpDefaultsIr};
use fastwaf_gw_model::{GatewaySnapshot, ListenerId, RouteId};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::Ctx;
use crate::audit::AuditEvent;
use crate::budget::Reservation;
use crate::conn::{BindKey, EVICTED_IDLE, ListenerState, listener_for_key, source_key};
use crate::evict::{MinIdle, Now, Room};
use crate::metrics::{Metrics, l1, l2, l3};

/// Heap held per session: the session record, its reply task, the upstream socket's
/// registration with the runtime and its share of the listener's tables (measured by
/// `tests/udp_memory.rs`).
pub const UDP_SESSION_HEAP: u64 = 4 * 1024;
/// Budget reserved per UDP session: [`UDP_SESSION_HEAP`] plus 4 KiB for the kernel's socket
/// record.
pub const UDP_SESSION_RESERVE: u64 = UDP_SESSION_HEAP + 4 * 1024;
/// Longest time without a datagram that keeps a confirmed session from being closed for a new
/// one.
pub const EVICT_IDLE_MS: u64 = 30_000;
/// The same after a lasting shortage of room.
pub const EVICT_IDLE_FLOOR_MS: u64 = 2_000;
/// Reply bytes per received byte before a session is confirmed.
pub const UNCONFIRMED_REPLY_RATIO: u64 = 3;
/// Upstream errors without a reply in between that a session survives.
pub const REPLY_ERROR_RETRIES: u32 = 16;
/// Largest datagram the proxy can receive.
const RECV_BUF: usize = 65_536;

thread_local! {
    static REPLY_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0_u8; RECV_BUF]);
}

/// One open session in [`crate::conn::ConnTable`]'s count.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(n: &Arc<AtomicUsize>) -> Self {
        n.fetch_add(1, Ordering::AcqRel);
        Counted(Arc::clone(n))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Session {
    upstream: Arc<UdpSocket>,
    source: IpAddr,
    route: RouteId,
    service: (NsNameIr, u16),
    seq: u64,
    opened: u64,
    rx: AtomicU64,
    tx: AtomicU64,
    last: AtomicU64,
    replied: AtomicBool,
    confirmed: AtomicBool,
    failed: AtomicBool,
    errors: AtomicU32,
    task: JoinHandle<()>,
    _reservation: Reservation,
    _counted: Counted,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    /// Counts an upstream error; `true` while the session survives it. A non-transient error,
    /// or more than [`REPLY_ERROR_RETRIES`] errors without a reply, ends the session.
    fn upstream_error(&self, kind: std::io::ErrorKind, metrics: &Metrics, listener: &str) -> bool {
        let n = self.errors.fetch_add(1, Ordering::AcqRel) + 1;
        let alive = transient(kind) && n <= REPLY_ERROR_RETRIES;
        metrics
            .udp_reply_errors
            .get_or_create(&l2(
                "listener",
                listener,
                "result",
                if alive { "retried" } else { "closed" },
            ))
            .inc();
        if !alive {
            self.failed.store(true, Ordering::Release);
        }
        alive
    }
}

fn ms_since(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn route_still_valid(snap: &GatewaySnapshot, listener: ListenerId, s: &Session) -> bool {
    snap.route(s.route).is_some_and(|r| {
        r.ir.listeners.contains(&listener)
            && r.backends
                .iter()
                .any(|(e, w)| *w > 0 && e.service == s.service.0 && e.port == s.service.1)
    })
}

/// The bytes a session may have sent its client after receiving `rx` bytes from it.
pub fn reply_allowed(confirmed: bool, rx: u64, ratio: u64, allowance: u64) -> u64 {
    if confirmed {
        ratio.saturating_mul(rx).saturating_add(allowance)
    } else {
        ratio.min(UNCONFIRMED_REPLY_RATIO).saturating_mul(rx)
    }
}

/// How long a confirmed session must have been without a datagram before it may be closed for a
/// new one: [`EVICT_IDLE_MS`], or half of `idleMs` when that is shorter; lowered towards
/// [`EVICT_IDLE_FLOOR_MS`] while there is no room.
pub fn min_idle(udp: &UdpDefaultsIr) -> MinIdle {
    MinIdle::new(
        (u64::from(udp.idle_ms) / 2).clamp(1, EVICT_IDLE_MS),
        EVICT_IDLE_FLOOR_MS,
    )
}

/// The sessions of one listener.
struct Table {
    sessions: HashMap<SocketAddr, Arc<Session>>,
    room: Room<SocketAddr>,
    next: u64,
}

impl Table {
    fn new() -> Self {
        Table {
            sessions: HashMap::new(),
            room: Room::default(),
            next: 0,
        }
    }

    fn remove(&mut self, addr: &SocketAddr) -> Option<Arc<Session>> {
        let s = self.sessions.remove(addr)?;
        self.room.index.remove(s.seq);
        Some(s)
    }

    fn confirm(&mut self, s: &Session) {
        if !s.confirmed.swap(true, Ordering::AcqRel) {
            self.room
                .index
                .settle(s.seq, s.last.load(Ordering::Relaxed));
        }
    }

    fn insert(&mut self, from: SocketAddr, s: Arc<Session>) {
        self.room.index.insert(s.seq, source_key(s.source), from);
        self.sessions.insert(from, s);
    }

    /// Closes one session so that a new one of `source` fits; `false` when none may go. Without
    /// `min_idle`, only an unconfirmed session may.
    fn make_room(
        &mut self,
        source: IpAddr,
        now: u64,
        min_idle: Option<MinIdle>,
        ctx: &Ctx,
        name: &str,
    ) -> bool {
        let sessions = &self.sessions;
        let state = |addr: &SocketAddr| match sessions.get(addr) {
            None => Now::Gone,
            Some(s) if !s.confirmed.load(Ordering::Acquire) => Now::Fresh(s.opened),
            Some(s) => Now::LastTraffic(s.last.load(Ordering::Relaxed)),
        };
        let Some(victim) = self.room.choose(source, 0, now, min_idle, state) else {
            return false;
        };
        let Some(session) = self.sessions.remove(&victim.value) else {
            return false;
        };
        if victim.fresh {
            ctx.metrics.close(name, "evicted");
        } else {
            ctx.metrics.close(name, EVICTED_IDLE);
            ctx.audit
                .evicted(name, Some(session.route), session.source, EVICTED_IDLE);
        }
        true
    }

    fn sweep(
        &mut self,
        now: u64,
        why: impl Fn(u64, &Session) -> Option<&'static str>,
    ) -> Vec<&'static str> {
        let gone: Vec<(SocketAddr, &'static str)> = self
            .sessions
            .iter()
            .filter_map(|(a, s)| why(now, s).map(|r| (*a, r)))
            .collect();
        gone.into_iter()
            .filter_map(|(a, r)| self.remove(&a).map(|_| r))
            .collect()
    }

    fn gauges(&self, ctx: &Ctx, name: &str) {
        ctx.metrics
            .udp_sessions
            .get_or_create(&l1("listener", name))
            .set(self.sessions.len() as i64);
        ctx.metrics
            .udp_unconfirmed
            .get_or_create(&l1("listener", name))
            .set(self.room.index.fresh_len() as i64);
    }
}

fn udp_settings(snap: &GatewaySnapshot, lid: ListenerId) -> &UdpDefaultsIr {
    snap.listener(lid)
        .and_then(|l| l.ir.limits.udp.as_ref())
        .unwrap_or(&snap.settings.udp)
}

fn sweep(
    table: &mut Table,
    snap: &GatewaySnapshot,
    lid: ListenerId,
    now: u64,
    ctx: &Ctx,
    changed: bool,
) -> String {
    let idle = u64::from(udp_settings(snap, lid).idle_ms);
    let listener = snap.listener(lid);
    let name = listener.map(|l| l.ir.name.clone()).unwrap_or_default();
    let closed = table.sweep(now, |now, s| {
        if s.failed.load(Ordering::Acquire) {
            Some("upstream_error")
        } else if changed && listener.is_some_and(|l| ctx.refusal(&l.ir.limits, s.source).is_some())
        {
            Some("denied")
        } else if now.saturating_sub(s.last.load(Ordering::Relaxed)) >= idle {
            Some("idle")
        } else if !route_still_valid(snap, lid, s) {
            Some("no_route")
        } else {
            None
        }
    });
    for reason in closed {
        ctx.metrics.close(&name, reason);
    }
    table.gauges(ctx, &name);
    name
}

fn upstream_socket(addr: SocketAddr, rcvbuf: u32) -> std::io::Result<UdpSocket> {
    let (domain, bind): (socket2::Domain, SocketAddr) = if addr.is_ipv4() {
        (socket2::Domain::IPV4, (Ipv4Addr::UNSPECIFIED, 0).into())
    } else {
        (socket2::Domain::IPV6, (Ipv6Addr::UNSPECIFIED, 0).into())
    };
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = s.set_recv_buffer_size(usize::try_from(rcvbuf).unwrap_or(usize::MAX));
    s.set_nonblocking(true)?;
    s.bind(&bind.into())?;
    s.connect(&addr.into())?;
    UdpSocket::from_std(s.into())
}

fn transient(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind as K;
    matches!(
        kind,
        K::ConnectionRefused | K::ConnectionReset | K::HostUnreachable | K::NetworkUnreachable
    )
}

enum Received {
    Reply(&'static str),
    Again,
    Error(std::io::ErrorKind),
}

#[allow(clippy::too_many_arguments)]
fn reply_task(
    weak: std::sync::Weak<Session>,
    up: Arc<UdpSocket>,
    sock: Arc<UdpSocket>,
    from: SocketAddr,
    ratio: u64,
    allowance: u64,
    epoch: Instant,
    ctx: &Arc<Ctx>,
    lname: String,
) -> JoinHandle<()> {
    let metrics = Arc::clone(&ctx.metrics);
    tokio::spawn(async move {
        loop {
            let ready = up.readable().await;
            let Some(s) = weak.upgrade() else { return };
            if ready.is_err() {
                s.failed.store(true, Ordering::Release);
                return;
            }
            let received = REPLY_BUF.with_borrow_mut(|buf| match up.try_recv(buf) {
                Ok(m) => {
                    s.replied.store(true, Ordering::Release);
                    s.errors.store(0, Ordering::Release);
                    let allowed = reply_allowed(
                        s.confirmed.load(Ordering::Acquire),
                        s.rx.load(Ordering::Acquire),
                        ratio,
                        allowance,
                    );
                    let sent = s.tx.load(Ordering::Acquire);
                    Received::Reply(if sent.saturating_add(m as u64) > allowed {
                        "amplification"
                    } else {
                        match sock.try_send_to(&buf[..m], from) {
                            Ok(_) => {
                                s.tx.fetch_add(m as u64, Ordering::AcqRel);
                                s.last.store(ms_since(epoch), Ordering::Relaxed);
                                "ok"
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => "dropped",
                            Err(_) => "error",
                        }
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Received::Again,
                Err(e) => Received::Error(e.kind()),
            });
            match received {
                Received::Again => {}
                Received::Reply(result) => {
                    metrics
                        .udp_datagrams
                        .get_or_create(&l3(
                            "listener",
                            lname.as_str(),
                            "direction",
                            "out",
                            "result",
                            result,
                        ))
                        .inc();
                }
                Received::Error(kind) => {
                    if !s.upstream_error(kind, &metrics, lname.as_str()) {
                        return;
                    }
                }
            }
        }
    })
}

/// Serves one UDP listener until `stop`.
pub async fn serve(
    sock: Arc<UdpSocket>,
    key: BindKey,
    state: Arc<ListenerState>,
    ctx: Arc<Ctx>,
    stop: CancellationToken,
) {
    let epoch = Instant::now();
    let mut table = Table::new();
    let mut buf = vec![0_u8; RECV_BUF];
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut gauge_name = String::new();
    let mut seen = u64::MAX;
    loop {
        let received = tokio::select! {
            () = stop.cancelled() => break,
            _ = tick.tick() => {
                // Read before the snapshot: a change in between is then swept again.
                let generation = ctx.store.generation();
                let Some(snap) = ctx.store.load() else { continue };
                let Some(lid) = listener_for_key(&snap, key) else { continue };
                let changed = generation != seen;
                seen = generation;
                gauge_name = sweep(&mut table, &snap, lid, ms_since(epoch), &ctx, changed);
                continue;
            }
            r = sock.recv_from(&mut buf) => r,
        };
        let Ok((n, from)) = received else { continue };
        let generation = ctx.store.generation();
        let Some(snap) = ctx.store.load() else {
            continue;
        };
        let Some(lid) = listener_for_key(&snap, key) else {
            continue;
        };
        let Some(listener) = snap.listener(lid) else {
            continue;
        };
        if generation != seen {
            seen = generation;
            gauge_name = sweep(&mut table, &snap, lid, ms_since(epoch), &ctx, true);
        }
        let name = listener.ir.name.as_str();
        let udp = udp_settings(&snap, lid);
        let count = |result: &str| {
            ctx.metrics
                .udp_datagrams
                .get_or_create(&l3("listener", name, "direction", "in", "result", result))
                .inc();
        };
        if n > usize::try_from(udp.max_datagram).unwrap_or(usize::MAX) {
            count("oversize");
            continue;
        }
        let existing = match table.sessions.get(&from) {
            Some(s) if s.failed.load(Ordering::Acquire) => {
                table.remove(&from);
                ctx.metrics.close(name, "upstream_error");
                None
            }
            Some(s) => Some(Arc::clone(s)),
            None => None,
        };
        let session = if let Some(s) = existing {
            if !s.confirmed.load(Ordering::Acquire) && s.replied.load(Ordering::Acquire) {
                table.confirm(&s);
                table.gauges(&ctx, name);
            }
            s
        } else {
            let ip = from.ip();
            let sk = source_key(ip);
            let limits = &listener.ir.limits;
            let max = usize::try_from(udp.max_sessions).unwrap_or(usize::MAX);
            let source_cap = usize::try_from(udp.max_sessions_per_source).unwrap_or(usize::MAX);
            let unconfirmed_cap = usize::try_from(udp.unconfirmed_cap()).unwrap_or(usize::MAX);
            if let Some(why) = ctx.refusal(limits, ip) {
                ctx.refuse_source("udp", name, ip, why);
                count("denied");
                continue;
            }
            let refused = if !state.rate_allows(limits.conn_rate_per_source.as_ref(), sk) {
                Some("limited")
            } else if table.room.index.held_by(sk) >= source_cap {
                Some("source_full")
            } else {
                None
            };
            let refuse = |r: &str| {
                ctx.metrics.connection(name, r);
                count(r);
                ctx.audit.refused(name, ip, r);
                ctx.audit.connection("udp", name, ip, None, Some(r));
            };
            if let Some(r) = refused {
                refuse(r);
                continue;
            }
            let Some(route) = snap.route_for(lid, None) else {
                ctx.metrics.connection(name, "no_route");
                ctx.audit
                    .connection("udp", name, ip, None, Some("no_route"));
                count("no_route");
                continue;
            };
            let picked = crate::forward::pick_first(route, &mut ctx.rng());
            let (addr, service, port) = match picked {
                crate::forward::FirstPick::Backend(_, addr, service, port) => (addr, service, port),
                crate::forward::FirstPick::Invalid => {
                    ctx.metrics.connection(name, "backend_invalid");
                    ctx.audit
                        .connection("udp", name, ip, None, Some("backend_invalid"));
                    count("backend_invalid");
                    continue;
                }
                crate::forward::FirstPick::None => {
                    ctx.metrics.connection(name, "no_backend");
                    ctx.audit
                        .connection("udp", name, ip, None, Some("no_backend"));
                    count("no_backend");
                    continue;
                }
            };
            let full = table.sessions.len() >= max;
            let now = ms_since(epoch);
            let below_cap = table.room.index.fresh_len() < unconfirmed_cap;
            if full || !below_cap {
                let idle = (below_cap && table.sessions.len() == max).then(|| min_idle(udp));
                let closed = table.make_room(sk, now, idle, &ctx, name);
                if !closed || table.sessions.len() >= max {
                    refuse("listener_full");
                    continue;
                }
            }
            let mut reservation = ctx.budget.try_reserve(UDP_SESSION_RESERVE);
            let below_cap = table.room.index.fresh_len() < unconfirmed_cap;
            if reservation.is_none()
                && ctx.budget.can_make_room(UDP_SESSION_RESERVE)
                && table.make_room(sk, now, below_cap.then(|| min_idle(udp)), &ctx, name)
            {
                reservation = ctx.budget.try_reserve(UDP_SESSION_RESERVE);
            }
            let Some(reservation) = reservation else {
                ctx.metrics
                    .admission_refused
                    .get_or_create(&l1("listener", name))
                    .inc();
                refuse("admission");
                continue;
            };
            let rcvbuf = listener.ir.limits.socket_buffer(&snap.settings.budget);
            let Ok(upstream) = upstream_socket(addr, rcvbuf).map(Arc::new) else {
                ctx.metrics.connection(name, "upstream_unavailable");
                ctx.audit
                    .connection("udp", name, ip, None, Some("upstream_unavailable"));
                count("upstream_unavailable");
                continue;
            };
            let mode = listener.ir.current_mode();
            if mode != fastwaf_gw_model::ir::ListenerMode::Enforce {
                ctx.audit.emit(AuditEvent {
                    kind: "override_connection",
                    listener: name.to_owned(),
                    route: Some(route.ir.id.0),
                    source: Some(ip),
                    mode: Some(crate::mode_label(mode)),
                    ..AuditEvent::default()
                });
            }
            ctx.log_source(limits, name, ip);
            ctx.metrics.connection(name, "accepted");
            ctx.audit.connection("udp", name, ip, Some(&route.ir), None);
            let ratio = u64::from(udp.reply_ratio);
            let allowance = u64::from(udp.reply_allowance);
            table.next += 1;
            let seq = table.next;
            let session = Arc::new_cyclic(|weak: &std::sync::Weak<Session>| Session {
                task: reply_task(
                    weak.clone(),
                    Arc::clone(&upstream),
                    Arc::clone(&sock),
                    from,
                    ratio,
                    allowance,
                    epoch,
                    &ctx,
                    name.to_owned(),
                ),
                upstream,
                source: ip,
                route: route.ir.id,
                service: (service.clone(), port),
                seq,
                opened: now,
                rx: AtomicU64::new(0),
                tx: AtomicU64::new(0),
                last: AtomicU64::new(ms_since(epoch)),
                replied: AtomicBool::new(false),
                confirmed: AtomicBool::new(false),
                failed: AtomicBool::new(false),
                errors: AtomicU32::new(0),
                _reservation: reservation,
                _counted: Counted::new(&ctx.conns.udp),
            });
            table.insert(from, Arc::clone(&session));
            table.gauges(&ctx, name);
            session
        };
        session.rx.fetch_add(n as u64, Ordering::AcqRel);
        session.last.store(ms_since(epoch), Ordering::Relaxed);
        let mut sent = session.upstream.try_send(&buf[..n]);
        if let Err(e) = &sent
            && e.kind() != std::io::ErrorKind::WouldBlock
            && session.upstream_error(e.kind(), &ctx.metrics, name)
        {
            sent = session.upstream.try_send(&buf[..n]);
        }
        let sent = match sent {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                matches!(
                    tokio::time::timeout(
                        Duration::from_millis(10),
                        session.upstream.send(&buf[..n])
                    )
                    .await,
                    Ok(Ok(_))
                )
            }
            Err(_) => false,
        };
        count(if sent { "ok" } else { "dropped" });
    }
    if !gauge_name.is_empty() {
        ctx.metrics
            .udp_sessions
            .get_or_create(&l1("listener", gauge_name.clone()))
            .set(0);
        ctx.metrics
            .udp_unconfirmed
            .get_or_create(&l1("listener", gauge_name))
            .set(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfirmed_sessions_get_three_times_what_they_sent() {
        assert_eq!(reply_allowed(false, 100, 3, 4096), 300);
        assert_eq!(reply_allowed(false, 100, 10, 4096), 300);
        assert_eq!(reply_allowed(false, 100, 1, 4096), 100);
        assert_eq!(reply_allowed(true, 100, 3, 4096), 4396);
        assert_eq!(reply_allowed(true, u64::MAX, 3, 4096), u64::MAX);
    }
}
