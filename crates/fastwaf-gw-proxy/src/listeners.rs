//! The listener manager and the per-connection handlers (contract §3.4, GW-2, GW-3).
//!
//! After every swap, [`ListenerManager::sync`] diffs the `(port, protocol)` set of the current
//! snapshot against the bound sockets:
//!
//! - a removed listener, or one whose port or protocol changed, stops accepting first, then
//!   its open connections go through the staged drain; other ports are untouched;
//! - a new listener is bound (a failure is reported as a `bind` error and leaves the others
//!   serving; it is retried on the next sync);
//! - every open connection whose route is gone, no longer attaches to its listener, or no
//!   longer has the backend Service the connection uses, goes through the staged drain;
//! - everything else (new routes, weights, other backends, settings) only affects new
//!   connections.
//!
//! Admission happens on the accept loop, before any read: CIDR deny/allow, the per-source
//! connection rate, `maxConnectionsPerSource`, `maxConnections` (evicting the oldest silent
//! connection when full), then the pod budget (`connReserveBytes`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use fastwaf_gw_model::ir::{L4Protocol, ListenerMode, TlsMode};
use fastwaf_gw_model::{GatewaySnapshot, ListenerId};
use fastwaf_snapshot::proto::ApplyError;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::Ctx;
use crate::audit::AuditEvent;
use crate::budget::Reservation;
use crate::conn::{
    BindKey, ConnGuard, ConnInfo, ListenerState, Refusal, SlotGuard, cidr_allowed,
    listener_for_key, source_key,
};
use crate::forward::{FwdSettings, dial, forward};
use crate::metrics::{l1, l2};
use crate::tls::{
    HandshakeResult, client_san_allowed, first_byte, peer_sans, read_client_hello, terminate,
};

/// Listen backlog.
pub const BACKLOG: u32 = 1024;

struct Bound {
    name: String,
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
    let Some(lid) = listener_for_key(snap, conn.key) else {
        return false;
    };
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
            .any(|(e, _)| e.service == svc && e.port == port),
    }
}

impl ListenerManager {
    /// A manager with nothing bound.
    pub fn new(ctx: Arc<Ctx>) -> Arc<Self> {
        Arc::new(ListenerManager {
            ctx,
            bound: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Bound `(port, protocol)` pairs.
    pub async fn bound(&self) -> Vec<BindKey> {
        let mut keys: Vec<_> = self.bound.lock().await.keys().copied().collect();
        keys.sort_by_key(|k| (k.port, k.protocol_label()));
        keys
    }

    /// Reconciles the bound sockets and the open connections with the current snapshot.
    pub async fn sync(&self) -> Vec<BindFailure> {
        let Some(snap) = self.ctx.store.load() else {
            return Vec::new();
        };
        if self.ctx.readiness.is_draining() {
            return Vec::new();
        }
        let mut bound = self.bound.lock().await;
        let wanted: HashMap<BindKey, (ListenerId, String)> = snap
            .listeners
            .iter()
            .map(|l| {
                (
                    BindKey {
                        port: l.ir.port,
                        protocol: l.ir.protocol,
                    },
                    (l.ir.id, l.ir.name.clone()),
                )
            })
            .collect();
        let removed: Vec<BindKey> = bound
            .keys()
            .filter(|k| !wanted.contains_key(k))
            .copied()
            .collect();
        for key in &removed {
            if let Some(b) = bound.remove(key) {
                b.stop.cancel();
                let _ = b.task.await;
                self.ctx
                    .metrics
                    .listener_bound
                    .get_or_create(&l2("listener", b.name, "protocol", key.protocol_label()))
                    .set(0);
            }
        }
        let mut failures = Vec::new();
        let mut keys: Vec<_> = wanted.keys().copied().collect();
        keys.sort_by_key(|k| (k.port, k.protocol_label()));
        for key in keys {
            if bound.contains_key(&key) {
                continue;
            }
            let (id, name) = &wanted[&key];
            match self.spawn_listener(key) {
                Ok(b) => {
                    self.ctx
                        .metrics
                        .listener_bound
                        .get_or_create(&l2(
                            "listener",
                            name.clone(),
                            "protocol",
                            key.protocol_label(),
                        ))
                        .set(1);
                    tracing::info!(listener = %name, port = key.port, protocol = key.protocol_label(), "listener bound");
                    bound.insert(
                        key,
                        Bound {
                            name: name.clone(),
                            ..b
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(listener = %name, port = key.port, error = %e, "listener bind failed");
                    self.ctx
                        .metrics
                        .listener_bound
                        .get_or_create(&l2(
                            "listener",
                            name.clone(),
                            "protocol",
                            key.protocol_label(),
                        ))
                        .set(0);
                    failures.push(BindFailure {
                        listener: *id,
                        name: name.clone(),
                        message: e.to_string(),
                    });
                }
            }
        }
        drop(bound);
        let stale: Vec<Arc<ConnInfo>> = self
            .ctx
            .conns
            .all()
            .into_iter()
            .filter(|c| !c.drain.is_cancelled() && !conn_still_valid(&snap, c))
            .collect();
        for l in &snap.listeners {
            let mode = crate::mode_label(l.ir.mode);
            for m in ["OBSERVE", "PASSTHROUGH"] {
                self.ctx
                    .metrics
                    .override_active
                    .get_or_create(&l2("listener", l.ir.name.clone(), "mode", m))
                    .set(i64::from(mode == m));
            }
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
        if !stale.is_empty() {
            tracing::info!(
                connections = stale.len(),
                "draining connections the new snapshot no longer carries"
            );
            let window = Duration::from_millis(u64::from(snap.settings.drain.window_ms));
            let ctx = Arc::clone(&self.ctx);
            tokio::spawn(async move {
                crate::drain::run(
                    stale,
                    window,
                    ctx.seed,
                    Arc::clone(&ctx.metrics),
                    ctx.audit.clone(),
                    "reload",
                )
                .await;
            });
        }
        failures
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
            L4Protocol::Tcp | L4Protocol::Tls => {
                let listener = bind_tcp(self.ctx.bind_ip, key.port)?;
                tokio::spawn(accept_loop(listener, key, state, ctx, stop.clone()))
            }
        };
        Ok(Bound {
            name: String::new(),
            stop,
            task,
        })
    }

    /// Stops every accept loop (shutdown, after `acceptGrace`). Open connections stay.
    pub async fn close_all(&self) {
        let mut bound = self.bound.lock().await;
        for (key, b) in bound.drain() {
            b.stop.cancel();
            let _ = b.task.await;
            self.ctx
                .metrics
                .listener_bound
                .get_or_create(&l2("listener", b.name, "protocol", key.protocol_label()))
                .set(0);
        }
    }
}

/// An admitted connection: its slot, its budget reservation and its table entry.
struct Admitted {
    listener: ListenerId,
    name: String,
    mode: ListenerMode,
    _slot: SlotGuard,
    _reservation: Reservation,
    guard: ConnGuard,
}

fn admit(
    ctx: &Arc<Ctx>,
    key: BindKey,
    state: &Arc<ListenerState>,
    peer: SocketAddr,
) -> Option<Admitted> {
    let snap = ctx.store.load()?;
    let lid = listener_for_key(&snap, key)?;
    let l = snap.listener(lid)?;
    let name = l.ir.name.clone();
    let ip = peer.ip().to_canonical();
    let sk = source_key(ip);
    let refuse = |r: Refusal| {
        ctx.metrics.connection(&name, r.label());
        if r == Refusal::Admission {
            ctx.metrics
                .admission_refused
                .get_or_create(&l1("listener", name.clone()))
                .inc();
        }
        None
    };
    if !cidr_allowed(&l.ir.limits, ip) {
        return refuse(Refusal::Denied);
    }
    if !state.rate_allows(l.ir.limits.conn_rate_per_source.as_ref(), sk) {
        return refuse(Refusal::Limited);
    }
    let slot = match state.take_slot(&l.ir.limits, sk) {
        Ok(s) => s,
        Err(r) => return refuse(r),
    };
    let Some(reservation) = ctx
        .budget
        .try_reserve(u64::from(snap.settings.budget.conn_reserve_bytes))
    else {
        return refuse(Refusal::Admission);
    };
    let guard = ctx.conns.register(key, &name, ip, &ctx.metrics);
    state.register_silent(&guard.conn);
    if l.ir.mode != ListenerMode::Enforce {
        ctx.audit.emit(AuditEvent {
            kind: "override_connection",
            listener: name.clone(),
            source: Some(ip),
            mode: Some(crate::mode_label(l.ir.mode)),
            ..AuditEvent::default()
        });
    }
    ctx.metrics.connection(&name, "accepted");
    Some(Admitted {
        listener: lid,
        name,
        mode: l.ir.mode,
        _slot: slot,
        _reservation: reservation,
        guard,
    })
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
        let Some(adm) = admit(&ctx, key, &state, peer) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let ctx = Arc::clone(&ctx);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let name = adm.name.clone();
            let conn = Arc::clone(&adm.guard.conn);
            let label = tokio::select! {
                l = serve_conn(&ctx, &state, &adm, stream) => l,
                () = conn.kill.cancelled() => "evicted",
            };
            ctx.metrics.close(&name, label);
            drop(adm);
        });
    }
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

/// Handles one admitted TCP or TLS connection; returns the close label.
async fn serve_conn(
    ctx: &Arc<Ctx>,
    state: &Arc<ListenerState>,
    adm: &Admitted,
    mut stream: TcpStream,
) -> &'static str {
    let conn = &adm.guard.conn;
    let Some(snap) = ctx.store.load() else {
        return "no_route";
    };
    let Some(listener) = snap.listener(adm.listener) else {
        return "no_route";
    };
    let protocol = listener.ir.protocol;
    let tls_mode = listener.ir.tls.as_ref().map(|t| t.mode);
    let client_sans = listener
        .ir
        .tls
        .as_ref()
        .map(|t| t.client_sans.clone())
        .unwrap_or_default();
    let client_auth = listener
        .ir
        .tls
        .as_ref()
        .map(crate::mqtt::ClientAuthState::of);
    let tls_settings = snap.settings.tls.clone();
    let server_config = listener.tls.clone();
    drop(snap);

    let handshake = |r: HandshakeResult| {
        ctx.metrics
            .handshakes
            .get_or_create(&l2("listener", adm.name.clone(), "result", r.as_str()))
            .inc();
    };

    enum Client {
        Plain(TcpStream, Vec<u8>),
        Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    }
    let (client, sni, sans, peer) = if protocol == L4Protocol::Tls {
        let sk = source_key(conn.source);
        let mut hs = state.take_handshake(
            tls_settings.max_handshakes,
            tls_settings.max_handshakes_per_source,
            sk,
        );
        if hs.is_none() && state.evict_oldest_silent_except(conn.id) {
            let until = tokio::time::Instant::now() + Duration::from_millis(100);
            while hs.is_none() && tokio::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(5)).await;
                hs = state.take_handshake(
                    tls_settings.max_handshakes,
                    tls_settings.max_handshakes_per_source,
                    sk,
                );
            }
        }
        let Some(_hs) = hs else {
            handshake(HandshakeResult::Limited);
            return "tls";
        };
        let first = Duration::from_millis(u64::from(tls_settings.first_byte_ms));
        if let Err(r) = first_byte(&stream, first).await {
            handshake(r);
            return "tls";
        }
        conn.mark_spoke();
        conn.touch();
        match tls_mode {
            Some(TlsMode::Passthrough) => match read_client_hello(&mut stream, first).await {
                Ok((prefix, Some(sni))) => {
                    handshake(HandshakeResult::Ok);
                    (Client::Plain(stream, prefix), Some(sni), Vec::new(), None)
                }
                Ok((_, None)) => {
                    handshake(HandshakeResult::Ok);
                    return "sni";
                }
                Err(r) => {
                    handshake(r);
                    return "tls";
                }
            },
            _ => {
                let Some(config) = server_config else {
                    return "tls";
                };
                let timeout = Duration::from_millis(u64::from(tls_settings.handshake_ms));
                let tls = match terminate(stream, config, timeout).await {
                    Ok(t) => t,
                    Err(r) => {
                        handshake(r);
                        return "tls";
                    }
                };
                if !client_san_allowed(&tls, &client_sans) {
                    handshake(HandshakeResult::SanMismatch);
                    return "client_san";
                }
                handshake(HandshakeResult::Ok);
                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                let sans = peer_sans(&tls);
                let peer = client_auth.map(|verified| crate::mqtt::PeerTls {
                    chain: tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .map(<[_]>::to_vec)
                        .unwrap_or_default(),
                    verified,
                });
                (Client::Tls(Box::new(tls)), sni, sans, peer)
            }
        }
    } else {
        (Client::Plain(stream, Vec::new()), None, Vec::new(), None)
    };
    let transport_at = std::time::Instant::now();

    let Some(snap) = ctx.store.load() else {
        return "no_route";
    };
    if listener_for_key(&snap, conn.key) != Some(adm.listener) {
        return "no_route";
    }
    let Some(route) = snap.route_for(adm.listener, sni.as_deref()) else {
        return if protocol == L4Protocol::Tls {
            "sni"
        } else {
            "no_route"
        };
    };
    let upstream_settings = snap.settings.upstream.clone();
    let settings = fwd_settings(&snap, adm.listener);
    let mqtt = match &route.ir.protocol {
        Some(fastwaf_gw_model::ir::ProtocolIr::Mqtt { limits, .. })
            if adm.mode != ListenerMode::Passthrough =>
        {
            Some(crate::mqtt::limits(limits))
        }
        _ => None,
    };
    let route_id = route.ir.id;
    let dialed = {
        let mut rng = crate::drain::SplitMix::new(ctx.rng().next_u64());
        dial(route, &upstream_settings, &mut rng).await
    };
    drop(snap);
    let (mut upstream, service) = match dialed {
        Ok(d) => d,
        Err(e) => return e.label(),
    };
    conn.set_route(route_id, Some(service));
    let up_bytes = ctx
        .metrics
        .bytes
        .get_or_create(&l2("listener", adm.name.clone(), "direction", "up"))
        .clone();
    let down_bytes = ctx
        .metrics
        .bytes
        .get_or_create(&l2("listener", adm.name.clone(), "direction", "down"))
        .clone();
    if let Some(limits) = mqtt {
        let judge = crate::mqtt::SnapshotJudge {
            store: Arc::clone(&ctx.store),
            listener: adm.listener,
            listener_name: adm.name.clone(),
            route: route_id,
            source: conn.source,
            tls_peer_sans: sans,
            audit: ctx.audit.clone(),
            epoch: ctx.epoch,
            peer,
        };
        let session = fastwaf_mqtt::Session::new(limits, transport_at);
        let counters = crate::mqtt::Counters {
            up: &up_bytes,
            down: &down_bytes,
        };
        return match client {
            Client::Plain(s, _) => {
                crate::mqtt::serve(
                    s,
                    upstream,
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
                    upstream,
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
    let end = match client {
        Client::Plain(s, prefix) => {
            if !prefix.is_empty() {
                use tokio::io::AsyncWriteExt;
                if upstream.write_all(&prefix).await.is_err() {
                    return "upstream_unavailable";
                }
            }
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
