//! UDP listeners (GW-26).
//!
//! A session is keyed by the client address on the listener socket (the 5-tuple, since the
//! local address and protocol are fixed). A new session passes CIDR deny/allow, the per-source
//! rate, `maxSessions` per listener and `maxSessionsPerSource` per source (IPv6 per /64), and
//! the pod budget; it then gets its own connected upstream socket. Datagrams above
//! `maxDatagram` are dropped. Replies leave from the listener socket, capped by the
//! anti-amplification rule: bytes sent to the client never exceed
//! `replyRatio × bytes received from it + replyAllowance`. Idle sessions (`idleMs`) and
//! sessions whose route is gone from the current snapshot are removed by a sweep. Sessions do
//! not survive a pod restart.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fastwaf_gw_model::ir::NsNameIr;
use fastwaf_gw_model::{GatewaySnapshot, ListenerId, RouteId};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::Ctx;
use crate::audit::AuditEvent;
use crate::budget::Reservation;
use crate::conn::{BindKey, ListenerState, cidr_allowed, listener_for_key, source_key};
use crate::metrics::{l1, l3};

/// Budget reserved per UDP session (socket, task, reply buffer).
pub const UDP_SESSION_RESERVE: u64 = 16 * 1024;
/// Largest datagram the proxy can receive.
const RECV_BUF: usize = 65_536;

struct Session {
    upstream: Arc<UdpSocket>,
    source: IpAddr,
    route: RouteId,
    service: (NsNameIr, u16),
    rx: AtomicU64,
    tx: AtomicU64,
    last: AtomicU64,
    task: JoinHandle<()>,
    _reservation: Reservation,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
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

/// Serves one UDP listener until `stop`.
pub async fn serve(
    sock: Arc<UdpSocket>,
    key: BindKey,
    state: Arc<ListenerState>,
    ctx: Arc<Ctx>,
    stop: CancellationToken,
) {
    let epoch = Instant::now();
    let mut sessions: HashMap<SocketAddr, Arc<Session>> = HashMap::new();
    let mut per_source: HashMap<IpAddr, u32> = HashMap::new();
    let mut buf = vec![0_u8; RECV_BUF];
    let mut sweep = tokio::time::interval(Duration::from_millis(250));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut gauge_name = String::new();
    loop {
        let received = tokio::select! {
            () = stop.cancelled() => break,
            _ = sweep.tick() => {
                let Some(snap) = ctx.store.load() else { continue };
                let Some(lid) = listener_for_key(&snap, key) else { continue };
                let idle = u64::from(snap.listener(lid).and_then(|l| l.ir.limits.udp.as_ref()).unwrap_or(&snap.settings.udp).idle_ms);
                let now = ms_since(epoch);
                let name = snap.listener(lid).map(|l| l.ir.name.clone()).unwrap_or_default();
                sessions.retain(|_, s| {
                    let reason = if now.saturating_sub(s.last.load(Ordering::Relaxed)) >= idle {
                        Some("idle")
                    } else if !route_still_valid(&snap, lid, s) {
                        Some("no_route")
                    } else {
                        None
                    };
                    match reason {
                        Some(r) => {
                            ctx.metrics.close(&name, r);
                            let sk = source_key(s.source);
                            if let Some(n) = per_source.get_mut(&sk) {
                                *n -= 1;
                                if *n == 0 {
                                    per_source.remove(&sk);
                                }
                            }
                            false
                        }
                        None => true,
                    }
                });
                ctx.metrics.udp_sessions.get_or_create(&l1("listener", name.clone())).set(sessions.len() as i64);
                gauge_name = name;
                continue;
            }
            r = sock.recv_from(&mut buf) => r,
        };
        let Ok((n, from)) = received else { continue };
        let Some(snap) = ctx.store.load() else {
            continue;
        };
        let Some(lid) = listener_for_key(&snap, key) else {
            continue;
        };
        let Some(listener) = snap.listener(lid) else {
            continue;
        };
        let name = listener.ir.name.as_str();
        let udp = listener
            .ir
            .limits
            .udp
            .as_ref()
            .unwrap_or(&snap.settings.udp);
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
        let session = if let Some(s) = sessions.get(&from) {
            Arc::clone(s)
        } else {
            let ip = from.ip();
            let sk = source_key(ip);
            let limits = &listener.ir.limits;
            let refused = if !cidr_allowed(limits, ip) {
                Some("denied")
            } else if !state.rate_allows(limits.conn_rate_per_source.as_ref(), sk) {
                Some("limited")
            } else if sessions.len() >= usize::try_from(udp.max_sessions).unwrap_or(usize::MAX) {
                Some("listener_full")
            } else if per_source.get(&sk).copied().unwrap_or(0) >= udp.max_sessions_per_source {
                Some("source_full")
            } else {
                None
            };
            if let Some(r) = refused {
                ctx.metrics.connection(name, r);
                count(r);
                continue;
            }
            let Some(reservation) = ctx.budget.try_reserve(UDP_SESSION_RESERVE) else {
                ctx.metrics
                    .admission_refused
                    .get_or_create(&l1("listener", name))
                    .inc();
                ctx.metrics.connection(name, "admission");
                count("admission");
                continue;
            };
            let Some(route) = snap.route_for(lid, None) else {
                ctx.metrics.connection(name, "no_route");
                count("no_route");
                continue;
            };
            let picked = crate::forward::pick_first(route, &mut ctx.rng());
            let (addr, service, port) = match picked {
                crate::forward::FirstPick::Backend(_, addr, service, port) => (addr, service, port),
                crate::forward::FirstPick::Invalid => {
                    ctx.metrics.connection(name, "backend_invalid");
                    count("backend_invalid");
                    continue;
                }
                crate::forward::FirstPick::None => {
                    ctx.metrics.connection(name, "no_backend");
                    count("no_backend");
                    continue;
                }
            };
            let bind: SocketAddr = if addr.is_ipv4() {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let upstream = match UdpSocket::bind(bind).await {
                Ok(u) if u.connect(addr).await.is_ok() => Arc::new(u),
                _ => {
                    ctx.metrics.connection(name, "upstream_unavailable");
                    count("upstream_unavailable");
                    continue;
                }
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
            ctx.metrics.connection(name, "accepted");
            let ratio = u64::from(udp.reply_ratio);
            let allowance = u64::from(udp.reply_allowance);
            let session = Arc::new_cyclic(|weak: &std::sync::Weak<Session>| {
                let weak = weak.clone();
                let up = Arc::clone(&upstream);
                let sock = Arc::clone(&sock);
                let metrics = Arc::clone(&ctx.metrics);
                let lname = name.to_owned();
                let task = tokio::spawn(async move {
                    let mut rbuf = vec![0_u8; RECV_BUF];
                    loop {
                        let Ok(m) = up.recv(&mut rbuf).await else {
                            return;
                        };
                        let Some(s) = weak.upgrade() else { return };
                        let allowed = ratio
                            .saturating_mul(s.rx.load(Ordering::Acquire))
                            .saturating_add(allowance);
                        let sent = s.tx.load(Ordering::Acquire);
                        let result = if sent + m as u64 > allowed {
                            "amplification"
                        } else if sock.send_to(&rbuf[..m], from).await.is_ok() {
                            s.tx.fetch_add(m as u64, Ordering::AcqRel);
                            s.last.store(ms_since(epoch), Ordering::Relaxed);
                            "ok"
                        } else {
                            "error"
                        };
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
                });
                Session {
                    upstream,
                    source: ip,
                    route: route.ir.id,
                    service: (service.clone(), port),
                    rx: AtomicU64::new(0),
                    tx: AtomicU64::new(0),
                    last: AtomicU64::new(ms_since(epoch)),
                    task,
                    _reservation: reservation,
                }
            });
            *per_source.entry(sk).or_insert(0) += 1;
            sessions.insert(from, Arc::clone(&session));
            ctx.metrics
                .udp_sessions
                .get_or_create(&l1("listener", name))
                .set(sessions.len() as i64);
            session
        };
        session.rx.fetch_add(n as u64, Ordering::AcqRel);
        session.last.store(ms_since(epoch), Ordering::Relaxed);
        let sent = match session.upstream.try_send(&buf[..n]) {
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
            .get_or_create(&l1("listener", gauge_name))
            .set(0);
    }
}
