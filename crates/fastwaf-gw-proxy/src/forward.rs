//! Raw L4 forwarding between a client stream and an upstream stream (GW-9, GW-11, GW-20).
//!
//! Each direction reads into one buffer and writes it out completely before it reads again,
//! so it never holds more than one buffer of unwritten bytes: backpressure is "not reading".
//! A buffer starts at [`SMALL_BUF`] (covered by the connection reserve) and grows to
//! [`LARGE_BUF`] when a read fills it, if the growth can be reserved from the pod budget;
//! otherwise the direction keeps forwarding with the small buffer (a raw stream needs no
//! large buffer to make progress; the pause-until-free rule of GW-10 applies to frames that
//! must be buffered whole, in the MQTT host). A direction that reads little at once, or nothing
//! for [`GROWN_IDLE`], shrinks back and releases the growth, so an idle connection costs only
//! its base.
//! A write that makes no progress for `writeStallMs` closes the connection with `stalled`.
//!
//! Per-connection bound for raw TCP: `connReserveBytes + 2 × LARGE_BUF` (GW-9); the live
//! accounting ([`ConnInfo::buffered`]) counts the bytes read and not yet written, so it never
//! exceeds `2 × LARGE_BUF`. The two small buffers always fit the connection reserve, because
//! the snapshot validation requires `connReserveBytes >= 2 × SMALL_BUF`; the growth to
//! `LARGE_BUF` is optional, so raw forwarding never waits on the budget (contract amendment A4).
//! The ClientHello bytes a Passthrough connection peeked are counted until they are written
//! upstream, then freed.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use fastwaf_gw_model::CompiledRoute;
use fastwaf_gw_model::ir::{EndpointsIr, NsNameIr, UpstreamIr};
use fastwaf_gw_model::store::BackendTls;
use prometheus_client::metrics::counter::Counter;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::backend_tls::client_config;
use crate::budget::{Budget, Reservation};
use crate::conn::{CapacityShare, ConnInfo};
use crate::drain::SplitMix;
use crate::memguard::Socket;
use crate::tls::TLS_CONN_RESERVE;

/// Initial buffer per direction (inside the connection reserve).
pub const SMALL_BUF: usize = 4 * 1024;
/// Largest buffer per direction.
pub const LARGE_BUF: usize = 64 * 1024;
/// How long a grown buffer is kept without a read.
pub const GROWN_IDLE: Duration = Duration::from_secs(5);

/// Timeouts of one forwarded connection.
#[derive(Clone, Copy, Debug)]
pub struct FwdSettings {
    /// No byte in either direction for this long closes the connection.
    pub idle: Duration,
    /// A write without progress for this long closes the connection.
    pub write_stall: Duration,
    /// A read paused by the budget for this long closes the connection.
    pub read_stall: Duration,
    /// How long a draining connection may flush.
    pub flush: Duration,
}

/// Why a forwarded connection ended (`fastwaf_gw_sessions_closed_total{reason}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The client closed first.
    Client,
    /// The upstream closed first.
    Upstream,
    /// No traffic for `idleTimeoutMs`.
    Idle,
    /// A write made no progress for `writeStallMs`.
    Stalled,
    /// The budget had no room for `readStallMs`.
    Budget,
    /// Staged drain.
    Drain,
    /// Evicted to make room on a full listener.
    Evicted,
    /// An I/O error.
    Error,
}

impl End {
    /// Metric label.
    pub fn label(self) -> &'static str {
        match self {
            End::Client => "client",
            End::Upstream => "upstream",
            End::Idle => "idle",
            End::Stalled => "stalled",
            End::Budget => "budget",
            End::Drain => "drain",
            End::Evicted => "evicted",
            End::Error => "error",
        }
    }
}

enum PumpEnd {
    Eof,
    Stopped,
}

/// Writes `data` completely; each write must progress within `stall`, and progress is traffic
/// ([`ConnInfo::touch`]), so a slow reader is not idle. The live accounting
/// is reduced by what was written, and by the rest on failure.
pub async fn write_all_stall<W: AsyncWrite + Unpin>(
    w: &mut W,
    mut data: &[u8],
    stall: Duration,
    conn: &ConnInfo,
) -> Result<(), End> {
    let writing = conn.writing();
    while !data.is_empty() {
        match tokio::time::timeout(stall, w.write(data)).await {
            Ok(Ok(n)) if n > 0 => {
                conn.touch();
                writing.progress();
                conn.sub_buffered(n as u64);
                data = &data[n..];
            }
            outcome => {
                conn.sub_buffered(data.len() as u64);
                return Err(if outcome.is_err() {
                    writing.stalled();
                    End::Stalled
                } else {
                    End::Error
                });
            }
        }
    }
    match tokio::time::timeout(stall, w.flush()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(End::Error),
        Err(_) => {
            writing.stalled();
            Err(End::Stalled)
        }
    }
}

fn shrink(buf: &mut Vec<u8>, share: &mut CapacityShare<'_>) {
    buf.truncate(SMALL_BUF);
    buf.shrink_to_fit();
    share.set(buf.capacity() as u64);
}

#[allow(clippy::too_many_arguments)]
async fn pump<R, W>(
    mut r: R,
    mut w: W,
    conn: &ConnInfo,
    budget: &Arc<Budget>,
    s: FwdSettings,
    stop: &CancellationToken,
    bytes: &Counter,
) -> Result<PumpEnd, End>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; SMALL_BUF];
    let mut grown: Option<Reservation> = None;
    let mut share = CapacityShare::new(conn, buf.capacity() as u64);
    loop {
        let n = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(PumpEnd::Stopped),
            r = r.read(&mut buf) => r.map_err(|_| End::Error)?,
            () = tokio::time::sleep(GROWN_IDLE), if grown.is_some() => {
                shrink(&mut buf, &mut share);
                grown = None;
                continue;
            }
        };
        if n == 0 {
            let _ = tokio::time::timeout(s.write_stall, w.shutdown()).await;
            return Ok(PumpEnd::Eof);
        }
        conn.touch();
        conn.mark_spoke();
        conn.add_buffered(n as u64);
        write_all_stall(&mut w, &buf[..n], s.write_stall, conn).await?;
        bytes.inc_by(n as u64);
        conn.touch();
        if n == buf.len() && grown.is_none() {
            if let Some(r) = budget.try_reserve_spare((LARGE_BUF - SMALL_BUF) as u64) {
                grown = Some(r);
                buf.resize(LARGE_BUF, 0);
                share.set(buf.capacity() as u64);
            }
        } else if grown.is_some() && n <= SMALL_BUF / 2 {
            shrink(&mut buf, &mut share);
            grown = None;
        }
    }
}

/// Forwards until both sides closed, or a limit, a drain or an eviction ends the connection.
pub async fn forward<C, U>(
    client: C,
    upstream: U,
    conn: &Arc<ConnInfo>,
    budget: &Arc<Budget>,
    s: FwdSettings,
    up_bytes: &Counter,
    down_bytes: &Counter,
) -> End
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let stop = CancellationToken::new();
    let up = pump(cr, uw, conn, budget, s, &stop, up_bytes);
    let down = pump(ur, cw, conn, budget, s, &stop, down_bytes);
    tokio::pin!(up, down);
    let mut up_done = false;
    let mut down_done = false;
    let mut first_eof: Option<End> = None;
    let mut drain_until: Option<tokio::time::Instant> = None;
    let tick_ms = s.idle.as_millis().clamp(10, 1000);
    let mut tick = tokio::time::interval(Duration::from_millis(
        u64::try_from(tick_ms).unwrap_or(1000),
    ));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let idle_ms = u64::try_from(s.idle.as_millis()).unwrap_or(u64::MAX);
    loop {
        let (result, from_client) = tokio::select! {
            r = &mut up, if !up_done => { up_done = true; (r, true) }
            r = &mut down, if !down_done => { down_done = true; (r, false) }
            () = conn.kill.cancelled() => return End::Evicted,
            () = conn.drain.cancelled(), if drain_until.is_none() => {
                stop.cancel();
                drain_until = Some(tokio::time::Instant::now() + s.flush);
                continue;
            }
            () = async {
                match drain_until {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => return End::Drain,
            _ = tick.tick() => {
                if drain_until.is_none() && conn.idle_ms() >= idle_ms {
                    return End::Idle;
                }
                continue;
            }
        };
        match result {
            Err(e) => return e,
            Ok(PumpEnd::Eof) => {
                if first_eof.is_none() {
                    first_eof = Some(if from_client {
                        End::Client
                    } else {
                        End::Upstream
                    });
                }
            }
            Ok(PumpEnd::Stopped) => {}
        }
        if up_done && down_done {
            if drain_until.is_some() {
                return End::Drain;
            }
            return first_eof.unwrap_or(End::Client);
        }
    }
}

fn weighted(
    route: &CompiledRoute,
    eligible: impl Fn(usize, &EndpointsIr) -> bool,
    rng: &mut SplitMix,
) -> Option<usize> {
    let candidates: Vec<(usize, u64)> = route
        .backends
        .iter()
        .enumerate()
        .filter(|(i, (e, w))| *w > 0 && eligible(*i, e))
        .map(|(i, (_, w))| (i, u64::from(*w)))
        .collect();
    let total: u64 = candidates.iter().map(|(_, w)| w).sum();
    if total == 0 {
        return None;
    }
    let mut x = rng.below(total);
    candidates
        .iter()
        .find(|(_, w)| {
            if x < *w {
                true
            } else {
                x -= w;
                false
            }
        })
        .map(|(i, _)| *i)
}

fn target<'a>(
    route: &'a CompiledRoute,
    idx: usize,
    rng: &mut SplitMix,
) -> (usize, SocketAddr, &'a NsNameIr, u16) {
    let (e, _) = &route.backends[idx];
    let addr = e.addresses[usize::try_from(rng.below(e.addresses.len() as u64)).unwrap_or(0)];
    (idx, addr, &e.service, e.port)
}

/// Picks a backend by weight among those with weight > 0 and an address, skipping `tried`
/// (GW-20 retries).
pub fn pick<'a>(
    route: &'a CompiledRoute,
    tried: &[usize],
    rng: &mut SplitMix,
) -> Option<(usize, SocketAddr, &'a NsNameIr, u16)> {
    let idx = weighted(
        route,
        |i, e| !e.addresses.is_empty() && !tried.contains(&i),
        rng,
    )?;
    Some(target(route, idx, rng))
}

/// The first pick of a connection: by weight among every backend with weight > 0, including
/// those that did not resolve (no address). Landing on one of those rejects the connection,
/// so an invalid backend rejects its share of the traffic (contract amendment A3).
#[derive(Debug)]
pub enum FirstPick<'a> {
    /// A backend with an address: index, address, Service and port.
    Backend(usize, SocketAddr, &'a NsNameIr, u16),
    /// A backend reference that did not resolve.
    Invalid,
    /// No backend with weight > 0.
    None,
}

/// See [`FirstPick`].
pub fn pick_first<'a>(route: &'a CompiledRoute, rng: &mut SplitMix) -> FirstPick<'a> {
    let Some(idx) = weighted(route, |_, _| true, rng) else {
        return FirstPick::None;
    };
    if route.backends[idx].0.addresses.is_empty() {
        return FirstPick::Invalid;
    }
    let (i, a, s, p) = target(route, idx, rng);
    FirstPick::Backend(i, a, s, p)
}

/// Why no upstream connection was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialError {
    /// The route has no backend with weight > 0.
    NoBackend,
    /// The weighted pick chose a backend reference that did not resolve.
    Invalid,
    /// Every attempt failed.
    Unavailable,
    /// Every attempt failed, the last one in the TLS handshake with the backend.
    Tls,
    /// The memory for TLS to the backend could not be reserved.
    Budget,
}

impl DialError {
    /// Metric label.
    pub fn label(self) -> &'static str {
        match self {
            DialError::NoBackend => "no_backend",
            DialError::Invalid => "backend_invalid",
            DialError::Unavailable => "upstream_unavailable",
            DialError::Tls => "upstream_tls",
            DialError::Budget => "budget",
        }
    }
}

/// Caps the kernel send and receive buffers of a connected or accepted socket at `bytes`
/// (`SO_SNDBUF`, `SO_RCVBUF`; the kernel doubles the value and stops autotuning it).
pub fn cap_socket_buffers(stream: &TcpStream, bytes: u32) {
    let sock = socket2::SockRef::from(stream);
    let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
    let _ = sock.set_send_buffer_size(bytes);
    let _ = sock.set_recv_buffer_size(bytes);
}

/// Connects to `addr` with kernel buffers of `socket_buffer` bytes.
pub(crate) async fn connect(addr: SocketAddr, socket_buffer: u32) -> std::io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    let _ = sock.set_send_buffer_size(socket_buffer);
    let _ = sock.set_recv_buffer_size(socket_buffer);
    sock.connect(addr).await
}

/// A connection to a backend.
pub enum Upstream {
    /// The bytes as they are.
    Plain(Socket),
    /// Over TLS, with the reservation for its buffers.
    Tls(Box<TlsStream<Socket>>, Reservation),
}

impl AsyncRead for Upstream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Upstream::Tls(s, _) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Upstream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Upstream::Tls(s, _) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(s) => Pin::new(s).poll_flush(cx),
            Upstream::Tls(s, _) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Upstream::Tls(s, _) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// The TLS client for a backend and the name to connect with; the configuration is made once
/// per snapshot.
fn tls_client(tls: &BackendTls) -> Result<(TlsConnector, ServerName<'static>), String> {
    let made = tls
        .config
        .get_or_init(|| client_config(Arc::clone(&tls.roots), &tls.ir.sans));
    let config = made.as_ref().map_err(Clone::clone)?;
    let name = ServerName::try_from(tls.ir.hostname.clone()).map_err(|e| e.to_string())?;
    Ok((TlsConnector::from(Arc::clone(config)), name))
}

/// Connects to a backend of `route`, over TLS when it has a `BackendTLSPolicy`; a failed
/// handshake counts as a failed connect. The first pick is weighted over every backend, so an
/// unresolved one rejects its share (no retry). A connect failure tries another backend with
/// an address by weight, at most `retries` more times within `retryBudgetMs` (GW-20). The
/// socket's kernel buffers are capped at `socket_buffer` before it connects.
pub async fn dial(
    route: &CompiledRoute,
    up: &UpstreamIr,
    socket_buffer: u32,
    conn: &Arc<ConnInfo>,
    budget: &Arc<Budget>,
    rng: &mut SplitMix,
) -> Result<(Upstream, (NsNameIr, u16)), DialError> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(u64::from(up.retry_budget_ms));
    let connect_timeout = Duration::from_millis(u64::from(up.connect_timeout_ms));
    let mut next = match pick_first(route, rng) {
        FirstPick::Backend(i, a, s, p) => Some((i, a, s, p)),
        FirstPick::Invalid => return Err(DialError::Invalid),
        FirstPick::None => return Err(DialError::NoBackend),
    };
    let mut tried = Vec::new();
    let mut failed = DialError::Unavailable;
    for _ in 0..=up.retries {
        let Some((idx, addr, service, port)) = next.take().or_else(|| {
            pick(route, &tried, rng).or_else(|| {
                tried.clear();
                pick(route, &tried, rng)
            })
        }) else {
            break;
        };
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let until = tokio::time::Instant::now() + connect_timeout.min(left);
        let Ok(Ok(s)) = tokio::time::timeout_at(until, connect(addr, socket_buffer)).await else {
            failed = DialError::Unavailable;
            tried.push(idx);
            continue;
        };
        let _ = s.set_nodelay(true);
        let s = Socket::new(s, conn);
        let Some(tls) = route.backend_tls.get(idx).and_then(Option::as_ref) else {
            return Ok((Upstream::Plain(s), (service.clone(), port)));
        };
        let Some(reserved) = budget.try_reserve(TLS_CONN_RESERVE) else {
            return Err(DialError::Budget);
        };
        let error = match tls_client(tls) {
            Err(e) => e,
            Ok((client, name)) => {
                match tokio::time::timeout_at(until, client.connect(name, s)).await {
                    Ok(Ok(s)) => {
                        let s = Upstream::Tls(Box::new(s), reserved);
                        return Ok((s, (service.clone(), port)));
                    }
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "timeout".to_owned(),
                }
            }
        };
        tracing::debug!(route = %route.ir.name, service = %service.name, %error, "TLS to the backend failed");
        failed = DialError::Tls;
        tried.push(idx);
    }
    Err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes(s: &TcpStream) -> (usize, usize) {
        let r = socket2::SockRef::from(s);
        (r.send_buffer_size().unwrap(), r.recv_buffer_size().unwrap())
    }

    #[tokio::test]
    async fn upstream_and_accepted_sockets_get_the_configured_buffers() {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let (up, accepted) = tokio::join!(connect(addr, 16 * 1024), l.accept());
        let up = up.unwrap();
        let (accepted, _) = accepted.unwrap();
        cap_socket_buffers(&accepted, 16 * 1024);
        assert_eq!(
            sizes(&up),
            (32 * 1024, 32 * 1024),
            "the kernel doubles the value"
        );
        assert_eq!(sizes(&accepted), (32 * 1024, 32 * 1024));
    }
}
