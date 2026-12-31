//! The backend side: connections, the pool and the request written from scratch.

use std::collections::HashMap;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::body::{BodyError, BodyState, ForwardBody, Rest};
use crate::canonical::RequestHead;
use crate::headers::strip_hop_by_hop;
use crate::mirror::MirrorOptions;
use crate::routes::{Selected, WeightedBackend};

const H1_BUFFER: usize = 64 * 1024;
const MAX_RESPONSE_HEADERS: usize = 200;
/// What a stream holds when its client takes nothing. The window of the connection has room for
/// that of every stream, so that such a stream never stops those of other clients.
const H2_STREAM_WINDOW: u32 = 64 * 1024;
const H2_CONNECTION_WINDOW: u32 = 1024 * 1024;
const H2_SEND_BUFFER: usize = 64 * 1024;
/// How long after its last request a kept connection takes one that cannot be repeated. No
/// common server closes a connection this early.
const FRESH: Duration = Duration::from_secs(1);

/// A byte stream to a backend.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {}

/// The future of [`Connector::connect`].
pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn Io>>> + Send>>;

/// Opens connections to backends, so that the caller controls sockets and their limits.
pub trait Connector: Send + Sync + 'static {
    /// Connects to `addr`. The proxy adds the timeout and TLS.
    fn connect(&self, addr: SocketAddr) -> ConnectFuture;
}

/// Plain TCP connections with `TCP_NODELAY`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect(&self, addr: SocketAddr) -> ConnectFuture {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Io>)
        })
    }
}

/// The protocol a backend declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackendProtocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2: h2c with prior knowledge, or ALPN `h2` with TLS.
    Http2,
}

/// TLS to a backend. The proxy sets the ALPN protocols itself.
#[derive(Clone, Debug)]
pub struct BackendTls {
    /// The client configuration, with the trust anchors.
    pub config: Arc<ClientConfig>,
    /// The name sent as SNI and verified.
    pub server_name: ServerName<'static>,
}

/// A backend service. Its endpoints may change while routes refer to it.
#[derive(Debug)]
pub struct Backend {
    protocol: BackendProtocol,
    tls: Option<(BackendTls, Arc<ClientConfig>)>,
    endpoints: ArcSwap<Vec<SocketAddr>>,
    next: AtomicUsize,
}

impl Backend {
    /// A backend with its first endpoints.
    pub fn new(
        protocol: BackendProtocol,
        tls: Option<BackendTls>,
        endpoints: Vec<SocketAddr>,
    ) -> Arc<Self> {
        let tls = tls.map(|t| {
            let mut config = ClientConfig::clone(&t.config);
            config.alpn_protocols = vec![match protocol {
                BackendProtocol::Http1 => b"http/1.1".to_vec(),
                BackendProtocol::Http2 => b"h2".to_vec(),
            }];
            (t, Arc::new(config))
        });
        Arc::new(Backend {
            protocol,
            tls,
            endpoints: ArcSwap::from_pointee(endpoints),
            next: AtomicUsize::new(0),
        })
    }

    /// Replaces the endpoints for new requests.
    pub fn set_endpoints(&self, endpoints: Vec<SocketAddr>) {
        self.endpoints.store(Arc::new(endpoints));
    }

    /// The declared protocol.
    pub fn protocol(&self) -> BackendProtocol {
        self.protocol
    }

    pub(crate) fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }

    pub(crate) fn endpoints(&self) -> Arc<Vec<SocketAddr>> {
        self.endpoints.load_full()
    }

    pub(crate) fn has_endpoints(&self) -> bool {
        !self.endpoints.load().is_empty()
    }

    fn key(&self, addr: SocketAddr) -> Key {
        Key {
            addr,
            protocol: self.protocol,
            tls: self
                .tls
                .as_ref()
                .map(|(t, _)| (t.server_name.clone(), ByAddress(Arc::clone(&t.config)))),
        }
    }
}

/// Settings of the backend side.
#[derive(Clone, Debug)]
pub struct UpstreamOptions {
    /// Time for a connection attempt, TLS and the HTTP/2 preface included.
    pub connect_timeout: Duration,
    /// Connection attempts per request. Only a failed attempt is repeated, never a request.
    pub connect_attempts: u32,
    /// Reuses HTTP/1.1 connections for further requests. Without it every request leaves a
    /// closed connection behind, which holds a local port for a minute.
    pub reuse_http1: bool,
    /// Idle HTTP/1.1 connections kept per endpoint.
    pub max_idle_http1: usize,
    /// Streams per HTTP/2 connection before another connection is opened.
    pub http2_streams: usize,
    /// How long an unused HTTP/2 connection is kept.
    pub idle_timeout: Duration,
    /// How long an unused HTTP/1.1 connection is kept. Shorter than what common servers allow
    /// (5 s), so that a request seldom meets a connection the backend is closing.
    pub idle_timeout_http1: Duration,
    /// Limits of mirrored requests.
    pub mirror: MirrorOptions,
}

impl Default for UpstreamOptions {
    fn default() -> Self {
        UpstreamOptions {
            connect_timeout: Duration::from_secs(5),
            connect_attempts: 3,
            reuse_http1: true,
            max_idle_http1: 128,
            http2_streams: 100,
            idle_timeout: Duration::from_secs(30),
            idle_timeout_http1: Duration::from_secs(4),
            mirror: MirrorOptions::default(),
        }
    }
}

struct ByAddress(Arc<ClientConfig>);

impl PartialEq for ByAddress {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ByAddress {}

impl Hash for ByAddress {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.0).hash(state);
    }
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    addr: SocketAddr,
    protocol: BackendProtocol,
    tls: Option<(ServerName<'static>, ByAddress)>,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How many requests use a connection, and since when none does.
struct Activity {
    active: AtomicUsize,
    since: Mutex<Instant>,
}

struct Active(Arc<Activity>);

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Activity {
            active: AtomicUsize::new(0),
            since: Mutex::new(Instant::now()),
        })
    }

    fn enter(self: &Arc<Self>) -> Active {
        self.active.fetch_add(1, Ordering::AcqRel);
        Active(Arc::clone(self))
    }

    async fn unused_for(&self, idle: Duration) {
        loop {
            let until = *lock(&self.since) + idle;
            if self.active.load(Ordering::Acquire) > 0 {
                tokio::time::sleep(idle).await;
            } else if until <= Instant::now() {
                return;
            } else {
                tokio::time::sleep_until(until).await;
            }
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        *lock(&self.0.since) = Instant::now();
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct H1Conn {
    send: http1::SendRequest<ForwardBody>,
    /// It has served a request, so the backend may be about to close it.
    used: bool,
    activity: Arc<Activity>,
    task: AbortOnDrop,
}

struct H2Conn {
    send: http2::SendRequest<ForwardBody>,
    activity: Arc<Activity>,
    /// Streams the backend takes at a time.
    most: Arc<AtomicUsize>,
    _tasks: DropGuard,
    _task: AbortOnDrop,
}

#[derive(Default)]
struct Slot {
    idle_h1: Mutex<Vec<H1Conn>>,
    h2: Mutex<Vec<Arc<H2Conn>>>,
    /// Held while an HTTP/2 connection is opened, so that a burst opens one.
    connecting: tokio::sync::Mutex<()>,
}

impl Slot {
    /// The connection used last, unless it was longer ago than `within`.
    fn take_h1(&self, within: Duration) -> Option<H1Conn> {
        let mut idle = lock(&self.idle_h1);
        while let Some(conn) = idle.pop() {
            if lock(&conn.activity.since).elapsed() > within {
                idle.push(conn);
                return None;
            }
            if conn.send.is_ready() {
                return Some(conn);
            }
        }
        None
    }

    fn put_h1(&self, mut conn: H1Conn, max: usize) {
        conn.used = true;
        let mut idle = lock(&self.idle_h1);
        idle.retain(|c| !c.send.is_closed());
        if idle.len() < max && !conn.send.is_closed() {
            idle.push(conn);
        }
    }

    fn take_h2(&self, streams: usize) -> Option<(Arc<H2Conn>, Active)> {
        let mut conns = lock(&self.h2);
        conns.retain(|c| !c.send.is_closed());
        conns
            .iter()
            .find(|c| {
                // More than the backend takes at a time would wait for the others to end.
                let most = streams.min(c.most.load(Ordering::Acquire));
                c.activity.active.load(Ordering::Acquire) < most.max(1)
            })
            .map(|c| (Arc::clone(c), c.activity.enter()))
    }

    fn is_unused(&self) -> bool {
        lock(&self.idle_h1).iter().all(|c| c.send.is_closed())
            && lock(&self.h2).iter().all(|c| c.send.is_closed())
    }
}

/// Runs the helper tasks of one HTTP/2 connection until its token is cancelled.
#[derive(Clone)]
struct Tasks(CancellationToken);

impl<F> hyper::rt::Executor<F> for Tasks
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    fn execute(&self, future: F) {
        let token = self.0.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = token.cancelled() => {}
                _ = future => {}
            }
        });
    }
}

/// Why a request got no response from the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    NoEndpoints,
    Connect,
    /// The client's body failed first.
    Client(BodyError),
    /// The backend broke the connection or the protocol.
    Backend,
}

enum Lease {
    H1 {
        active: Active,
        conn: H1Conn,
        reuse: Option<(Arc<Slot>, usize)>,
    },
    H2(#[allow(dead_code)] Active, #[allow(dead_code)] Arc<H2Conn>),
}

/// The backend's response body. Dropping it ends the exchange: the connection closes, or the
/// stream is reset, unless the response was complete.
pub(crate) struct BackendBody {
    incoming: Incoming,
    ended: bool,
    lease: Option<Lease>,
    /// Ends a request body that is still being sent.
    _over: DropGuard,
}

impl BackendBody {
    pub(crate) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let frame = std::task::ready!(Pin::new(&mut self.incoming).poll_frame(cx));
        self.ended = frame.is_none();
        Poll::Ready(frame.map(|f| f.map_err(|_| BodyError::Backend)))
    }

    pub(crate) fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }

    pub(crate) fn size_hint(&self) -> SizeHint {
        self.incoming.size_hint()
    }

    /// The most bytes of it that wait in memory, apart from what the client's side has, while
    /// nobody reads it.
    pub(crate) fn read_ahead(&self) -> u64 {
        if self.is_end_stream() {
            return 0;
        }
        let most = match &self.lease {
            // One part that is read, and one behind it.
            Some(Lease::H1 { .. }) => 2 * H1_BUFFER as u64,
            _ => u64::from(H2_STREAM_WINDOW),
        };
        self.size_hint().exact().map_or(most, |n| n.min(most))
    }
}

impl Drop for BackendBody {
    fn drop(&mut self) {
        if let Some(Lease::H1 {
            active,
            conn,
            reuse: Some((slot, max)),
        }) = self.lease.take()
            && (self.ended || self.incoming.is_end_stream())
        {
            drop(active);
            slot.put_h1(conn, max);
        }
    }
}

/// The backend's side of an accepted WebSocket.
pub(crate) struct Upgraded {
    pub(crate) io: TokioIo<hyper::upgrade::Upgraded>,
    _task: AbortOnDrop,
}

pub(crate) enum Answer {
    Response(Response<BackendBody>),
    Upgraded(Response<()>, Upgraded),
}

/// A request that may be sent.
pub(crate) struct Outgoing {
    pub(crate) head: Arc<RequestHead>,
    pub(crate) headers: HeaderMap,
    pub(crate) body: ForwardBody,
    pub(crate) state: Arc<BodyState>,
}

/// Where a request goes.
struct Exchange<'a> {
    backend: &'a Backend,
    attempts: u32,
    /// The endpoint that is tried first; the next one in turn when absent.
    first: Option<SocketAddr>,
    websocket: bool,
}

pub(crate) struct Upstream {
    options: UpstreamOptions,
    connector: Arc<dyn Connector>,
    slots: Mutex<HashMap<Key, Arc<Slot>>>,
}

impl Upstream {
    pub(crate) fn new(options: UpstreamOptions, connector: Arc<dyn Connector>) -> Self {
        Upstream {
            options,
            connector,
            slots: Mutex::new(HashMap::new()),
        }
    }

    fn slot(&self, key: Key) -> Arc<Slot> {
        let mut slots = lock(&self.slots);
        if slots.len() >= 64 && !slots.contains_key(&key) {
            slots.retain(|_, s| Arc::strong_count(s) > 1 || !s.is_unused());
        }
        Arc::clone(slots.entry(key).or_default())
    }

    /// Sends an approved request. The request itself is sent once: only a connection that
    /// could not be opened, or a kept one that closed before it took the request, is replaced.
    /// The exception is a safe request without a body on a kept HTTP/1.1 connection that closes
    /// before it answers (RFC 9110 §9.2.2), since the backend closes unused ones at any time.
    pub(crate) async fn send(
        &self,
        request: Outgoing,
        selected: &Selected,
        reference: Option<&WeightedBackend>,
        backend: &Backend,
        first: Option<SocketAddr>,
    ) -> Result<(Answer, SocketAddr), SendError> {
        let websocket = request.head.websocket;
        // A backend may answer HEAD with a body by mistake, which the next request would get.
        let single = request.head.method == Method::HEAD
            || has_connection_login(&request.headers, &header::AUTHORIZATION);
        let attempts = selected.rule.connect_attempts;
        let attempts = attempts.unwrap_or(self.options.connect_attempts).max(1);
        let state = Arc::clone(&request.state);
        let over = CancellationToken::new();
        let request = build(request, selected, reference, backend, &over)?;
        let over = over.drop_guard();
        let way = Exchange {
            backend,
            attempts,
            first,
            websocket,
        };
        self.exchange(request, way, single, &state, over).await
    }

    /// Sends a request of the proxy itself, which has no body.
    pub(crate) async fn ask(
        &self,
        request: Request<ForwardBody>,
        backend: &Backend,
    ) -> Result<Answer, SendError> {
        let way = Exchange {
            backend,
            attempts: self.options.connect_attempts.max(1),
            first: None,
            websocket: false,
        };
        let over = CancellationToken::new().drop_guard();
        let single = has_connection_login(request.headers(), &header::AUTHORIZATION);
        let state = BodyState::default();
        let sent = self.exchange(request, way, single, &state, over).await?;
        Ok(sent.0)
    }

    async fn exchange(
        &self,
        mut request: Request<ForwardBody>,
        way: Exchange<'_>,
        mut single: bool,
        state: &BodyState,
        over: DropGuard,
    ) -> Result<(Answer, SocketAddr), SendError> {
        let Exchange {
            backend, websocket, ..
        } = way;
        // Servers that ignore a body leave it on the connection, in front of the next request.
        // They do so for methods that rarely have one, and in answers given before the handler.
        let body = !request.body().is_end_stream();
        single |= body
            && !matches!(
                *request.method(),
                Method::POST | Method::PUT | Method::PATCH
            );
        let mut again = (backend.protocol == BackendProtocol::Http1
            && !websocket
            && matches!(
                *request.method(),
                Method::GET | Method::HEAD | Method::OPTIONS
            )
            && request.body().is_end_stream())
        .then(|| {
            (
                request.method().clone(),
                request.uri().clone(),
                request.headers().clone(),
            )
        });
        // A request that cannot be repeated gets only a connection the backend just used.
        let mut kept = Some(match again {
            Some(_) => Duration::MAX,
            None => FRESH,
        });
        loop {
            let (lease, addr) = self.connection(&way, kept).await?;
            let error = match lease {
                Lease::H1 {
                    active,
                    mut conn,
                    reuse,
                } => {
                    let used = conn.used;
                    match conn.send.try_send_request(request).await {
                        Ok(response) => {
                            let lease = Lease::H1 {
                                active,
                                conn,
                                reuse: reuse.filter(|_| {
                                    !single && (!body || response.status().is_success())
                                }),
                            };
                            let answer = answer(response, lease, over, websocket).await?;
                            return Ok((answer, addr));
                        }
                        Err(mut e) => {
                            let closed = |e: &hyper::Error| {
                                e.is_incomplete_message()
                                    || e.is_closed()
                                    || e.is_canceled()
                                    || std::error::Error::source(e)
                                        .is_some_and(|s| s.is::<io::Error>())
                            };
                            if let Some(unsent) = e.take_message() {
                                if kept.take().is_none() {
                                    return Err(failure(state));
                                }
                                request = unsent;
                                continue;
                            }
                            let Some((method, uri, headers)) =
                                again.take().filter(|_| used && closed(e.error()))
                            else {
                                return Err(failure(state));
                            };
                            let body = ForwardBody::new(None, Rest::End, None);
                            request = Request::new(body);
                            *request.method_mut() = method;
                            *request.uri_mut() = uri;
                            *request.headers_mut() = headers;
                            kept = None;
                            continue;
                        }
                    }
                }
                Lease::H2(active, conn) => {
                    let mut send = conn.send.clone();
                    match send.try_send_request(request).await {
                        Ok(response) => {
                            let lease = Lease::H2(active, conn);
                            let answer = answer(response, lease, over, websocket).await?;
                            return Ok((answer, addr));
                        }
                        Err(e) => e,
                    }
                }
            };
            let mut error = error;
            match error.take_message() {
                Some(unsent) if kept.is_some() => {
                    request = unsent;
                    kept = None;
                }
                _ => return Err(failure(state)),
            }
        }
    }

    async fn connection(
        &self,
        way: &Exchange<'_>,
        kept: Option<Duration>,
    ) -> Result<(Lease, SocketAddr), SendError> {
        let backend = way.backend;
        let endpoints = backend.endpoints.load_full();
        if endpoints.is_empty() {
            return Err(SendError::NoEndpoints);
        }
        let start = backend.next.fetch_add(1, Ordering::Relaxed);
        for attempt in 0..way.attempts as usize {
            let next = endpoints[start.wrapping_add(attempt) % endpoints.len()];
            let addr = way.first.filter(|_| attempt == 0).unwrap_or(next);
            let opened =
                tokio::time::timeout(self.options.connect_timeout, self.open(backend, addr, kept));
            if let Ok(Ok(lease)) = opened.await {
                return Ok((lease, addr));
            }
        }
        Err(SendError::Connect)
    }

    async fn open(
        &self,
        backend: &Backend,
        addr: SocketAddr,
        kept: Option<Duration>,
    ) -> io::Result<Lease> {
        match backend.protocol {
            BackendProtocol::Http1 if self.options.reuse_http1 => {
                let slot = self.slot(backend.key(addr));
                let conn = match kept.and_then(|within| slot.take_h1(within)) {
                    Some(conn) => conn,
                    None => self.open_h1(backend, addr).await?,
                };
                Ok(Lease::H1 {
                    active: conn.activity.enter(),
                    conn,
                    reuse: Some((slot, self.options.max_idle_http1)),
                })
            }
            BackendProtocol::Http1 => {
                let conn = self.open_h1(backend, addr).await?;
                Ok(Lease::H1 {
                    active: conn.activity.enter(),
                    conn,
                    reuse: None,
                })
            }
            BackendProtocol::Http2 => {
                let slot = self.slot(backend.key(addr));
                let streams = self.options.http2_streams.max(1);
                if kept.is_some()
                    && let Some((conn, active)) = slot.take_h2(streams)
                {
                    return Ok(Lease::H2(active, conn));
                }
                let _one = slot.connecting.lock().await;
                if kept.is_some()
                    && let Some((conn, active)) = slot.take_h2(streams)
                {
                    return Ok(Lease::H2(active, conn));
                }
                let conn = Arc::new(self.open_h2(backend, addr).await?);
                lock(&slot.h2).push(Arc::clone(&conn));
                Ok(Lease::H2(conn.activity.enter(), conn))
            }
        }
    }

    async fn stream(&self, backend: &Backend, addr: SocketAddr) -> io::Result<Box<dyn Io>> {
        let stream = self.connector.connect(addr).await?;
        let Some((tls, config)) = &backend.tls else {
            return Ok(stream);
        };
        let stream = tokio_rustls::TlsConnector::from(Arc::clone(config))
            .connect(tls.server_name.clone(), stream)
            .await?;
        let chosen = stream.get_ref().1.alpn_protocol();
        let fits = match backend.protocol {
            BackendProtocol::Http1 => chosen.is_none_or(|p| p == b"http/1.1"),
            BackendProtocol::Http2 => chosen == Some(b"h2"),
        };
        if !fits {
            return Err(io::Error::other("the backend chose another protocol"));
        }
        Ok(Box::new(stream))
    }

    async fn open_h1(&self, backend: &Backend, addr: SocketAddr) -> io::Result<H1Conn> {
        let io = HalfDead {
            io: self.stream(backend, addr).await?,
            write_failed: false,
        };
        let (send, conn) = http1::Builder::new()
            .max_buf_size(H1_BUFFER)
            .max_headers(MAX_RESPONSE_HEADERS)
            .handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        let activity = Activity::new();
        let (watch, idle) = (Arc::clone(&activity), self.options.idle_timeout_http1);
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = conn.with_upgrades() => {}
                () = watch.unused_for(idle) => {}
            }
        });
        Ok(H1Conn {
            send,
            used: false,
            activity,
            task: AbortOnDrop(task),
        })
    }

    async fn open_h2(&self, backend: &Backend, addr: SocketAddr) -> io::Result<H2Conn> {
        let io = self.stream(backend, addr).await?;
        let token = CancellationToken::new();
        let streams = u32::try_from(self.options.http2_streams).unwrap_or(u32::MAX);
        let window = streams.saturating_mul(H2_STREAM_WINDOW);
        let window = window.clamp(H2_CONNECTION_WINDOW, i32::MAX as u32);
        let (send, conn) = http2::Builder::new(Tasks(token.clone()))
            .timer(TokioTimer::new())
            .initial_stream_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(window)
            .max_send_buf_size(H2_SEND_BUFFER)
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        let activity = Activity::new();
        let (watch, idle) = (Arc::clone(&activity), self.options.idle_timeout);
        let most = Arc::new(AtomicUsize::new(usize::MAX));
        let told = Arc::clone(&most);
        let task = tokio::spawn(async move {
            tokio::pin!(conn);
            let conn = std::future::poll_fn(|cx| {
                let ended = conn.as_mut().poll(cx).map(|_| ());
                told.store(conn.current_max_send_streams(), Ordering::Release);
                ended
            });
            tokio::select! {
                () = conn => {}
                () = watch.unused_for(idle) => {}
            }
        });
        Ok(H2Conn {
            send,
            activity,
            most,
            _tasks: token.drop_guard(),
            _task: AbortOnDrop(task),
        })
    }
}

/// Whether a header has a login scheme that belongs to the connection instead of the request
/// (NTLM, Negotiate). Another client must never get such a connection.
fn has_connection_login(headers: &HeaderMap, name: &HeaderName) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.as_bytes().split(|b| *b == b',').any(|part| {
            let part = part.trim_ascii();
            let end = part.iter().position(|b| b" \t=".contains(b));
            let scheme = &part[..end.unwrap_or(part.len())];
            [&b"ntlm"[..], b"negotiate", b"nego2"]
                .iter()
                .any(|s| scheme.eq_ignore_ascii_case(s))
        })
    })
}

/// Whether a response that cannot have a body has the headers of one. A backend that also sends
/// it would put it in front of the next response.
fn announces_missing_body<B>(response: &Response<B>) -> bool {
    matches!(
        response.status(),
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    ) && (response.headers().contains_key(header::TRANSFER_ENCODING)
        || response
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.as_bytes() != b"0"))
}

fn failure(state: &BodyState) -> SendError {
    match state.failure() {
        Some(e) => SendError::Client(e),
        None => SendError::Backend,
    }
}

async fn answer(
    mut response: Response<Incoming>,
    mut lease: Lease,
    over: DropGuard,
    websocket: bool,
) -> Result<Answer, SendError> {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let accepted = response
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let Lease::H1 { conn, .. } = lease else {
            return Err(SendError::Backend);
        };
        if !websocket || !accepted {
            return Err(SendError::Backend);
        }
        let io = hyper::upgrade::on(&mut response)
            .await
            .map_err(|_| SendError::Backend)?;
        let upgraded = Upgraded {
            io: TokioIo::new(io),
            _task: conn.task,
        };
        return Ok(Answer::Upgraded(response.map(|_| ()), upgraded));
    }
    if let Lease::H1 { reuse, .. } = &mut lease
        && (announces_missing_body(&response)
            || has_connection_login(response.headers(), &header::WWW_AUTHENTICATE))
    {
        *reuse = None;
    }
    Ok(Answer::Response(response.map(|incoming| BackendBody {
        incoming,
        ended: false,
        lease: Some(lease),
        _over: over,
    })))
}

/// Builds the backend request. hyper writes the framing header from the size of the body, except
/// the `Content-Length: 0` of an empty body and the `Transfer-Encoding` of one without a size.
fn build(
    request: Outgoing,
    selected: &Selected,
    reference: Option<&WeightedBackend>,
    backend: &Backend,
    over: &CancellationToken,
) -> Result<Request<ForwardBody>, SendError> {
    let Outgoing {
        head,
        mut headers,
        mut body,
        state: _,
    } = request;
    let (authority, target) = selected.backend_target(&head);
    selected.request_headers(reference, &mut headers);
    // Nothing above can add these; a second pass keeps that true if it ever changes.
    strip_hop_by_hop(&mut headers).map_err(|_| SendError::Backend)?;
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::EXPECT);
    let method = head.method.clone();
    let uri = match backend.protocol {
        BackendProtocol::Http1 => target,
        BackendProtocol::Http2 => {
            let scheme = if backend.tls.is_some() {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{authority}{target}")
        }
    };
    if backend.protocol == BackendProtocol::Http1 {
        let host = HeaderValue::from_str(&authority).map_err(|_| SendError::Backend)?;
        headers.insert(header::HOST, host);
        if head.websocket {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        }
    } else if head.te_trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    let declared_empty = head.content_length == Some(0)
        || matches!(method, Method::POST | Method::PUT | Method::PATCH);
    body.end_with(over.clone().cancelled_owned());
    if declared_empty && body.is_end_stream() {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    } else if backend.protocol == BackendProtocol::Http1
        && !body.is_end_stream()
        && body.size_hint().exact().is_none()
    {
        // hyper drops the body of a GET without a length unless this is set.
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .version(match backend.protocol {
            BackendProtocol::Http1 => Version::HTTP_11,
            BackendProtocol::Http2 => Version::HTTP_2,
        })
        .body(body)
        .map_err(|_| SendError::Backend)?;
    *request.headers_mut() = headers;
    Ok(request)
}

/// Keeps a response readable after the backend stopped reading the request: once a write
/// failed, further output is thrown away and only the read side decides.
struct HalfDead {
    io: Box<dyn Io>,
    write_failed: bool,
}

impl AsyncRead for HalfDead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for HalfDead {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.write_failed {
            match std::task::ready!(Pin::new(&mut self.io).poll_write(cx, buf)) {
                Ok(n) if n > 0 => return Poll::Ready(Ok(n)),
                _ => self.write_failed = true,
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_failed && std::task::ready!(Pin::new(&mut self.io).poll_flush(cx)).is_err() {
            self.write_failed = true;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_failed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
