//! HTTP/3 over QUIC.
//!
//! [`Proxy::serve_quic`] takes a UDP socket and does what the caller does itself for TCP: it
//! accepts connections and speaks TLS. Requests then go the same way as those of HTTP/2, with
//! the same limits of heads, the same routes and the same inspection.
//!
//! Requests are never taken from the first flight of a resumed connection (0-RTT), because they
//! could be replayed. A connection stays with the address it was opened from: the client address
//! was decided with it. Extended `CONNECT`, and with it WebSocket over HTTP/3, is not offered.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::server::{RequestResolver, RequestStream};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::{Body, Frame};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig, VarInt};
use rustls::ServerConfig;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::body::{BodyError, ClientBody, ReplyBody, Source};
use crate::canonical::{ConnectionInfo, RawRequest, TlsScope};
use crate::framing::{Reject, content_length, expects_continue, forbidden_trailer};
use crate::headers::head_size;
use crate::inspect::Reservation;
use crate::proxy::{Listener, Outcome, Proxy};
use crate::quic::{self, Counter, Delivery, RecvStream, SendStream, Ticket};

/// A piece of a response body the client has to take within the time limit.
const PIECE: usize = 16 * 1024;
/// What the QUIC state of a connection takes besides windows.
const CONNECTION: u64 = 64 * 1024;
/// A client that waits for a slow backend sends nothing by itself.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Time for the client to close a connection that is over.
const LINGER: Duration = Duration::from_secs(1);

/// Limits of [`Proxy::serve_quic`]. The field section is bounded by
/// [`HeadLimits`](crate::HeadLimits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http3Options {
    /// Connections at a time; more are refused.
    pub max_connections: usize,
    /// Handshakes at a time; packets that would start another one are dropped.
    pub max_handshakes: usize,
    /// From this many handshakes on, a client must first prove its address (Retry). With 0 it
    /// always must.
    pub retry_from: usize,
    /// Concurrent requests of a connection.
    pub max_concurrent_streams: u32,
    /// Flow-control window of a stream.
    pub stream_window: u32,
    /// Flow-control window of the connection.
    pub connection_window: u32,
    /// Response bytes of a connection that are sent or wait and are not confirmed.
    pub max_send_buffer: u32,
    /// Requests the client may break off beyond those that were answered; more end the
    /// connection.
    pub max_client_resets: u32,
}

impl Default for Http3Options {
    fn default() -> Self {
        Http3Options {
            max_connections: 1000,
            max_handshakes: 256,
            retry_from: 32,
            max_concurrent_streams: 100,
            stream_window: 64 * 1024,
            connection_window: 256 * 1024,
            max_send_buffer: 512 * 1024,
            max_client_resets: 200,
        }
    }
}

/// Offers HTTP/3 in the responses of a TCP listener with TLS (`Alt-Svc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltSvc {
    /// The UDP port as clients reach it.
    pub port: u16,
    /// How long a client may remember it.
    pub max_age: Duration,
}

impl AltSvc {
    pub(crate) fn header(&self) -> Option<HeaderValue> {
        let text = format!("h3=\":{}\"; ma={}", self.port, self.max_age.as_secs());
        HeaderValue::from_str(&text).ok()
    }
}

/// The caller's say on QUIC connections. It must not block.
pub trait QuicAdmission: Send + Sync + 'static {
    /// Asked before the handshake of a client. `None` refuses it; the value is dropped when the
    /// connection has ended, for limits per address.
    fn accept(&self, peer: SocketAddr) -> Option<Reservation> {
        let _ = peer;
        Some(Box::new(()))
    }

    /// The hosts a connection may be used for, from the name in its handshake
    /// ([`ConnectionInfo::tls_scope`]).
    fn tls_scope(&self, server_name: Option<&str>) -> Option<TlsScope> {
        let _ = server_name;
        None
    }
}

/// Admits every connection for every host.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdmitAll;

impl QuicAdmission for AdmitAll {}

/// Counts a handshake while it lives.
struct Handshake(Arc<AtomicUsize>);

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn server_config(
    tls: &ServerConfig,
    listener: &Listener,
    o: &Http3Options,
) -> io::Result<quinn::ServerConfig> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    tls.send_half_rtt_data = false;
    let crypto = QuicServerConfig::try_from(tls);
    let crypto = crypto.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let timeouts = &listener.options.timeouts;
    // The proxy ends idle connections itself; this is for clients that vanished.
    let quiet = timeouts.idle.max(timeouts.stream_idle) + LINGER;
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(o.max_concurrent_streams.into())
        // Control, QPACK encoder and decoder, and some of unknown types.
        .max_concurrent_uni_streams(8_u32.into())
        .stream_receive_window(o.stream_window.into())
        .receive_window(o.connection_window.into())
        .send_window(o.max_send_buffer.into())
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some((quiet / 3).min(KEEP_ALIVE)))
        .max_idle_timeout(IdleTimeout::try_from(quiet).ok());
    config
        .transport_config(Arc::new(transport))
        .migration(false)
        .max_incoming(o.max_handshakes.max(1))
        .incoming_buffer_size(16 * 1024)
        .incoming_buffer_size_total(16 * 1024 * o.max_handshakes.max(1) as u64);
    Ok(config)
}

impl Proxy {
    /// Serves HTTP/3 on `socket` until `drain` is cancelled and requests in progress are done
    /// or [`Timeouts::drain`](crate::Timeouts::drain) is over. Dropping the future closes every
    /// connection at once.
    ///
    /// `tls` needs TLS 1.3 with `TLS13_AES_128_GCM_SHA256`; the protocols for ALPN are set
    /// here. Each connection reserves its windows from the [`MemoryBudget`](crate::MemoryBudget)
    /// and is refused without them.
    pub async fn serve_quic(
        &self,
        socket: UdpSocket,
        tls: &ServerConfig,
        listener: Arc<Listener>,
        options: Http3Options,
        admission: Arc<dyn QuicAdmission>,
        drain: CancellationToken,
    ) -> io::Result<()> {
        socket.set_nonblocking(true)?;
        let config = server_config(tls, &listener, &options)?;
        let runtime = Arc::new(TokioRuntime);
        let endpoint =
            quinn::Endpoint::new(EndpointConfig::default(), Some(config), socket, runtime)?;
        let local_port = endpoint.local_addr()?.port();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let mut connections = JoinSet::new();
        loop {
            let incoming = tokio::select! {
                biased;
                () = drain.cancelled() => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                incoming = endpoint.accept() => incoming,
            };
            let Some(incoming) = incoming else {
                return Err(io::Error::other("the QUIC endpoint is closed"));
            };
            let running = handshakes.load(Ordering::Acquire);
            if running >= options.max_handshakes {
                incoming.ignore();
                continue;
            }
            if running >= options.retry_from && !incoming.remote_address_validated() {
                // It only fails for a validated address.
                let _ = incoming.retry();
                continue;
            }
            let peer = incoming.remote_address();
            let windows = u64::from(options.connection_window) + u64::from(options.max_send_buffer);
            let held = (connections.len() < options.max_connections)
                .then(|| admission.accept(peer))
                .flatten()
                .zip(self.budget().try_reserve(windows + CONNECTION));
            let Some(held) = held else {
                incoming.refuse();
                continue;
            };
            handshakes.fetch_add(1, Ordering::AcqRel);
            let handshake = Handshake(Arc::clone(&handshakes));
            let serving = Serving {
                proxy: self.clone(),
                listener: Arc::clone(&listener),
                options,
                drain: drain.clone(),
            };
            let admission = Arc::clone(&admission);
            connections.spawn(async move {
                let _held = held;
                let timeout = serving.listener.options.timeouts.head;
                let connected = async { incoming.accept().ok()?.await.ok() };
                let connected = tokio::time::timeout(timeout, connected).await;
                drop(handshake);
                let Ok(Some(quic)) = connected else {
                    return;
                };
                let data = quic.handshake_data();
                let data =
                    data.and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
                let name = data.and_then(|d| d.server_name);
                let conn = ConnectionInfo {
                    peer,
                    local_port,
                    tls: true,
                    tls_scope: admission.tls_scope(name.as_deref()),
                };
                serving.connection(quic, Arc::new(conn)).await;
            });
        }
        // Nobody new; those who are here get the drain time from their own loops.
        while !connections.is_empty() {
            tokio::select! {
                _ = connections.join_next() => {}
                Some(incoming) = endpoint.accept() => incoming.refuse(),
            }
        }
        endpoint.close(quic_code(Code::H3_NO_ERROR), b"");
        let _ = tokio::time::timeout(LINGER, endpoint.wait_idle()).await;
        Ok(())
    }
}

fn quic_code(code: Code) -> VarInt {
    VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX)
}

enum StreamEnd {
    Answered,
    Reset,
}

type Server = h3::server::Connection<quic::Connection, Bytes>;
type Resolver = RequestResolver<quic::Connection, Bytes>;
type Responder = RequestStream<SendStream<Bytes>, Bytes>;

/// Tells the client to open no more streams.
async fn goaway(h3: &mut Server) -> bool {
    let sent = tokio::time::timeout(LINGER, h3.shutdown(0)).await;
    matches!(sent, Ok(Ok(())))
}

/// What the connections of an endpoint share.
#[derive(Clone)]
struct Serving {
    proxy: Proxy,
    listener: Arc<Listener>,
    options: Http3Options,
    drain: CancellationToken,
}

impl Serving {
    async fn connection(self, quic: quinn::Connection, conn: Arc<ConnectionInfo>) {
        let options = &self.listener.options;
        let max_head = options.limits.max_bytes;
        let counter = Counter::default();
        let transport = quic::Connection::new(quic.clone(), max_head, Arc::clone(&counter));
        let mut builder = h3::server::builder();
        builder
            .max_field_section_size(max_head as u64)
            .max_buffered_extension_streams(0)
            .send_grease(false);
        let built = builder.build::<_, Bytes>(transport);
        let Ok(Ok(mut h3)) = tokio::time::timeout(options.timeouts.head, built).await else {
            return;
        };
        // The tasks end with this function.
        let mut streams: JoinSet<StreamEnd> = JoinSet::new();
        let mut resets = 0_u32;
        let mut stop_at: Option<Instant> = None;
        let mut idle_since = Instant::now();
        let mut accepting = true;
        loop {
            if stop_at.is_some() && streams.is_empty() {
                // The client has every response and a GOAWAY, so it closes the connection.
                let _ = tokio::time::timeout(LINGER, quic.closed()).await;
                return;
            }
            let until = match stop_at {
                Some(at) => Some(at),
                None if streams.is_empty() => Some(idle_since + options.timeouts.idle),
                None => None,
            };
            let timer = async {
                match until {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = self.drain.cancelled(), if stop_at.is_none() => {
                    if !goaway(&mut h3).await {
                        return;
                    }
                    stop_at = Some(Instant::now() + options.timeouts.drain);
                }
                () = timer => {
                    if stop_at.is_some() || !goaway(&mut h3).await {
                        return;
                    }
                    stop_at = Some(Instant::now() + options.timeouts.head);
                }
                Some(end) = streams.join_next(), if !streams.is_empty() => {
                    idle_since = Instant::now();
                    match end {
                        Ok(StreamEnd::Answered) => resets = resets.saturating_sub(1),
                        _ => resets += 1,
                    }
                    if resets > self.options.max_client_resets {
                        quic.close(quic_code(Code::H3_EXCESSIVE_LOAD), b"");
                        return;
                    }
                }
                accepted = h3.accept(), if accepting => {
                    let resolver = match accepted {
                        Ok(Some(resolver)) => resolver,
                        // The client opens no more; what it asked for may still be on its way.
                        Ok(None) => {
                            accepting = false;
                            let end = Instant::now() + options.timeouts.drain;
                            stop_at.get_or_insert(end);
                            continue;
                        }
                        Err(_) => return,
                    };
                    let Some(ticket) = quic::take(&counter) else {
                        return;
                    };
                    // The head, as it arrives and in canonical form, and what comes with it.
                    let share = 2 * max_head as u64 + u64::from(self.options.stream_window);
                    let Some(held) = self.proxy.budget().try_reserve(share) else {
                        // Not even the head was read, so the client may repeat any request.
                        ticket.reject();
                        continue;
                    };
                    let (me, conn) = (self.clone(), Arc::clone(&conn));
                    streams.spawn(me.stream(held, conn, resolver, ticket));
                }
            }
        }
    }

    async fn stream(
        self,
        mut held: Reservation,
        conn: Arc<ConnectionInfo>,
        resolver: Resolver,
        mut ticket: Ticket,
    ) -> StreamEnd {
        let timeouts = &self.listener.options.timeouts;
        let resolved = tokio::time::timeout(timeouts.head, resolver.resolve_request()).await;
        let Ok(Ok((request, stream))) = resolved else {
            return StreamEnd::Reset;
        };
        ticket.head_done();
        let target = request.uri().path_and_query();
        let target = target.map_or(0, |p| p.as_str().len());
        let share = 2 * head_size(request.headers(), target) + PIECE;
        // Less than before, so there is room as soon as the first reservation is gone.
        drop(std::mem::replace(&mut held, Box::new(())));
        let held = self.proxy.budget().try_reserve(share as u64);

        let head_only = request.method() == Method::HEAD;
        let (mut send, recv) = stream.split();
        let Some(_held) = held else {
            let response = self.proxy.overloaded(request.headers());
            return match answer(&mut send, response, true, timeouts.stream_idle).await {
                Ok(()) => StreamEnd::Answered,
                Err(_) => StreamEnd::Reset,
            };
        };
        let (go, mut wants_continue) = oneshot::channel();
        let exchange = self.exchange(&conn, request, recv, go);
        tokio::pin!(exchange);
        let mut waiting = true;
        let response = loop {
            tokio::select! {
                biased;
                _ = &mut ticket.delivery => return StreamEnd::Reset,
                asked = &mut wants_continue, if waiting => {
                    waiting = false;
                    if asked.is_ok() {
                        let mut interim = Response::new(());
                        *interim.status_mut() = StatusCode::CONTINUE;
                        let _ = send.send_response(interim).await;
                    }
                }
                response = &mut exchange => break response,
            }
        };
        let stall = response.body().stall.unwrap_or(timeouts.stream_idle);
        let sending = answer(&mut send, response, head_only, stall);
        let sent = tokio::select! {
            biased;
            sent = sending => sent,
            _ = &mut ticket.delivery => return StreamEnd::Reset,
        };
        match sent {
            Ok(()) => {}
            Err(Unsent::Body) => {
                send.stop_stream(Code::H3_INTERNAL_ERROR);
                return StreamEnd::Answered;
            }
            Err(Unsent::Client) => {
                send.stop_stream(Code::H3_REQUEST_CANCELLED);
                return StreamEnd::Reset;
            }
        }
        // The connection must not be closed while parts of the response are on their way.
        match tokio::time::timeout(stall, &mut ticket.delivery).await {
            Ok(Delivery::Complete) => StreamEnd::Answered,
            _ => StreamEnd::Reset,
        }
    }

    async fn exchange(
        &self,
        conn: &ConnectionInfo,
        request: Request<()>,
        recv: RequestStream<RecvStream, Bytes>,
        go: oneshot::Sender<()>,
    ) -> Response<ReplyBody> {
        let options = &self.listener.options;
        let checked = crate::h2::check(&request, &options.limits)
            .and_then(|()| content_length(request.headers(), false))
            .and_then(|length| Ok((length, expects_continue(request.headers())?)));
        let (length, expects) = match checked {
            Ok(v) => v,
            Err(reject) => return self.proxy.reject(reject),
        };
        let mut body = RequestBody::new(recv);
        // The end of the stream may come in a later packet than the head. Only a request that
        // rarely has a body waits for it.
        let method = request.method();
        let bodiless = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let peeked = if bodiless && length.is_none() && !expects {
            let peek = tokio::time::timeout(options.timeouts.head, body.peek()).await;
            match peek {
                Ok(peeked) => peeked,
                Err(_) => return self.proxy.refuse(StatusCode::REQUEST_TIMEOUT),
            }
        } else {
            body.peek_now().await
        };
        let has_body = match peeked {
            Ok(has_body) => has_body,
            Err(_) => return self.proxy.reject(Reject::LengthMismatch),
        };
        if !has_body && length.is_some_and(|n| n > 0) {
            return self.proxy.reject(Reject::LengthMismatch);
        }
        let source = if has_body {
            Source::H3(Box::new(body))
        } else {
            Source::Empty
        };
        let idle = options.timeouts.stream_idle;
        let body = ClientBody::new(source, length, idle, expects.then_some(go));
        let (parts, ()) = request.into_parts();
        let target = parts.uri.path_and_query();
        let raw = RawRequest {
            method: parts.method,
            target: target.map_or_else(String::new, |p| p.as_str().to_owned()),
            authority: parts.uri.authority().map(|a| a.as_str().to_owned()),
            version: Version::HTTP_3,
            headers: parts.headers,
            content_length: length,
            has_body,
            websocket: false,
        };
        match self.proxy.handle(&self.listener, conn, raw, body).await {
            Outcome::Reply(response) => response,
            Outcome::Tunnel(..) => self.proxy.reject(Reject::Upgrade),
        }
    }
}

/// The body of a request as the library delivers it.
pub(crate) struct RequestBody {
    stream: RequestStream<RecvStream, Bytes>,
    first: Option<Bytes>,
    data_done: bool,
}

impl RequestBody {
    fn new(stream: RequestStream<RecvStream, Bytes>) -> Self {
        RequestBody {
            stream,
            first: None,
            data_done: false,
        }
    }

    fn poll_peek(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<bool, BodyError>> {
        let first = std::task::ready!(self.poll_data(cx));
        Poll::Ready(match first {
            Some(Ok(data)) => {
                self.first = Some(data);
                Ok(true)
            }
            Some(Err(e)) => Err(e),
            None => Ok(false),
        })
    }

    /// Whether there is a body.
    async fn peek(&mut self) -> Result<bool, BodyError> {
        std::future::poll_fn(|cx| self.poll_peek(cx)).await
    }

    /// The same, but what is not known yet counts as a body.
    async fn peek_now(&mut self) -> Result<bool, BodyError> {
        std::future::poll_fn(|cx| match self.poll_peek(cx) {
            Poll::Ready(peeked) => Poll::Ready(peeked),
            Poll::Pending => Poll::Ready(Ok(true)),
        })
        .await
    }

    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Bytes, BodyError>>> {
        if let Some(data) = self.first.take() {
            return Poll::Ready(Some(Ok(data)));
        }
        if self.data_done {
            return Poll::Ready(None);
        }
        let data = std::task::ready!(self.stream.poll_recv_data(cx));
        Poll::Ready(match data {
            Ok(Some(mut data)) => Some(Ok(data.copy_to_bytes(data.remaining()))),
            Ok(None) => {
                self.data_done = true;
                None
            }
            Err(_) => Some(Err(BodyError::Aborted)),
        })
    }

    pub(crate) fn poll_next(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(data) = std::task::ready!(self.poll_data(cx)) {
            return Poll::Ready(Some(data.map(Frame::data)));
        }
        let trailers = std::task::ready!(self.stream.poll_recv_trailers(cx));
        Poll::Ready(match trailers {
            Ok(None) => None,
            Ok(Some(t)) if t.keys().any(forbidden_trailer) => {
                Some(Err(BodyError::Rejected(Reject::Chunk)))
            }
            Ok(Some(t)) => Some(Ok(Frame::trailers(t))),
            Err(_) => Some(Err(BodyError::Aborted)),
        })
    }
}

/// Why a response was not sent to its end.
enum Unsent {
    /// The body broke off.
    Body,
    /// The client is gone or takes nothing.
    Client,
}

async fn answer(
    send: &mut Responder,
    response: Response<ReplyBody>,
    head_only: bool,
    stall: Duration,
) -> Result<(), Unsent> {
    async fn within<T, E>(
        stall: Duration,
        sending: impl Future<Output = Result<T, E>>,
    ) -> Result<T, Unsent> {
        let sent = tokio::time::timeout(stall, sending).await;
        sent.ok().and_then(Result::ok).ok_or(Unsent::Client)
    }
    let (mut parts, mut body) = response.into_parts();
    let end = head_only || body.is_end_stream();
    if let (false, Some(n)) = (end, body.size_hint().exact()) {
        parts.headers.insert(header::CONTENT_LENGTH, n.into());
    }
    let head = Response::from_parts(parts, ());
    within(stall, send.send_response(head)).await?;
    if end {
        return within(stall, send.finish()).await;
    }
    loop {
        let frame = match body.next().await {
            None => break,
            Some(Err(_)) => return Err(Unsent::Body),
            Some(Ok(frame)) => frame,
        };
        match frame.into_data() {
            Ok(mut data) => {
                while !data.is_empty() {
                    let piece = data.split_to(data.len().min(PIECE));
                    within(stall, send.send_data(piece)).await?;
                }
            }
            Err(frame) => {
                let trailers = frame.into_trailers().unwrap_or_else(|_| HeaderMap::new());
                within(stall, send.send_trailers(trailers)).await?;
                break;
            }
        }
    }
    within(stall, send.finish()).await
}
