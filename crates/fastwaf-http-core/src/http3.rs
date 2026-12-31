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
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn::{
    EndpointConfig, IdleTimeout, NoneTokenLog, TokioRuntime, TransportConfig,
    ValidationTokenConfig, VarInt,
};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::body::{BodyError, ClientBody, ReplyBody, Source, Stall};
use crate::canonical::{ConnectionInfo, RawRequest, TlsScope};
use crate::framing::{Reject, content_length, expects_continue, forbidden_trailer};
use crate::headers::head_size;
use crate::inspect::{MemoryBudget as _, Reservation};
use crate::proxy::{Listener, Outcome, Proxy};
use crate::quic::{self, Allowance, Counter, Delivery, RecvStream, SendStream, Ticket};

/// A piece of a response body the client has to take within the time limit.
const PIECE: usize = 16 * 1024;
/// What the QUIC state of a connection takes besides windows.
const CONNECTION: u64 = 64 * 1024;
/// A client that waits for a slow backend sends nothing by itself.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// How often the traffic of a connection with open requests is reported.
const METER: Duration = Duration::from_secs(1);
/// Time for the client to close a connection that is over.
const LINGER: Duration = Duration::from_secs(1);

/// Limits of a UDP socket for [`Proxy::serve_quic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicLimits {
    /// Connections at a time; more are refused.
    pub max_connections: usize,
    /// Handshakes at a time; packets that would start another one are dropped.
    pub max_handshakes: usize,
    /// From this many handshakes on, a client must first prove its address (Retry). With 0 it
    /// always must.
    pub retry_from: usize,
}

impl Default for QuicLimits {
    fn default() -> Self {
        QuicLimits {
            max_connections: 1000,
            max_handshakes: 256,
            retry_from: 32,
        }
    }
}

/// Limits of one HTTP/3 connection. The field section is bounded by
/// [`HeadLimits`](crate::HeadLimits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http3Options {
    /// Time for the handshake.
    pub handshake_timeout: Duration,
    /// A client from which nothing at all came for this long has vanished. It should not be
    /// shorter than the idle limits of the [`Listener`].
    pub max_silence: Duration,
    /// Concurrent requests.
    pub max_concurrent_streams: u32,
    /// Flow-control window of a stream.
    pub stream_window: u32,
    /// Flow-control window of the connection.
    pub connection_window: u32,
    /// Response bytes that are sent or wait and are not confirmed.
    pub max_send_buffer: u32,
    /// Requests the client may break off beyond those that were answered; more end the
    /// connection.
    pub max_client_resets: u32,
    /// [`ListenerOptions::client_memory_percent`](crate::ListenerOptions::client_memory_percent)
    /// for the windows of the connection.
    pub client_memory_percent: Option<u8>,
}

impl Default for Http3Options {
    fn default() -> Self {
        Http3Options {
            handshake_timeout: Duration::from_secs(10),
            max_silence: Duration::from_secs(61),
            max_concurrent_streams: 100,
            stream_window: 64 * 1024,
            connection_window: 256 * 1024,
            max_send_buffer: 512 * 1024,
            max_client_resets: 200,
            client_memory_percent: None,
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
    /// Asked before the handshake of a client. Unless `validated`, the address may be forged.
    fn accept(&self, peer: SocketAddr, validated: bool) -> QuicDecision;
}

/// What becomes of a client before its handshake.
pub enum QuicDecision {
    /// It is refused.
    Refuse,
    /// It must first prove its address. It is refused when it has done so already.
    Retry,
    /// Its handshake begins.
    Serve(Box<QuicGuest>),
}

/// A client whose handshake may begin.
pub struct QuicGuest {
    /// Certificates and the rules for those of clients. It needs TLS 1.3 with
    /// `TLS13_AES_128_GCM_SHA256`; the protocols for ALPN are set by the proxy.
    pub tls: Arc<ServerConfig>,
    /// Limits of the connection.
    pub options: Http3Options,
    /// Asks the connection to end: requests in progress are done or
    /// [`Timeouts::drain`](crate::Timeouts::drain) is over.
    pub drain: CancellationToken,
    /// Ends the connection at once, also during the handshake.
    pub kill: CancellationToken,
    /// Called when the handshake is done; dropped when it fails. `None` closes the connection
    /// before a request is read.
    pub ready: Box<dyn FnOnce(QuicPeer) -> Option<QuicSite> + Send>,
}

/// What a client showed in its handshake.
#[derive(Clone, Debug, Default)]
pub struct QuicPeer {
    /// The name it asked for.
    pub server_name: Option<String>,
    /// Its certificate, verified by the TLS configuration, and those above it. For a resumed
    /// session they are from its first handshake.
    pub certificates: Vec<CertificateDer<'static>>,
}

/// Called with the bytes received and sent since the last call. There are calls while requests
/// are open, and when one begins or ends.
pub type QuicTraffic = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Where a connection is served.
pub struct QuicSite {
    /// The listener.
    pub listener: Arc<Listener>,
    /// The hosts it may be used for ([`ConnectionInfo::tls_scope`]).
    pub tls_scope: Option<TlsScope>,
    /// Is told about traffic.
    pub traffic: Option<QuicTraffic>,
    /// Dropped when the connection has ended.
    pub held: Reservation,
}

/// Counts a handshake while it lives.
struct Handshake(Arc<AtomicUsize>);

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Has no certificate: every connection gets a configuration of its own.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesServerCert for NoCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

fn unusable(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

fn server_config(tls: &ServerConfig, o: &Http3Options) -> io::Result<quinn::ServerConfig> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    tls.send_half_rtt_data = false;
    let crypto = QuicServerConfig::try_from(tls).map_err(unusable)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut tokens = ValidationTokenConfig::default();
    tokens.sent(0).log(Arc::new(NoneTokenLog));
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(o.max_concurrent_streams.into())
        // Control, QPACK encoder and decoder, and some of unknown types.
        .max_concurrent_uni_streams(8_u32.into())
        .stream_receive_window(o.stream_window.into())
        .receive_window(o.connection_window.into())
        .send_window(o.max_send_buffer.into())
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some((o.max_silence / 3).min(KEEP_ALIVE)))
        .max_idle_timeout(IdleTimeout::try_from(o.max_silence).ok());
    config
        .transport_config(Arc::new(transport))
        .migration(false)
        // Only Retry proves an address: the keys of a configuration end with its connection.
        .validation_token_config(tokens);
    Ok(config)
}

fn endpoint(socket: UdpSocket, limits: &QuicLimits) -> io::Result<quinn::Endpoint> {
    socket.set_nonblocking(true)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(unusable)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertificate));
    let mut config = server_config(&tls, &Http3Options::default())?;
    let handshakes = limits.max_handshakes.max(1);
    config
        .max_incoming(handshakes)
        .incoming_buffer_size(16 * 1024)
        .incoming_buffer_size_total(16 * 1024 * handshakes as u64);
    let runtime = Arc::new(TokioRuntime);
    quinn::Endpoint::new(EndpointConfig::default(), Some(config), socket, runtime)
}

impl Proxy {
    /// Serves HTTP/3 on `socket` for the clients that `admission` lets in. After `stop` is
    /// cancelled no new client is served, and the future ends with the last connection.
    /// Dropping it closes every connection at once.
    ///
    /// Each connection reserves its windows from the [`MemoryBudget`](crate::MemoryBudget) and
    /// is refused without them.
    pub async fn serve_quic(
        &self,
        socket: UdpSocket,
        limits: QuicLimits,
        admission: Arc<dyn QuicAdmission>,
        stop: CancellationToken,
    ) -> io::Result<()> {
        let endpoint = endpoint(socket, &limits)?;
        let local_port = endpoint.local_addr()?.port();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let mut connections = JoinSet::new();
        loop {
            let incoming = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                incoming = endpoint.accept() => incoming,
            };
            let Some(incoming) = incoming else {
                return Err(io::Error::other("the QUIC endpoint is closed"));
            };
            let running = handshakes.load(Ordering::Acquire);
            if running >= limits.max_handshakes {
                incoming.ignore();
                continue;
            }
            let validated = incoming.remote_address_validated();
            if running >= limits.retry_from && !validated {
                // It only fails for a validated address.
                let _ = incoming.retry();
                continue;
            }
            if connections.len() >= limits.max_connections {
                incoming.refuse();
                continue;
            }
            let peer = incoming.remote_address();
            let guest = match admission.accept(peer, validated) {
                QuicDecision::Serve(guest) => guest,
                QuicDecision::Retry if !validated => {
                    let _ = incoming.retry();
                    continue;
                }
                QuicDecision::Retry | QuicDecision::Refuse => {
                    incoming.refuse();
                    continue;
                }
            };
            let o = &guest.options;
            let windows = u64::from(o.connection_window) + u64::from(o.max_send_buffer);
            let held = self
                .memory_of(o.client_memory_percent, peer.ip())
                .try_reserve(windows + CONNECTION);
            let (Some(held), Ok(config)) = (held, server_config(&guest.tls, &guest.options)) else {
                incoming.refuse();
                continue;
            };
            handshakes.fetch_add(1, Ordering::AcqRel);
            let handshake = Handshake(Arc::clone(&handshakes));
            let proxy = self.clone();
            connections.spawn(async move {
                let _held = held;
                let guest = *guest;
                let kill = guest.kill.clone();
                let connected = async { incoming.accept_with(Arc::new(config)).ok()?.await.ok() };
                let connected = tokio::select! {
                    quic = tokio::time::timeout(guest.options.handshake_timeout, connected) => {
                        quic.ok().flatten()
                    }
                    () = kill.cancelled() => None,
                };
                drop(handshake);
                let Some(quic) = connected else {
                    return;
                };
                let data = quic.handshake_data();
                let data = data.and_then(|d| d.downcast::<HandshakeData>().ok());
                let identity = quic.peer_identity();
                let identity = identity.and_then(|i| i.downcast::<Vec<CertificateDer>>().ok());
                let site = (guest.ready)(QuicPeer {
                    server_name: data.and_then(|d| d.server_name),
                    certificates: identity.map(|i| *i).unwrap_or_default(),
                });
                let Some(site) = site else {
                    quic.close(quic_code(Code::H3_REQUEST_REJECTED), b"");
                    return;
                };
                let conn = ConnectionInfo {
                    peer,
                    local_port,
                    tls: true,
                    tls_scope: site.tls_scope,
                    tls_fingerprint: None,
                };
                let _site = site.held;
                let serving = Serving {
                    proxy,
                    listener: site.listener,
                    options: guest.options,
                    drain: guest.drain,
                };
                let traffic = Meter {
                    quic: quic.clone(),
                    seen: (0, 0),
                    report: site.traffic,
                };
                tokio::select! {
                    () = serving.connection(quic.clone(), Arc::new(conn), traffic) => {}
                    () = kill.cancelled() => quic.close(quic_code(Code::H3_NO_ERROR), b""),
                }
            });
        }
        // Nobody new; those who are here end by their own signals.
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

/// Reports the traffic of a connection.
struct Meter {
    quic: quinn::Connection,
    seen: (u64, u64),
    report: Option<QuicTraffic>,
}

impl Meter {
    fn read(&mut self) {
        if let Some(report) = &self.report {
            let stats = self.quic.stats();
            let now = (stats.udp_rx.bytes, stats.udp_tx.bytes);
            report(
                now.0.saturating_sub(self.seen.0),
                now.1.saturating_sub(self.seen.1),
            );
            self.seen = now;
        }
    }

    /// The next time to read while requests are open.
    async fn tick(&self) {
        match self.report {
            Some(_) => tokio::time::sleep(METER).await,
            None => std::future::pending().await,
        }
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

/// What the requests of a connection share.
#[derive(Clone)]
struct Serving {
    proxy: Proxy,
    listener: Arc<Listener>,
    options: Http3Options,
    drain: CancellationToken,
}

impl Serving {
    async fn connection(
        self,
        quic: quinn::Connection,
        conn: Arc<ConnectionInfo>,
        mut traffic: Meter,
    ) {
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
                () = traffic.tick(), if !streams.is_empty() => traffic.read(),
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
                    traffic.read();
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
                    traffic.read();
                    // The head, as it arrives and in canonical form, and what comes with it.
                    let share = 2 * max_head as u64 + u64::from(self.options.stream_window);
                    let Some(held) = self.proxy.memory_of_peer(options, conn.peer.ip()).try_reserve(share) else {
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
        ticket.allowance.renew();
        let target = request.uri().path_and_query();
        let target = target.map_or(0, |p| p.as_str().len());
        // The last part is for trailers.
        let max_head = self.listener.options.limits.max_bytes;
        let share = 2 * head_size(request.headers(), target) + PIECE + max_head;
        // Less than before, so there is room as soon as the first reservation is gone.
        drop(std::mem::replace(&mut held, Box::new(())));
        let options = &self.listener.options;
        let memory = self.proxy.memory_of_peer(options, conn.peer.ip());
        let held = memory.try_reserve(share as u64);

        let head_only = request.method() == Method::HEAD;
        let (mut send, recv) = stream.split();
        let Some(_held) = held else {
            let seen = (request.method(), request.uri());
            let response = self.proxy.overloaded(&conn, seen, request.headers());
            let mut stall = self.proxy.stall(timeouts.write_stall());
            return match answer(&mut send, response, true, &mut stall).await {
                Ok(()) => StreamEnd::Answered,
                Err(_) => StreamEnd::Reset,
            };
        };
        let (go, mut wants_continue) = oneshot::channel();
        let exchange = self.exchange(&conn, request, recv, ticket.allowance.clone(), go);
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
        let stall = response.body().stall;
        let stall = stall.unwrap_or_else(|| timeouts.write_stall());
        let mut stall = self.proxy.stall(stall);
        let sending = answer(&mut send, response, head_only, &mut stall);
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
        match tokio::time::timeout(timeouts.stream_idle, &mut ticket.delivery).await {
            Ok(Delivery::Complete) => StreamEnd::Answered,
            _ => StreamEnd::Reset,
        }
    }

    async fn exchange(
        &self,
        conn: &ConnectionInfo,
        request: Request<()>,
        recv: RequestStream<RecvStream, Bytes>,
        allowance: Allowance,
        go: oneshot::Sender<()>,
    ) -> Response<ReplyBody> {
        let options = &self.listener.options;
        let seen = (request.method(), request.uri());
        let checked = crate::h2::check(&request, &options.limits)
            .and_then(|()| content_length(request.headers(), false))
            .and_then(|length| Ok((length, expects_continue(request.headers())?)));
        let (length, expects) = match checked {
            Ok(v) => v,
            Err(reject) => return self.proxy.reject_unread(conn, Some(seen), reject),
        };
        let mut body = RequestBody::new(recv, allowance);
        // The end of the stream may come in a later packet than the head. Only a request that
        // rarely has a body waits for it.
        let method = request.method();
        let bodiless = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let peeked = if bodiless && length.is_none() && !expects {
            let peek = tokio::time::timeout(options.timeouts.head, body.peek()).await;
            match peek {
                Ok(peeked) => peeked,
                Err(_) => {
                    let status = StatusCode::REQUEST_TIMEOUT;
                    return self.proxy.refuse(conn, seen, status, "timeout");
                }
            }
        } else {
            body.peek_now().await
        };
        let has_body = match peeked {
            Ok(has_body) => has_body,
            Err(_) => {
                return self
                    .proxy
                    .reject_unread(conn, Some(seen), Reject::LengthMismatch);
            }
        };
        if !has_body && length.is_some_and(|n| n > 0) {
            return self
                .proxy
                .reject_unread(conn, Some(seen), Reject::LengthMismatch);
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
    allowance: Allowance,
    first: Option<Bytes>,
    data_done: bool,
}

impl RequestBody {
    fn new(stream: RequestStream<RecvStream, Bytes>, allowance: Allowance) -> Self {
        RequestBody {
            stream,
            allowance,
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
            Ok(Some(mut data)) => {
                self.allowance.renew();
                Some(Ok(data.copy_to_bytes(data.remaining())))
            }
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

/// Sends `bytes` of a response unless the client takes nothing for too long.
async fn within<T, E>(
    stall: &mut Stall,
    bytes: usize,
    sending: impl Future<Output = Result<T, E>>,
) -> Result<T, Unsent> {
    tokio::pin!(sending);
    let sent = std::future::poll_fn(|cx| match sending.as_mut().poll(cx) {
        Poll::Ready(sent) => Poll::Ready(sent.ok()),
        Poll::Pending => stall.poll_expired(cx).map(|()| None),
    })
    .await;
    stall.progress(bytes);
    sent.ok_or(Unsent::Client)
}

async fn answer(
    send: &mut Responder,
    response: Response<ReplyBody>,
    head_only: bool,
    stall: &mut Stall,
) -> Result<(), Unsent> {
    let (mut parts, mut body) = response.into_parts();
    let end = head_only || body.is_end_stream();
    if let (false, Some(n)) = (end, body.size_hint().exact()) {
        parts.headers.insert(header::CONTENT_LENGTH, n.into());
    }
    let head = Response::from_parts(parts, ());
    within(stall, 0, send.send_response(head)).await?;
    if end {
        return within(stall, 0, send.finish()).await;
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
                    within(stall, piece.len(), send.send_data(piece)).await?;
                }
            }
            Err(frame) => {
                let trailers = frame.into_trailers().unwrap_or_else(|_| HeaderMap::new());
                within(stall, 0, send.send_trailers(trailers)).await?;
                break;
            }
        }
    }
    within(stall, 0, send.finish()).await
}

/// A small HTTP/3 client for the tests of crates that may not use the libraries themselves.
#[cfg(feature = "test-client")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod client {
    use super::*;

    /// A connection to a server.
    pub struct Client {
        send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        quic: quinn::Connection,
        _endpoint: quinn::Endpoint,
    }

    impl Client {
        pub async fn connect(
            from: SocketAddr,
            to: SocketAddr,
            name: &str,
            tls: &rustls::ClientConfig,
        ) -> Result<Self, String> {
            Client::connect_with(from, to, name, tls, None).await
        }

        /// [`Client::connect`] with a window for each answer.
        pub async fn connect_with(
            from: SocketAddr,
            to: SocketAddr,
            name: &str,
            tls: &rustls::ClientConfig,
            window: Option<u32>,
        ) -> Result<Self, String> {
            let text = |e: &dyn std::fmt::Display| e.to_string();
            let mut tls = tls.clone();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls);
            let mut config = quinn::ClientConfig::new(Arc::new(tls.map_err(|e| text(&e))?));
            if let Some(window) = window {
                let mut transport = TransportConfig::default();
                transport.stream_receive_window(window.into());
                config.transport_config(Arc::new(transport));
            }
            let endpoint = quinn::Endpoint::client(from).map_err(|e| text(&e))?;
            let connecting = endpoint.connect_with(config, to, name);
            let quic = connecting.map_err(|e| text(&e))?.await;
            let quic = quic.map_err(|e| text(&e))?;
            let made = h3::client::new(h3_quinn::Connection::new(quic.clone())).await;
            let (mut driver, send) = made.map_err(|e| text(&e))?;
            tokio::spawn(async move {
                std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            Ok(Client {
                send,
                quic,
                _endpoint: endpoint,
            })
        }

        /// The status, the headers and the body of the answer to a `GET`.
        pub async fn get(&mut self, url: &str) -> Result<(u16, HeaderMap, Vec<u8>), String> {
            let request = Request::get(url).body(()).map_err(|e| e.to_string())?;
            let mut stream = self.send.send_request(request).await;
            let stream = stream.as_mut().map_err(|e| e.to_string())?;
            stream.finish().await.map_err(|e| e.to_string())?;
            let head = stream.recv_response().await.map_err(|e| e.to_string())?;
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.map_err(|e| e.to_string())? {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            Ok((head.status().as_u16(), head.headers().clone(), body))
        }

        /// Sends a `GET` and reads nothing but the head of the answer. The answer stays open as
        /// long as the returned value.
        pub async fn open(&mut self, url: &str) -> Result<(u16, impl Send + use<>), String> {
            let request = Request::get(url).body(()).map_err(|e| e.to_string())?;
            let sent = self.send.send_request(request).await;
            let mut stream = sent.map_err(|e| e.to_string())?;
            stream.finish().await.map_err(|e| e.to_string())?;
            let head = stream.recv_response().await.map_err(|e| e.to_string())?;
            Ok((head.status().as_u16(), stream))
        }

        /// Waits until the connection is closed.
        pub async fn closed(&self) -> String {
            self.quic.closed().await.to_string()
        }
    }
}
