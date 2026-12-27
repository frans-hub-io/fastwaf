//! HTTP/2 connections.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::body::{ClientBody, IdleTimer, ReplyBody, Source};
use crate::canonical::{ConnectionInfo, RawRequest};
use crate::framing::{HeadLimits, Reject, content_length, expects_continue, tokens};
use crate::headers::head_size;
use crate::inspect::{MemoryBudget as _, Reservation};
use crate::proxy::{Listener, Outcome, Proxy};
use crate::tunnel::Tunnel;
use crate::websocket;

pub(crate) const MIN_FRAME_SIZE: u32 = 16 * 1024;
const MAX_FRAME_SIZE: u32 = (1 << 24) - 1;

/// Limits of an HTTP/2 connection. The header list is bounded by
/// [`HeadLimits`](crate::HeadLimits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2Options {
    /// Concurrent streams.
    pub max_concurrent_streams: u32,
    /// Flow-control window of a stream.
    pub stream_window: u32,
    /// Flow-control window of the connection.
    pub connection_window: u32,
    /// The largest frame the client may send, from 16 KiB to 16 MiB; other values are moved
    /// into this range.
    pub max_frame_size: u32,
    /// Response bytes buffered per stream.
    pub max_send_buffer: usize,
    /// Streams the client reset before they were accepted; more end the connection.
    pub max_pending_resets: usize,
    /// Streams reset because of the client's errors; more end the connection.
    pub max_error_resets: usize,
    /// Offers WebSocket over HTTP/2 (RFC 8441). The handshake is routed and inspected as the
    /// `GET` it is in HTTP/1.1, and goes to an HTTP/1.1 backend as such.
    pub websocket: bool,
    /// Accepted streams the client may reset beyond those that were answered; more end the
    /// connection.
    pub max_client_resets: u32,
}

impl Default for Http2Options {
    fn default() -> Self {
        Http2Options {
            max_concurrent_streams: 100,
            stream_window: 64 * 1024,
            connection_window: 256 * 1024,
            max_frame_size: MIN_FRAME_SIZE,
            max_send_buffer: 64 * 1024,
            max_pending_resets: 20,
            max_error_resets: 100,
            websocket: false,
            max_client_resets: 200,
        }
    }
}

enum StreamEnd {
    Answered,
    Reset,
}

/// Serves an HTTP/2 connection to its end and returns the number of requests.
pub(crate) async fn serve<S>(
    proxy: Proxy,
    listener: Arc<Listener>,
    conn: Arc<ConnectionInfo>,
    io: S,
    drain: &CancellationToken,
) -> u64
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let options = &listener.options;
    let limits = options.http2;
    let mut builder = h2::server::Builder::new();
    if limits.websocket {
        builder.enable_connect_protocol();
    }
    let handshake = builder
        .max_concurrent_streams(limits.max_concurrent_streams)
        .initial_window_size(limits.stream_window)
        .initial_connection_window_size(limits.connection_window)
        .max_frame_size(limits.max_frame_size.clamp(MIN_FRAME_SIZE, MAX_FRAME_SIZE))
        .max_header_list_size(u32::try_from(options.limits.max_bytes).unwrap_or(u32::MAX))
        .max_send_buffer_size(limits.max_send_buffer)
        .max_pending_accept_reset_streams(limits.max_pending_resets)
        .max_local_error_reset_streams(Some(limits.max_error_resets))
        .handshake::<_, Bytes>(io);
    let Ok(Ok(mut connection)) = tokio::time::timeout(options.timeouts.head, handshake).await
    else {
        return 0;
    };
    // The tasks end with this function.
    let mut streams: JoinSet<StreamEnd> = JoinSet::new();
    let most = limits.max_concurrent_streams as usize * 2;
    let mut requests = 0;
    let mut resets = 0_u32;
    let mut stop_at: Option<Instant> = None;
    let mut idle_since = Instant::now();
    loop {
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
            () = drain.cancelled(), if stop_at.is_none() => {
                connection.graceful_shutdown();
                stop_at = Some(Instant::now() + options.timeouts.drain);
            }
            () = timer => {
                if stop_at.is_some() {
                    return requests;
                }
                connection.graceful_shutdown();
                stop_at = Some(Instant::now() + options.timeouts.head);
            }
            Some(end) = streams.join_next(), if !streams.is_empty() => {
                idle_since = Instant::now();
                match end {
                    Ok(StreamEnd::Answered) => resets = resets.saturating_sub(1),
                    _ => resets += 1,
                }
                if resets > limits.max_client_resets {
                    connection.abrupt_shutdown(Reason::ENHANCE_YOUR_CALM);
                    stop_at = Some(Instant::now());
                }
            }
            accepted = connection.accept() => {
                let Some(Ok((request, mut respond))) = accepted else {
                    return requests;
                };
                requests += 1;
                if streams.len() >= most {
                    connection.abrupt_shutdown(Reason::ENHANCE_YOUR_CALM);
                    stop_at = Some(Instant::now());
                    continue;
                }
                let share = stream_reserve(&request, limits.max_send_buffer);
                let Some(held) = proxy.memory_of_peer(options, conn.peer.ip()).try_reserve(share) else {
                    let seen = (request.method(), request.uri());
                    let response = proxy.overloaded(&conn, seen, request.headers());
                    let response = response.map(|_| ());
                    let _ = respond.send_response(response, true);
                    continue;
                };
                streams.spawn(stream(
                    held,
                    proxy.clone(),
                    Arc::clone(&listener),
                    Arc::clone(&conn),
                    request,
                    respond,
                    drain.clone(),
                ));
            }
        }
    }
}

/// The rules of the framing filter that HTTP/2 and HTTP/3 leave to the server.
pub(crate) fn check<T>(request: &Request<T>, limits: &HeadLimits) -> Result<(), Reject> {
    let headers = request.headers();
    if request.method() == Method::CONNECT {
        return Err(Reject::Connect);
    }
    let path = request.uri().path_and_query();
    if path.is_some_and(|p| p.as_str().len() > limits.max_request_line_bytes) {
        return Err(Reject::RequestLineTooLong);
    }
    if headers.len() > limits.max_headers {
        return Err(Reject::HeadTooLarge);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        if headers.contains_key(name) {
            return Err(Reject::Connection);
        }
    }
    if tokens(headers, &header::TE).any(|t| t != "trailers") {
        return Err(Reject::Connection);
    }
    Ok(())
}

/// What a stream takes from the memory budget: its head, as received and in canonical form,
/// and the response bytes that wait for the client.
fn stream_reserve(request: &Request<RecvStream>, send_buffer: usize) -> u64 {
    let target = request.uri().path_and_query();
    let target = target.map_or(0, |p| p.as_str().len());
    (2 * head_size(request.headers(), target) + send_buffer) as u64
}

async fn stream(
    _held: Reservation,
    proxy: Proxy,
    listener: Arc<Listener>,
    conn: Arc<ConnectionInfo>,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    drain: CancellationToken,
) -> StreamEnd {
    let head_only = request.method() == Method::HEAD;
    let (go, mut wants_continue) = oneshot::channel();
    let exchange = exchange(&proxy, &listener, &conn, request, go);
    tokio::pin!(exchange);
    let mut waiting = true;
    let answer = loop {
        tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return StreamEnd::Reset,
            asked = &mut wants_continue, if waiting => {
                waiting = false;
                if asked.is_ok() {
                    let mut interim = Response::new(());
                    *interim.status_mut() = StatusCode::CONTINUE;
                    let _ = respond.send_informational(interim);
                }
            }
            answer = &mut exchange => break answer,
        }
    };
    let response = match answer {
        Exchange::Reply(response) => response,
        Exchange::Tunnel(mut response, tunnel, recv) => {
            *response.status_mut() = StatusCode::OK;
            *response.version_mut() = Version::HTTP_2;
            response.headers_mut().remove(header::SEC_WEBSOCKET_ACCEPT);
            let Ok(send) = respond.send_response(response, false) else {
                return StreamEnd::Reset;
            };
            let io = StreamIo::new(recv, send);
            let deadline = listener.options.timeouts.drain;
            tunnel.run(io, BytesMut::new(), &drain, deadline).await;
            return StreamEnd::Answered;
        }
    };
    let (mut parts, body) = response.into_parts();
    parts.version = Version::HTTP_2;
    let end = head_only || body.is_end_stream();
    if let (false, Some(n)) = (end, body.size_hint().exact()) {
        parts.headers.insert(header::CONTENT_LENGTH, n.into());
    }
    let Ok(send) = respond.send_response(Response::from_parts(parts, ()), end) else {
        return StreamEnd::Reset;
    };
    if end {
        return StreamEnd::Answered;
    }
    let stall = body.stall;
    let stall = stall.unwrap_or_else(|| listener.options.timeouts.write_stall());
    send_body(send, body, stall).await
}

enum Exchange {
    Reply(Response<ReplyBody>),
    Tunnel(Response<()>, Tunnel, RecvStream),
}

/// Turns the handshake of RFC 8441 into the one of HTTP/1.1, with a key of its own.
fn into_handshake(request: &mut Request<RecvStream>) -> Result<(), Reject> {
    let protocol = request.extensions().get::<h2::ext::Protocol>();
    let version = request.headers().get(header::SEC_WEBSOCKET_VERSION);
    if protocol.is_none_or(|p| p.as_str() != "websocket")
        || version.is_none_or(|v| v != "13")
        || request.headers().contains_key(header::CONTENT_LENGTH)
        || request.body().is_end_stream()
    {
        return Err(Reject::Upgrade);
    }
    let key = websocket::new_key().ok_or(Reject::Upgrade)?;
    let key = HeaderValue::from_str(&key).map_err(|_| Reject::Upgrade)?;
    request.headers_mut().insert(header::SEC_WEBSOCKET_KEY, key);
    *request.method_mut() = Method::GET;
    Ok(())
}

async fn exchange(
    proxy: &Proxy,
    listener: &Listener,
    conn: &ConnectionInfo,
    mut request: Request<RecvStream>,
    go: oneshot::Sender<()>,
) -> Exchange {
    let websocket = listener.options.http2.websocket
        && request.method() == Method::CONNECT
        && request.extensions().get::<h2::ext::Protocol>().is_some();
    if websocket && let Err(reject) = into_handshake(&mut request) {
        let seen = Some((request.method(), request.uri()));
        return Exchange::Reply(proxy.reject_unread(conn, seen, reject));
    }
    let checked = check(&request, &listener.options.limits)
        .and_then(|()| content_length(request.headers(), false))
        .and_then(|length| Ok((length, expects_continue(request.headers())?)));
    let (length, expects) = match checked {
        Ok(v) => v,
        Err(reject) => {
            let seen = Some((request.method(), request.uri()));
            return Exchange::Reply(proxy.reject_unread(conn, seen, reject));
        }
    };
    let (parts, body) = request.into_parts();
    let has_body = !websocket && !body.is_end_stream();
    let (source, tunnel) = match (has_body, websocket) {
        (true, _) => (Source::H2(body), None),
        (false, true) => (Source::Empty, Some(body)),
        (false, false) => (Source::Empty, None),
    };
    let idle = listener.options.timeouts.stream_idle;
    let body = ClientBody::new(source, length, idle, expects.then_some(go));
    let target = parts
        .uri
        .path_and_query()
        .map_or_else(String::new, |p| p.as_str().to_owned());
    let raw = RawRequest {
        method: parts.method,
        target,
        authority: parts.uri.authority().map(|a| a.as_str().to_owned()),
        version: Version::HTTP_2,
        headers: parts.headers,
        content_length: length,
        has_body,
        websocket,
    };
    match (proxy.handle(listener, conn, raw, body).await, tunnel) {
        (Outcome::Reply(response), _) => Exchange::Reply(response),
        (Outcome::Tunnel(response, tunnel), Some(recv)) => Exchange::Tunnel(response, tunnel, recv),
        (Outcome::Tunnel(..), None) => Exchange::Reply(proxy.reject(Reject::Upgrade)),
    }
}

/// A stream as the two directions of a connection.
struct StreamIo {
    recv: RecvStream,
    send: SendStream<Bytes>,
    unread: Bytes,
}

impl StreamIo {
    fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        StreamIo {
            recv,
            send,
            unread: Bytes::new(),
        }
    }
}

impl AsyncRead for StreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.unread.is_empty() {
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => self.unread = data,
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = self.unread.len().min(buf.remaining());
        buf.put_slice(&self.unread.split_to(n));
        let _ = self.recv.flow_control().release_capacity(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        while self.send.capacity() == 0 {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        let n = self.send.capacity().min(buf.len());
        let data = Bytes::copy_from_slice(&buf[..n]);
        let sent = self.send.send_data(data, false);
        Poll::Ready(sent.map(|()| n).map_err(io::Error::other))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Sends the response body; the stream is reset when the body fails.
async fn send_body(mut send: SendStream<Bytes>, mut body: ReplyBody, stall: Duration) -> StreamEnd {
    loop {
        let frame = tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return StreamEnd::Reset,
            frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)) => frame,
        };
        let frame = match frame {
            None => {
                let _ = send.send_data(Bytes::new(), true);
                return StreamEnd::Answered;
            }
            Some(Err(_)) => {
                send.send_reset(Reason::INTERNAL_ERROR);
                return StreamEnd::Answered;
            }
            Some(Ok(frame)) => frame,
        };
        match frame.into_data() {
            Ok(data) => {
                let end = body.is_end_stream();
                if !send_data(&mut send, data, end, stall).await {
                    return StreamEnd::Reset;
                }
                if end {
                    return StreamEnd::Answered;
                }
            }
            Err(frame) => {
                let trailers = frame.into_trailers().unwrap_or_else(|_| HeaderMap::new());
                let _ = send.send_trailers(trailers);
                return StreamEnd::Answered;
            }
        }
    }
}

async fn send_data(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    end: bool,
    stall: Duration,
) -> bool {
    if data.is_empty() {
        return !end || send.send_data(data, true).is_ok();
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let mut timer = IdleTimer::default();
        let granted = std::future::poll_fn(|cx| {
            if send.capacity() > 0 {
                return Poll::Ready(send.capacity());
            }
            match send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) if n > 0 => Poll::Ready(n),
                Poll::Ready(Some(Ok(_))) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(_) => Poll::Ready(0),
                Poll::Pending => timer.poll_expired(cx, stall).map(|()| 0),
            }
        })
        .await;
        if granted == 0 {
            send.send_reset(Reason::CANCEL);
            return false;
        }
        let part = data.split_to(granted.min(data.len()));
        let last = end && data.is_empty();
        if send.send_data(part, last).is_err() {
            return false;
        }
    }
    true
}
