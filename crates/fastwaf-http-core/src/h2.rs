//! HTTP/2 connections.

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::header::{self, HeaderMap};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Body;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::body::{ClientBody, IdleTimer, ReplyBody, Source};
use crate::canonical::{ConnectionInfo, RawRequest};
use crate::framing::{HeadLimits, Reject, content_length, expects_continue, tokens};
use crate::inspect::Reservation;
use crate::proxy::{Listener, Outcome, Proxy};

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
    let handshake = h2::server::Builder::new()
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
                let Some(held) = proxy.budget().try_reserve(share) else {
                    let response = proxy.overloaded(request.headers()).map(|_| ());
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
                ));
            }
        }
    }
}

/// The rules of the framing filter that HTTP/2 leaves to the server.
fn check(request: &Request<RecvStream>, limits: &HeadLimits) -> Result<(), Reject> {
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
    /// An entry of the header map, without its text.
    const FIELD: usize = 128;
    let fields = request.headers().iter();
    let fields = fields.map(|(n, v)| n.as_str().len() + v.len() + FIELD);
    let target = request
        .uri()
        .path_and_query()
        .map_or(0, |p| p.as_str().len());
    (2 * (fields.sum::<usize>() + target) + send_buffer) as u64
}

async fn stream(
    _held: Reservation,
    proxy: Proxy,
    listener: Arc<Listener>,
    conn: Arc<ConnectionInfo>,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> StreamEnd {
    let head_only = request.method() == Method::HEAD;
    let (go, mut wants_continue) = oneshot::channel();
    let exchange = exchange(&proxy, &listener, &conn, request, go);
    tokio::pin!(exchange);
    let mut waiting = true;
    let response = loop {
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
            response = &mut exchange => break response,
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
    let stall = body.stall.unwrap_or(listener.options.timeouts.stream_idle);
    send_body(send, body, stall).await
}

async fn exchange(
    proxy: &Proxy,
    listener: &Listener,
    conn: &ConnectionInfo,
    request: Request<RecvStream>,
    go: oneshot::Sender<()>,
) -> Response<ReplyBody> {
    let checked = check(&request, &listener.options.limits)
        .and_then(|()| content_length(request.headers(), false))
        .and_then(|length| Ok((length, expects_continue(request.headers())?)));
    let (length, expects) = match checked {
        Ok(v) => v,
        Err(reject) => return proxy.reject(reject),
    };
    let (parts, body) = request.into_parts();
    let has_body = !body.is_end_stream();
    let source = if has_body {
        Source::H2(body)
    } else {
        Source::Empty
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
        websocket: false,
    };
    match proxy.handle(listener, conn, raw, body).await {
        Outcome::Reply(response) => response,
        // No HTTP/2 request is a WebSocket handshake.
        Outcome::Tunnel(..) => proxy.reject(Reject::Upgrade),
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
