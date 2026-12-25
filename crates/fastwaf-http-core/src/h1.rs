//! HTTP/1.1 connections: the framing filter in front of hyper.
//!
//! [`FilterIo`] hands hyper one request at a time, and the next one only after the response
//! to the one before is finished. A refused head becomes a stand-in request that is answered
//! with the refusal, so responses stay in order and the connection closes after it.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{CONNECTION, HeaderValue, UPGRADE};
use http::{Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::body::{ClientBody, IdleTimer, InFlight, ReplyBody, Source};
use crate::canonical::{ConnectionInfo, RawRequest};
use crate::framing::{Framing, FramingFilter, Head, Reject, Step};
use crate::inspect::Ending;
use crate::proxy::{Listener, Outcome, Proxy};
use crate::tunnel;
use crate::upstream::Upgraded;

const READ: usize = 8 * 1024;
/// What is read ahead while a request is being served.
const READ_AHEAD: usize = 16 * 1024;
const HYPER_BUFFER: usize = 64 * 1024;
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 256 * 1024;

const STAND_IN: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n";

#[derive(Default)]
struct State {
    head: Option<Result<Box<Head>, Reject>>,
    /// A request was handed over and its response is not finished.
    busy: bool,
    reject: Option<Reject>,
    waker: Option<Waker>,
    tunnel: Option<(Upgraded, Option<Ending>)>,
    /// Data of a request was left unread.
    unread: bool,
    requests: u64,
}

/// What the filter and the service of one connection share.
#[derive(Default)]
pub(crate) struct Shared(Mutex<State>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why the filter refused the connection's current request.
    pub(crate) fn reject(&self) -> Option<Reject> {
        self.lock().reject
    }

    /// The response is finished; the next head may be read.
    pub(crate) fn finished(&self) {
        let waker = {
            let mut s = self.lock();
            s.busy = false;
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

#[derive(Clone, Copy)]
struct Times {
    head: Duration,
    idle: Duration,
    write: Duration,
}

struct FilterIo<S> {
    io: S,
    filter: FramingFilter,
    raw: BytesMut,
    out: BytesMut,
    shared: Arc<Shared>,
    times: Times,
    wait: IdleTimer,
    /// The wait timer measures a started head, not an idle connection.
    in_head: bool,
    stalled: IdleTimer,
    eof: bool,
    half_close: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FilterIo<S> {
    fn refuse(&mut self, reject: Reject) {
        let mut s = self.shared.lock();
        s.reject = Some(reject);
        s.head = Some(Err(reject));
        s.busy = true;
        s.unread = true;
        drop(s);
        self.out.extend_from_slice(STAND_IN);
    }

    /// Runs the filter over what was read. `Err` breaks the body of the current request.
    fn advance(&mut self) -> io::Result<()> {
        let busy = {
            let s = self.shared.lock();
            if s.reject.is_some() {
                return Ok(());
            }
            s.busy
        };
        if self.filter.at_head() && busy {
            return Ok(());
        }
        let in_body = !self.filter.at_head();
        match self.filter.push(&mut self.raw, &mut self.out) {
            Ok(Step::NeedMore | Step::End | Step::Tunnel) => Ok(()),
            Ok(Step::Head(head)) => {
                head.write_framing(&mut self.out);
                self.in_head = false;
                self.wait.reset();
                let mut s = self.shared.lock();
                s.head = Some(Ok(head));
                s.busy = true;
                s.requests += 1;
                Ok(())
            }
            Err(reject) if in_body => {
                let mut s = self.shared.lock();
                s.reject = Some(reject);
                s.unread = true;
                Err(io::Error::new(io::ErrorKind::InvalidData, reject))
            }
            Err(reject) => {
                self.refuse(reject);
                Ok(())
            }
        }
    }

    fn poll_filtered(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // Body bytes come out before a head behind them is looked at.
            if self.out.is_empty() {
                self.advance()?;
            }
            if !self.out.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let (busy, refused) = {
                let mut s = self.shared.lock();
                s.waker = Some(cx.waker().clone());
                (s.busy, s.reject.is_some())
            };
            if refused {
                return Poll::Pending;
            }
            if self.eof {
                return if busy && self.half_close && self.filter.at_head() {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                };
            }
            if busy && self.raw.len() >= READ_AHEAD {
                return Poll::Pending;
            }
            match self.poll_fill(cx) {
                Poll::Ready(Ok(0)) => self.eof = true,
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if busy {
                        return Poll::Pending;
                    }
                    let started = !self.raw.is_empty();
                    if started != self.in_head {
                        self.in_head = started;
                        self.wait.reset();
                    }
                    let limit = if started {
                        self.times.head
                    } else {
                        self.times.idle
                    };
                    ready!(self.wait.poll_expired(cx, limit));
                    self.wait.reset();
                    if !started {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.refuse(Reject::HeadTimeout);
                }
            }
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut chunk = [std::mem::MaybeUninit::uninit(); READ];
        let mut buf = ReadBuf::uninit(&mut chunk);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
        self.raw.extend_from_slice(buf.filled());
        Poll::Ready(Ok(buf.filled().len()))
    }

    fn progress<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if r.is_ready() {
            self.stalled.reset();
            return r;
        }
        ready!(self.stalled.poll_expired(cx, self.times.write));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FilterIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        ready!(me.poll_filtered(cx))?;
        let n = me.out.len().min(buf.remaining());
        buf.put_slice(&me.out.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FilterIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.io).poll_write(cx, buf);
        me.progress(cx, r)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.io).poll_flush(cx);
        me.progress(cx, r)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

type Reply = Result<Response<ReplyBody>, Infallible>;

async fn answer(
    proxy: Proxy,
    listener: Arc<Listener>,
    conn: Arc<ConnectionInfo>,
    shared: Arc<Shared>,
    request: Request<Incoming>,
) -> Reply {
    let in_flight = InFlight(Arc::clone(&shared));
    let head = shared.lock().head.take();
    let head = match head {
        Some(Ok(head)) if head.method == request.method() => head,
        Some(Err(reject)) => {
            return Ok(close(proxy.reject(reject), in_flight));
        }
        _ => return Ok(close(proxy.reject(Reject::RequestLine), in_flight)),
    };
    let length = match head.framing {
        Framing::Length(n) => Some(n),
        Framing::None | Framing::Chunked => None,
    };
    let has_body = !matches!(head.framing, Framing::None | Framing::Length(0));
    let source = if has_body {
        Source::H1(request.into_body(), Arc::clone(&shared))
    } else {
        Source::Empty
    };
    let body = ClientBody::new(source, length, listener.options.timeouts.stream_idle, None);
    let state = body.state();
    let websocket = head.websocket;
    let raw = RawRequest {
        method: head.method,
        target: head.target,
        authority: None,
        version: head.version,
        headers: head.headers,
        content_length: length,
        has_body,
        websocket,
    };
    match proxy.handle(&listener, &conn, raw, body).await {
        Outcome::Reply(mut response) => {
            if !state.is_complete() || websocket {
                shared.lock().unread = true;
                return Ok(close(response, in_flight));
            }
            response.body_mut().in_flight = Some(in_flight);
            Ok(response)
        }
        Outcome::Tunnel(response, upgraded, ending) => {
            let mut response = response.map(|()| ReplyBody::full(Bytes::new()));
            let headers = response.headers_mut();
            headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            shared.lock().tunnel = Some((upgraded, ending));
            Ok(response)
        }
    }
}

fn close(mut response: Response<ReplyBody>, in_flight: InFlight) -> Response<ReplyBody> {
    debug_assert_ne!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    if response.version() == Version::HTTP_11 {
        let close = HeaderValue::from_static("close");
        response.headers_mut().insert(CONNECTION, close);
    }
    response.body_mut().in_flight = Some(in_flight);
    response
}

/// Serves an HTTP/1.1 connection to its end; `early` are bytes already read from it. Returns
/// the number of requests and the refusal that ended the connection.
pub(crate) async fn serve<S>(
    proxy: Proxy,
    listener: Arc<Listener>,
    conn: Arc<ConnectionInfo>,
    io: S,
    early: BytesMut,
    drain: &CancellationToken,
) -> (u64, Option<Reject>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let options = &listener.options;
    let shared = Arc::new(Shared::default());
    let filtered = FilterIo {
        io,
        filter: FramingFilter::new(options.framing.clone(), options.limits),
        raw: early,
        out: BytesMut::new(),
        shared: Arc::clone(&shared),
        times: Times {
            head: options.timeouts.head,
            idle: options.timeouts.idle,
            write: options.timeouts.stream_idle,
        },
        wait: IdleTimer::default(),
        in_head: false,
        stalled: IdleTimer::default(),
        eof: false,
        half_close: options.allow_half_close,
    };
    let service = {
        let (shared, listener) = (Arc::clone(&shared), Arc::clone(&listener));
        service_fn(move |request| {
            Box::pin(answer(
                proxy.clone(),
                Arc::clone(&listener),
                Arc::clone(&conn),
                Arc::clone(&shared),
                request,
            ))
        })
    };
    let mut connection = http1::Builder::new()
        .half_close(options.allow_half_close)
        .header_read_timeout(None)
        .max_buf_size(HYPER_BUFFER)
        .serve_connection(TokioIo::new(filtered), service);
    let mut draining = Box::pin(drain.cancelled());
    let mut drained = false;
    let mut deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let served = std::future::poll_fn(|cx| {
        if !drained && draining.as_mut().poll(cx).is_ready() {
            drained = true;
            Pin::new(&mut connection).graceful_shutdown();
            deadline = Some(Box::pin(tokio::time::sleep(options.timeouts.drain)));
        }
        if let Some(d) = &mut deadline
            && d.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(false);
        }
        connection.poll_without_shutdown(cx).map(|r| r.is_ok())
    })
    .await;
    let summary = |shared: &Shared| {
        let s = shared.lock();
        (s.requests, s.reject)
    };
    if !served {
        return summary(&shared);
    }
    let parts = connection.into_parts();
    let mut filtered = parts.io.into_inner();
    let (tunnel, unread) = {
        let mut s = shared.lock();
        (s.tunnel.take(), s.unread)
    };
    if let Some((mut upgraded, ending)) = tunnel {
        let early = filtered.raw.split();
        tunnel::run(
            filtered.io,
            &mut upgraded.io,
            &early,
            options.timeouts.stream_idle,
            drain,
            options.timeouts.drain,
        )
        .await;
        if let Some(mut ending) = ending {
            ending.set(crate::RequestEnd::Completed);
        }
    } else {
        let _ = tokio::time::timeout(LINGER, linger(&mut filtered.io, unread)).await;
    }
    summary(&shared)
}

/// Ends the connection. Closing with unread data would reset it, and the client could lose
/// the response, so a bounded amount is read first.
async fn linger<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, unread: bool) -> io::Result<()> {
    io.shutdown().await?;
    if unread {
        let mut buf = [0_u8; 4096];
        let mut left = LINGER_BYTES;
        while left > 0 {
            match io.read(&mut buf).await? {
                0 => break,
                n => left = left.saturating_sub(n),
            }
        }
    }
    Ok(())
}
