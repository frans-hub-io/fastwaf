//! The QUIC library under the HTTP/3 one.
//!
//! What this adapter adds: the encoded head of a request is cut off at a limit, a stream that is
//! dropped before its end is reset instead of finished, and each request has a future that tells
//! when the client gave up or has everything.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{ConnectionError, ReadError, VarInt, WriteError};

const READ: usize = 8 * 1024;

type Later<T> = Pin<Box<dyn Future<Output = T> + Send + Sync>>;
type Opened<T> = Later<Result<T, ConnectionError>>;
type Pair = (quinn::SendStream, quinn::RecvStream);

/// How a response ended for the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// Everything arrived.
    Complete,
    /// The client gave up, or the connection is gone.
    Abandoned,
}

/// What belongs to a request stream but is out of reach inside of the HTTP/3 library.
pub(crate) struct Ticket {
    /// Bytes the head may still have.
    head_left: Arc<AtomicUsize>,
    rejected: Arc<AtomicBool>,
    pub(crate) delivery: Later<Delivery>,
}

impl Ticket {
    /// Dropping the stream now says that nothing was done for it.
    pub(crate) fn reject(&self) {
        self.rejected.store(true, Ordering::Relaxed);
    }

    /// The head was read; from here on flow control and the limits of the body count.
    pub(crate) fn head_done(&self) {
        self.head_left.store(usize::MAX, Ordering::Relaxed);
    }
}

/// The ticket of the last accepted request stream.
pub(crate) type Counter = Arc<Mutex<Option<Ticket>>>;

pub(crate) fn take(counter: &Counter) -> Option<Ticket> {
    counter
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

pub(crate) struct Connection {
    conn: quinn::Connection,
    bidi: Option<Opened<Pair>>,
    uni: Option<Opened<quinn::RecvStream>>,
    streams: Streams,
    max_head: usize,
    counter: Counter,
}

impl Connection {
    pub(crate) fn new(conn: quinn::Connection, max_head: usize, counter: Counter) -> Self {
        Connection {
            streams: Streams {
                conn: conn.clone(),
                bidi: None,
                uni: None,
            },
            conn,
            bidi: None,
            uni: None,
            max_head,
            counter,
        }
    }
}

fn connection_error(e: ConnectionError) -> ConnectionErrorIncoming {
    match e {
        ConnectionError::ApplicationClosed(c) => ConnectionErrorIncoming::ApplicationClose {
            error_code: c.error_code.into(),
        },
        ConnectionError::ConnectionClosed(c) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: c.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn lost(e: ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: connection_error(e),
    }
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = Streams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let accept = self.uni.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(async move { conn.accept_uni().await })
        });
        let stream = ready!(accept.as_mut().poll(cx));
        self.uni = None;
        let stream = stream.map_err(connection_error)?;
        Poll::Ready(Ok(RecvStream::new(stream, None)))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let accept = self.bidi.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(async move { conn.accept_bi().await })
        });
        let pair = ready!(accept.as_mut().poll(cx));
        self.bidi = None;
        let (send, recv) = pair.map_err(connection_error)?;
        let stopped = send.stopped();
        let head_left = Arc::new(AtomicUsize::new(self.max_head));
        let rejected = Arc::new(AtomicBool::new(false));
        let ticket = Ticket {
            rejected: Arc::clone(&rejected),
            head_left: Arc::clone(&head_left),
            delivery: Box::pin(async move {
                match stopped.await {
                    Ok(None) => Delivery::Complete,
                    _ => Delivery::Abandoned,
                }
            }),
        };
        *self.counter.lock().unwrap_or_else(PoisonError::into_inner) = Some(ticket);
        let mut send = SendStream::new(send);
        send.rejected = rejected;
        Poll::Ready(Ok(BidiStream {
            send,
            recv: RecvStream::new(recv, Some(head_left)),
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Streams {
            conn: self.conn.clone(),
            bidi: None,
            uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.streams.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.streams.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.streams, code, reason);
    }
}

/// Opens streams from the server's side.
pub(crate) struct Streams {
    conn: quinn::Connection,
    bidi: Option<Opened<Pair>>,
    uni: Option<Opened<quinn::SendStream>>,
}

impl<B: Buf> quic::OpenStreams<B> for Streams {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let open = self.bidi.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(async move { conn.open_bi().await })
        });
        let pair = ready!(open.as_mut().poll(cx));
        self.bidi = None;
        let (send, recv) = pair.map_err(lost)?;
        Poll::Ready(Ok(BidiStream {
            send: SendStream::new(send),
            recv: RecvStream::new(recv, None),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let open = self.uni.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(async move { conn.open_uni().await })
        });
        let stream = ready!(open.as_mut().poll(cx));
        self.uni = None;
        Poll::Ready(stream.map(SendStream::new).map_err(lost))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(varint(code.value()), reason);
    }
}

fn varint(code: u64) -> VarInt {
    VarInt::from_u64(code).unwrap_or(VarInt::MAX)
}

fn id(id: quinn::StreamId) -> StreamId {
    // Both types hold any number of 62 bits, so the fallback is never used.
    let id: u64 = VarInt::from(id).into_inner();
    StreamId::try_from(id).unwrap_or_else(|_| unreachable!("a stream id of QUIC"))
}

pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

pub(crate) struct RecvStream {
    stream: quinn::RecvStream,
    buffer: BytesMut,
    head_left: Option<Arc<AtomicUsize>>,
    ended: bool,
}

impl RecvStream {
    fn new(stream: quinn::RecvStream, head_left: Option<Arc<AtomicUsize>>) -> Self {
        RecvStream {
            stream,
            buffer: BytesMut::new(),
            head_left,
            ended: false,
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.ended {
            return Poll::Ready(Ok(None));
        }
        if let Some(left) = &self.head_left
            && left.load(Ordering::Relaxed) == 0
        {
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                error_code: Code::H3_EXCESSIVE_LOAD.value(),
            }));
        }
        self.buffer.resize(READ, 0);
        let read = ready!(self.stream.poll_read(cx, &mut self.buffer[..]));
        let n = match read {
            Ok(n) => n,
            Err(ReadError::Reset(code)) => {
                return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                    error_code: code.into_inner(),
                }));
            }
            Err(ReadError::ConnectionLost(e)) => return Poll::Ready(Err(lost(e))),
            Err(e) => return Poll::Ready(Err(StreamErrorIncoming::Unknown(Box::new(e)))),
        };
        self.ended = n == 0;
        if let Some(left) = &self.head_left {
            let now = left.load(Ordering::Relaxed);
            if now != usize::MAX {
                left.store(now.saturating_sub(n), Ordering::Relaxed);
            }
        }
        let data = self.buffer.split_to(n).freeze();
        Poll::Ready(Ok(Some(data).filter(|d| !d.is_empty())))
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.stream.stop(varint(code));
    }

    fn recv_id(&self) -> StreamId {
        id(self.stream.id())
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.stream.stop(varint(Code::H3_NO_ERROR.value()));
        }
    }
}

pub(crate) struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
    /// Finished or reset.
    ended: bool,
    rejected: Arc<AtomicBool>,
}

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        SendStream {
            stream,
            writing: None,
            ended: false,
            rejected: Arc::default(),
        }
    }
}

// Nothing in here is pinned.
impl<B: Buf> Unpin for SendStream<B> {}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        while let Some(data) = self.writing.as_mut().filter(|d| d.has_remaining()) {
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()));
            match written {
                Ok(n) => data.advance(n),
                Err(WriteError::Stopped(code)) => {
                    return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                        error_code: code.into_inner(),
                    }));
                }
                Err(WriteError::ConnectionLost(e)) => return Poll::Ready(Err(lost(e))),
                Err(e) => return Poll::Ready(Err(StreamErrorIncoming::Unknown(Box::new(e)))),
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::Unknown(
                "a frame is not sent yet".into(),
            ));
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        self.ended = true;
        let finished = self.stream.finish();
        Poll::Ready(finished.map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, code: u64) {
        self.ended = true;
        let _ = self.stream.reset(varint(code));
    }

    fn send_id(&self) -> StreamId {
        id(self.stream.id())
    }
}

impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        // The library would finish the stream, and a part would look like the whole.
        if !self.ended {
            let code = if self.rejected.load(Ordering::Relaxed) {
                Code::H3_REQUEST_REJECTED
            } else {
                Code::H3_REQUEST_CANCELLED
            };
            let _ = self.stream.reset(varint(code.value()));
        }
    }
}
