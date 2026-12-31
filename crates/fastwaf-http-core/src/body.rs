//! Message bodies on their way through the proxy.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::RecvStream;
use http::header::{HeaderMap, HeaderName};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::framing::{Reject, forbidden_trailer, imitates_header};
use crate::h1::Shared;
use crate::http3::RequestBody;
use crate::inspect::{Ending, Gated, MemoryBudget, Refused, RequestEnd, Reservation};
use crate::mirror::Tap;
use crate::upstream::BackendBody;

/// Why a body ended early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BodyError {
    #[error("the client went away")]
    Aborted,
    #[error("malformed body: {0}")]
    Rejected(Reject),
    #[error("no data in time")]
    Idle,
    #[error("the request took too long")]
    Deadline,
    #[error("the exchange is over")]
    Over,
    #[error("the backend broke off")]
    Backend,
    #[error("the inspection refused the rest of the body")]
    Refused,
    #[error("the inspection failed")]
    Hook,
}

/// What became of a request body; outlives the body itself.
#[derive(Debug, Default)]
pub(crate) struct BodyState {
    complete: AtomicBool,
    failed: Mutex<Option<BodyError>>,
    refused: Mutex<Option<Refused>>,
}

impl BodyState {
    /// The last byte of the request was read.
    pub(crate) fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    pub(crate) fn failure(&self) -> Option<BodyError> {
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records why the inspection stopped a body that was already on its way.
    pub(crate) fn refuse(&self, refused: Refused) {
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused);
        self.fail(BodyError::Refused);
    }

    pub(crate) fn take_refused(&self) -> Option<Refused> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn finish(&self) {
        self.complete.store(true, Ordering::Release);
    }

    fn fail(&self, e: BodyError) {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(e);
    }
}

pub(crate) enum Source {
    Empty,
    H1(Incoming, Arc<Shared>),
    H2(RecvStream),
    H3(Box<RequestBody>),
}

/// A timer that is armed while its owner waits.
#[derive(Default)]
pub(crate) struct IdleTimer(Option<Pin<Box<Sleep>>>);

impl IdleTimer {
    pub(crate) fn poll_expired(&mut self, cx: &mut Context<'_>, after: Duration) -> Poll<()> {
        self.0
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(after)))
            .as_mut()
            .poll(cx)
    }

    pub(crate) fn reset(&mut self) {
        self.0 = None;
    }
}

/// The least a client takes of its responses while memory is short.
const SLOWEST: u64 = 1024;

/// How long a client may take nothing of what waits for it. While memory is short that is a
/// third of the usual time, and over the whole of it the client has to take [`SLOWEST`] bytes
/// per second.
pub(crate) struct Stall {
    limit: Duration,
    budget: Arc<dyn MemoryBudget>,
    timer: IdleTimer,
    since: Option<Instant>,
    /// Time spent waiting for the client, and what it took meanwhile.
    waited: Duration,
    taken: u64,
}

impl Stall {
    pub(crate) fn new(limit: Duration, budget: Arc<dyn MemoryBudget>) -> Self {
        Stall {
            limit,
            budget,
            timer: IdleTimer::default(),
            since: None,
            waited: Duration::ZERO,
            taken: 0,
        }
    }

    /// The client took `bytes`.
    pub(crate) fn progress(&mut self, bytes: usize) {
        self.taken = self.taken.saturating_add(bytes as u64);
        if let Some(since) = self.since.take() {
            self.timer.reset();
            self.waited += since.elapsed();
            if self.waited >= self.limit && !self.is_too_slow(self.waited) {
                self.waited = Duration::ZERO;
                self.taken = 0;
            }
        }
    }

    fn is_too_slow(&self, waited: Duration) -> bool {
        waited >= self.limit && self.taken / SLOWEST < waited.as_secs()
    }

    /// Ready when the client has to go. Called while it takes nothing.
    pub(crate) fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let early = self.limit / 3;
        let since = *self.since.get_or_insert_with(Instant::now);
        loop {
            let now = since.elapsed();
            if now >= self.limit {
                return Poll::Ready(());
            }
            let slow = now >= early || self.is_too_slow(self.waited + now);
            if slow && self.budget.is_short() {
                return Poll::Ready(());
            }
            let next = if now < early {
                early - now
            } else {
                (self.limit - now).min(early / 10)
            };
            ready!(
                self.timer
                    .poll_expired(cx, next.max(Duration::from_millis(1)))
            );
            self.timer.reset();
        }
    }
}

/// The body of a client's request, checked against its declared length.
pub(crate) struct ClientBody {
    source: Source,
    length: Option<u64>,
    seen: u64,
    data_done: bool,
    idle: Duration,
    timer: IdleTimer,
    state: Arc<BodyState>,
    /// Asks the HTTP/2 stream for `100 Continue`; hyper does this itself for HTTP/1.1.
    go_ahead: Option<oneshot::Sender<()>>,
    over: Option<Pin<Box<WaitForCancellationFutureOwned>>>,
    /// Headers of the route that no trailer may imitate.
    guarded: Vec<HeaderName>,
}

impl ClientBody {
    pub(crate) fn new(
        source: Source,
        length: Option<u64>,
        idle: Duration,
        go_ahead: Option<oneshot::Sender<()>>,
    ) -> Self {
        let state = Arc::new(BodyState::default());
        if matches!(source, Source::Empty) {
            state.finish();
        }
        ClientBody {
            source,
            length,
            seen: 0,
            data_done: false,
            idle,
            timer: IdleTimer::default(),
            state,
            go_ahead,
            over: None,
            guarded: Vec::new(),
        }
    }

    pub(crate) fn state(&self) -> Arc<BodyState> {
        Arc::clone(&self.state)
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.source, Source::Empty)
    }

    /// The last byte was read.
    pub(crate) fn is_complete(&self) -> bool {
        self.state.is_complete()
    }

    /// All declared bytes were read; trailers may follow.
    pub(crate) fn at_declared_end(&self) -> bool {
        self.length == Some(self.seen)
    }

    pub(crate) fn set_idle(&mut self, idle: Duration) {
        self.idle = idle;
    }

    pub(crate) fn guard_trailers(&mut self, names: Vec<HeaderName>) {
        self.guarded = names;
    }

    /// Ends the body with an error when `over` resolves.
    pub(crate) fn end_with(&mut self, over: WaitForCancellationFutureOwned) {
        self.over = Some(Box::pin(over));
    }

    fn poll_source(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match &mut self.source {
            Source::Empty => Poll::Ready(None),
            Source::H1(incoming, shared) => {
                let frame = ready!(Pin::new(incoming).poll_frame(cx));
                Poll::Ready(frame.map(|f| {
                    f.map_err(|_| {
                        shared
                            .reject()
                            .map_or(BodyError::Aborted, BodyError::Rejected)
                    })
                }))
            }
            Source::H3(body) => body.poll_next(cx),
            Source::H2(stream) => {
                if !self.data_done {
                    match ready!(stream.poll_data(cx)) {
                        Some(Ok(data)) => {
                            let _ = stream.flow_control().release_capacity(data.len());
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                        Some(Err(_)) => return Poll::Ready(Some(Err(BodyError::Aborted))),
                        None => self.data_done = true,
                    }
                }
                Poll::Ready(match ready!(stream.poll_trailers(cx)) {
                    Ok(None) => None,
                    Ok(Some(t)) if t.keys().any(forbidden_trailer) => {
                        Some(Err(BodyError::Rejected(Reject::Chunk)))
                    }
                    Ok(Some(t)) => Some(Ok(Frame::trailers(t))),
                    Err(_) => Some(Err(BodyError::Aborted)),
                })
            }
        }
    }

    pub(crate) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(e) = self.state.failure() {
            return Poll::Ready(Some(Err(e)));
        }
        if self.state.is_complete() {
            return Poll::Ready(None);
        }
        if let Some(go) = self.go_ahead.take() {
            let _ = go.send(());
        }
        let result = if self
            .over
            .as_mut()
            .is_some_and(|o| o.as_mut().poll(cx).is_ready())
        {
            Some(Err(BodyError::Over))
        } else {
            match self.poll_source(cx) {
                Poll::Ready(r) => r,
                Poll::Pending => {
                    ready!(self.timer.poll_expired(cx, self.idle));
                    Some(Err(BodyError::Idle))
                }
            }
        };
        self.timer.reset();
        let result = match result {
            Some(Ok(frame))
                if frame
                    .trailers_ref()
                    .is_some_and(|t| t.keys().any(|n| imitates_header(n, &self.guarded))) =>
            {
                Some(Err(BodyError::Rejected(Reject::Chunk)))
            }
            Some(Ok(frame)) => {
                self.seen += frame.data_ref().map_or(0, |d| d.len() as u64);
                match self.length {
                    Some(n) if self.seen > n => {
                        Some(Err(BodyError::Rejected(Reject::LengthMismatch)))
                    }
                    Some(n) if self.seen == n && matches!(self.source, Source::H1(..)) => {
                        self.state.finish();
                        Some(Ok(frame))
                    }
                    _ => Some(Ok(frame)),
                }
            }
            None if self.length.is_some_and(|n| n != self.seen) => {
                Some(Err(BodyError::Rejected(Reject::LengthMismatch)))
            }
            None => {
                self.state.finish();
                None
            }
            error => error,
        };
        if let Some(Err(e)) = &result {
            self.state.fail(*e);
        }
        Poll::Ready(result)
    }

    pub(crate) async fn next(&mut self) -> Option<Result<Frame<Bytes>, BodyError>> {
        std::future::poll_fn(|cx| self.poll_next(cx)).await
    }
}

/// What follows the first data of a [`ForwardBody`].
pub(crate) enum Rest {
    End,
    Trailers(HeaderMap),
    Open(ClientBody),
    Gated(Gated),
}

/// The body of the request to the backend.
pub(crate) struct ForwardBody {
    first: Option<Bytes>,
    rest: Rest,
    remaining: Option<u64>,
    tap: Option<Box<Tap>>,
}

impl ForwardBody {
    pub(crate) fn new(first: Option<Bytes>, rest: Rest, length: Option<u64>) -> Self {
        ForwardBody {
            first,
            rest,
            remaining: length,
            tap: None,
        }
    }

    pub(crate) fn empty() -> Self {
        ForwardBody::new(None, Rest::End, Some(0))
    }

    /// The number of bytes, when it is known.
    pub(crate) fn length(&self) -> Option<u64> {
        self.remaining
    }

    /// The body and its trailers when all of it was read already.
    pub(crate) fn whole(&self) -> Option<(Bytes, Option<&HeaderMap>)> {
        let trailers = match &self.rest {
            Rest::End => None,
            Rest::Trailers(t) => Some(t),
            Rest::Open(_) | Rest::Gated(_) => return None,
        };
        Some((self.first.clone().unwrap_or_default(), trailers))
    }

    /// Copies everything that is read from now on to `tap`.
    pub(crate) fn tap(&mut self, tap: Tap) {
        self.tap = Some(Box::new(tap));
    }

    /// Ends a body that is still being read when `over` resolves.
    pub(crate) fn end_with(&mut self, over: WaitForCancellationFutureOwned) {
        match &mut self.rest {
            Rest::Open(body) => body.end_with(over),
            Rest::Gated(gated) => gated.end_with(over),
            Rest::End | Rest::Trailers(_) => {}
        }
    }
}

impl Body for ForwardBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let me = self.get_mut();
        let frame = if let Some(data) = me.first.take() {
            Some(Ok(Frame::data(data)))
        } else {
            match &mut me.rest {
                Rest::End => None,
                Rest::Trailers(_) => match std::mem::replace(&mut me.rest, Rest::End) {
                    Rest::Trailers(t) => Some(Ok(Frame::trailers(t))),
                    _ => None,
                },
                Rest::Open(body) => ready!(body.poll_next(cx)),
                Rest::Gated(gated) => ready!(gated.poll_next(cx)),
            }
        };
        if let (Some(Ok(f)), Some(left)) = (&frame, &mut me.remaining) {
            *left = left.saturating_sub(f.data_ref().map_or(0, |d| d.len() as u64));
        }
        if let Some(tap) = &mut me.tap {
            let failed = match &frame {
                Some(Ok(f)) => {
                    tap.see(f);
                    false
                }
                Some(Err(_)) => true,
                None => false,
            };
            if failed {
                me.tap = None;
            } else if frame.is_none() || me.is_end_stream() {
                me.tap.take().into_iter().for_each(|t| t.complete());
            }
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none()
            && match &self.rest {
                Rest::End => true,
                Rest::Trailers(_) => false,
                Rest::Open(body) => body.is_complete(),
                Rest::Gated(gated) => gated.is_done(),
            }
    }

    fn size_hint(&self) -> SizeHint {
        self.remaining
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

/// A body made from another one. It keeps the time limits of the body inside.
pub(crate) trait Layer: Send {
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>>;

    fn is_end_stream(&self) -> bool;

    fn size_hint(&self) -> SizeHint;
}

pub(crate) enum ReplySource {
    Full(Option<Bytes>),
    /// Trailers-only or a finished body.
    Backend(Box<BackendBody>),
    Layer(Box<dyn Layer>),
}

/// The body of a response to the client.
pub(crate) struct ReplyBody {
    source: ReplySource,
    idle: Duration,
    timer: IdleTimer,
    deadline: Option<Pin<Box<Sleep>>>,
    /// Reports the end of the request to the inspection.
    ending: Option<Ending>,
    /// How long the client may take no data; the listener's limit when absent.
    pub(crate) stall: Option<Duration>,
    /// Released when the exchange is over.
    pub(crate) in_flight: Option<InFlight>,
    /// Memory that the exchange takes until then.
    pub(crate) held: Vec<Reservation>,
}

/// Runs a callback on drop: tells the connection that a response is finished.
pub(crate) struct InFlight(pub(crate) Arc<Shared>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.finished();
    }
}

impl Drop for ReplyBody {
    fn drop(&mut self) {
        if self.is_end_stream()
            && let Some(ending) = &mut self.ending
        {
            ending.set(RequestEnd::Completed);
        }
    }
}

impl ReplyBody {
    /// Ties the end of the inspection to the end of this body.
    pub(crate) fn ending(mut self, ending: Option<Ending>) -> Self {
        self.ending = ending;
        self
    }

    fn fail(&mut self, error: BodyError) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(ending) = &mut self.ending {
            ending.set(match error {
                BodyError::Idle | BodyError::Deadline => RequestEnd::Timeout,
                BodyError::Refused => RequestEnd::Completed,
                _ => RequestEnd::GatewayError,
            });
        }
        Poll::Ready(Some(Err(error)))
    }

    pub(crate) fn full(data: Bytes) -> Self {
        ReplyBody::of(ReplySource::Full(Some(data).filter(|d| !d.is_empty())))
    }

    pub(crate) fn layer(layer: impl Layer + 'static) -> Self {
        ReplyBody::of(ReplySource::Layer(Box::new(layer)))
    }

    fn of(source: ReplySource) -> Self {
        ReplyBody {
            source,
            idle: Duration::MAX,
            timer: IdleTimer::default(),
            deadline: None,
            ending: None,
            stall: None,
            in_flight: None,
            held: Vec::new(),
        }
    }

    pub(crate) fn backend(body: BackendBody, idle: Duration, deadline: Option<Instant>) -> Self {
        let mut reply = ReplyBody::of(ReplySource::Backend(Box::new(body)));
        reply.idle = idle;
        reply.deadline = deadline.map(|d| Box::pin(tokio::time::sleep_until(d)));
        reply
    }

    pub(crate) async fn next(&mut self) -> Option<Result<Frame<Bytes>, BodyError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_frame(cx)).await
    }

    /// All announced bytes were read; trailers may follow.
    pub(crate) fn at_declared_end(&self) -> bool {
        self.size_hint().exact() == Some(0)
    }
}

impl Body for ReplyBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let me = self.get_mut();
        let body = match &mut me.source {
            ReplySource::Full(data) => {
                return Poll::Ready(data.take().map(|d| Ok(Frame::data(d))));
            }
            ReplySource::Backend(body) => body,
            ReplySource::Layer(layer) => {
                return match ready!(layer.poll_next(cx)) {
                    Some(Err(e)) => me.fail(e),
                    frame => Poll::Ready(frame),
                };
            }
        };
        if let Some(d) = &mut me.deadline
            && d.as_mut().poll(cx).is_ready()
        {
            return me.fail(BodyError::Deadline);
        }
        let frame = match body.poll_next(cx) {
            Poll::Ready(f) => f,
            Poll::Pending => {
                ready!(me.timer.poll_expired(cx, me.idle));
                return me.fail(BodyError::Idle);
            }
        };
        me.timer.reset();
        if let Some(Err(e)) = frame {
            return me.fail(e);
        }
        Poll::Ready(frame.map(|f| {
            f.map(|f| match f.into_trailers() {
                Ok(t) => Frame::trailers(clean_trailers(t)),
                Err(f) => f,
            })
        }))
    }

    fn is_end_stream(&self) -> bool {
        match &self.source {
            ReplySource::Full(data) => data.is_none(),
            ReplySource::Backend(body) => body.is_end_stream(),
            ReplySource::Layer(layer) => layer.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.source {
            ReplySource::Full(d) => SizeHint::with_exact(d.as_ref().map_or(0, |d| d.len() as u64)),
            ReplySource::Backend(body) => body.size_hint(),
            ReplySource::Layer(layer) => layer.size_hint(),
        }
    }
}

fn clean_trailers(mut trailers: HeaderMap) -> HeaderMap {
    let drop: Vec<_> = trailers
        .keys()
        .filter(|n| forbidden_trailer(n))
        .cloned()
        .collect();
    for name in drop {
        trailers.remove(name);
    }
    trailers
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Budget(AtomicBool);

    impl MemoryBudget for Budget {
        fn try_reserve(&self, _: u64) -> Option<Reservation> {
            Some(Box::new(()))
        }

        fn is_short(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Seconds until a client that takes `bytes` every `pause` has to go, 200 at most.
    async fn patience(short: bool, bytes: usize, pause: Duration) -> u64 {
        let budget = Arc::new(Budget(AtomicBool::new(short)));
        let mut stall = Stall::new(Duration::from_secs(30), budget);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(200) {
            let expired = std::future::poll_fn(|cx| stall.poll_expired(cx));
            if tokio::time::timeout(pause, expired).await.is_ok() {
                break;
            }
            stall.progress(bytes);
        }
        start.elapsed().as_secs().min(200)
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_takes_nothing_goes_earlier_while_memory_is_short() {
        let never = Duration::from_secs(1000);
        assert_eq!(patience(false, 0, never).await, 30);
        assert_eq!(patience(true, 0, never).await, 10);
        // Slow, but it takes something.
        let second = Duration::from_secs(1);
        assert_eq!(patience(true, 4096, second).await, 200);
        assert_eq!(patience(true, 40_000, Duration::from_secs(9)).await, 200);
        assert_eq!(patience(false, 1, second).await, 200);
        let trickle = patience(true, 1, second).await;
        assert!((30..=31).contains(&trickle), "{trickle}");
    }

    #[tokio::test(start_paused = true)]
    async fn memory_that_gets_short_while_a_client_waits_counts() {
        let budget = Arc::new(Budget(AtomicBool::new(false)));
        let mut stall = Stall::new(Duration::from_secs(30), budget.clone());
        let start = Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            budget.0.store(true, Ordering::SeqCst);
        });
        std::future::poll_fn(|cx| stall.poll_expired(cx)).await;
        assert!((15..=16).contains(&start.elapsed().as_secs()));
    }
}
