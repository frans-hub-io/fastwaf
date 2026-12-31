//! The inspection of responses.
//!
//! The hook sees the head the backend sent, without hop-by-hop and framing headers and before
//! the header changes of the route. As long as the client has got nothing, the hook can answer
//! in place of the backend. After that a decision can only break the response off: the
//! connection closes before the end of the body, or the stream is reset.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{HeaderName, StatusCode};
use http_body::{Body, Frame, SizeHint};

use crate::body::{BodyError, Layer, ReplyBody};
use crate::headers::HeaderChanges;
use crate::inspect::{
    Buffer, ClientMemory, DenyResponse, HookFailure, HookMemory, MemoryBudget as _, Refused,
    Session, ask, checked,
};

/// What follows when the inspection of a response or of a WebSocket message fails: an error, a
/// panic, a timeout, a decision that is not possible, or no memory for the buffer of a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnFailure {
    /// The client gets 503, or a response that breaks off when its head was already sent. A
    /// WebSocket is closed with 1011.
    Close,
    /// The rest of the response, or the message, passes without inspection.
    Open,
}

/// The head of a backend's response.
#[derive(Clone, Debug)]
pub struct ResponseHead {
    /// The status; 101 for an accepted WebSocket.
    pub status: StatusCode,
    /// The headers without hop-by-hop and framing headers. The body is as the backend sent it,
    /// so `Content-Encoding` applies.
    pub headers: HeaderMap,
    /// The declared length of the body, also of one that is not sent because of `HEAD`.
    pub content_length: Option<u64>,
    /// A body or trailers may follow.
    pub has_body: bool,
}

/// How the body of a response is passed to
/// [`Inspection::response_body`](crate::Inspection::response_body).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseDelivery {
    /// In one call, once it is complete or longer than `max_bytes`; the client gets nothing
    /// before the decision. Of a longer body the hook sees the beginning, without `end`, and
    /// decides whether the rest may follow.
    Buffered {
        /// The most that is held back, apart from the last part read.
        max_bytes: u64,
    },
    /// Part by part, after the head was sent; a part follows after its own decision.
    Streamed {
        /// Parts that start behind this many bytes are not inspected.
        max_bytes: u64,
        /// The hook may send other bytes than it got. The response then goes without its
        /// length, and a failure of the hook always breaks it off, because the hook may hold
        /// bytes back.
        rewrite: bool,
    },
}

/// The decision on the head of a response. A change of a header that only the proxy writes
/// counts as an error of the hook.
#[derive(Clone, Debug)]
pub enum ResponseDecision {
    /// Send the response; its body needs no inspection.
    Pass(HeaderChanges),
    /// Send the response with these changes, and inspect its body.
    InspectBody(HeaderChanges, ResponseDelivery),
    /// Send this in place of the response.
    Deny(DenyResponse),
}

/// The decision on a part of the body.
#[derive(Clone, Debug)]
pub enum ResponseBodyDecision {
    /// Send this part; the decision is still open. Counts as an error for a buffered body and
    /// for the last part of a streamed one.
    Continue,
    /// Send this, which may be empty, in place of the part; the decision is still open. Only
    /// for a streamed body with `rewrite`, and not for its last part.
    Substitute(Bytes),
    /// Send this, which may be empty: the part became more than one piece. The next piece is
    /// asked for with an empty part, without `end`. Only for a streamed body with `rewrite`.
    More(Bytes),
    /// Send everything without further inspection. Header changes take effect while the head
    /// is held back, that is for a buffered body.
    Pass(HeaderChanges),
    /// Send this in place of a buffered body, with these header changes. The trailers and the
    /// headers that describe the bytes of the old body (`ETag`, digests, ranges) are dropped.
    /// Counts as an error when the body was longer than the limit. Of a streamed body with
    /// `rewrite` it replaces this part, and the rest follows without inspection; of one
    /// without it is an error.
    Replace(HeaderChanges, Bytes),
    /// Send this in place of the response, or break off a response whose head was sent.
    Deny(DenyResponse),
}

/// The decision on the trailers.
#[derive(Clone, Debug)]
pub enum ResponseTrailersDecision {
    /// Send the trailers.
    Pass {
        /// The end of a streamed body that the hook held back; an error without `rewrite`.
        before: Bytes,
        /// Changes to the trailers.
        trailers: HeaderChanges,
    },
    /// As [`ResponseBodyDecision::Deny`].
    Deny(DenyResponse),
}

impl Default for ResponseTrailersDecision {
    fn default() -> Self {
        ResponseTrailersDecision::Pass {
            before: Bytes::new(),
            trailers: HeaderChanges::default(),
        }
    }
}

/// A response on its way to the client.
pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) length: Option<u64>,
    /// A response to `HEAD`: the length describes a body that is not sent.
    pub(crate) head_only: bool,
    pub(crate) body: ReplyBody,
}

/// What the steps of one response share.
pub(crate) struct Inspecting<'a> {
    pub(crate) session: &'a Arc<Session>,
    pub(crate) timeout: Duration,
    pub(crate) on_failure: OnFailure,
    pub(crate) budget: &'a ClientMemory,
}

/// A decoder of the hook and one piece of its output.
const DECODING: u64 = 160 * 1024;

/// The content coding of a body, if it has one.
fn coding(headers: &HeaderMap) -> Option<&HeaderValue> {
    let coding = headers.get(header::CONTENT_ENCODING);
    coding.filter(|c| !c.as_bytes().eq_ignore_ascii_case(b"identity"))
}

/// The most that `sent` bytes can become when the hook decodes them.
fn decoded(headers: &HeaderMap, sent: usize, max: u64) -> u64 {
    /// The most that deflate makes of one byte.
    const DEFLATE: u64 = 1032;
    match coding(headers) {
        None => 0,
        Some(c) if c.as_bytes().eq_ignore_ascii_case(b"br") => max,
        Some(_) => max.min(DEFLATE.saturating_mul(sent as u64)),
    }
}

impl Inspecting<'_> {
    /// Asks for the decisions that must come before the head is sent.
    pub(crate) async fn run(&self, mut reply: Reply) -> Result<Reply, Refused> {
        let has_body = !reply.body.is_end_stream();
        let head = ResponseHead {
            status: reply.status,
            headers: reply.headers.clone(),
            content_length: reply.length,
            has_body,
        };
        let asked = ask(self.session, self.timeout, |i| i.response_head(head)).await;
        let asked = asked.and_then(|d| {
            Ok(match d {
                ResponseDecision::Pass(c) => (checked(c)?, None),
                ResponseDecision::InspectBody(c, d) => (checked(c)?, Some(d)),
                ResponseDecision::Deny(r) => return Err(Refused::Deny(Box::new(r))),
            })
        });
        let (changes, delivery) = match asked {
            Ok(v) => v,
            Err(refused) => {
                self.survives(refused)?;
                return Ok(reply);
            }
        };
        let coded = coding(&reply.headers).is_some();
        changes.apply(&mut reply.headers);
        match delivery {
            None => Ok(reply),
            Some(_) if !has_body => self.buffered(reply, 0).await,
            Some(ResponseDelivery::Buffered { max_bytes }) => self.buffered(reply, max_bytes).await,
            Some(ResponseDelivery::Streamed { max_bytes, rewrite }) => {
                let first = if coded { DECODING } else { 0 };
                let Some(reserved) = self.budget.try_reserve(first) else {
                    self.survives(Refused::NoMemory)?;
                    return Ok(reply);
                };
                if rewrite {
                    reply.length = None;
                }
                let gate = Gate {
                    body: std::mem::replace(&mut reply.body, ReplyBody::full(Bytes::new())),
                    session: Arc::clone(self.session),
                    timeout: self.timeout,
                    on_failure: self.on_failure,
                    left: max_bytes,
                    rewrite,
                    open: true,
                    more: None,
                    memory: self.budget.clone(),
                    held: HookMemory::new(first, reserved),
                };
                reply.body = ReplyBody::layer(Gated::new(gate));
                Ok(reply)
            }
        }
    }

    fn survives(&self, refused: Refused) -> Result<(), Refused> {
        match (refused, self.on_failure) {
            (Refused::Hook(_) | Refused::NoMemory, OnFailure::Open) => Ok(()),
            (refused, _) => Err(refused),
        }
    }

    async fn buffered(&self, mut reply: Reply, max_bytes: u64) -> Result<Reply, Refused> {
        if reply.head_only {
            // The body this length belongs to might have been replaced.
            reply.length = None;
        }
        let wanted = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let read = self.read(&mut reply.body, wanted).await?;
        let mut kept = Kept {
            first: Some(read.data.clone()).filter(|d| !d.is_empty()),
            second: read.unbuffered,
            trailers: read.trailers.clone(),
            rest: (!read.ended)
                .then(|| std::mem::replace(&mut reply.body, ReplyBody::full(Bytes::new()))),
        };
        let decoded = decoded(&reply.headers, read.data.len(), max_bytes);
        let decoding = self.budget.try_reserve(decoded);
        if decoding.is_none() && !read.no_memory {
            self.survives(Refused::NoMemory)?;
        }
        if decoding.is_some() && !read.no_memory {
            match self.judge(&read.data, read.ended, read.trailers).await {
                Ok(Judged {
                    changes,
                    body,
                    trailers,
                }) => {
                    for c in &changes {
                        c.apply(&mut reply.headers);
                    }
                    if let Some(body) = body {
                        drop_descriptions(&mut reply.headers);
                        drop(decoding);
                        reply.body = ReplyBody::full(Buffer::hold(body, self.budget)?);
                        return Ok(reply);
                    }
                    kept.trailers = trailers;
                }
                Err(refused) => self.survives(refused)?,
            }
        }
        reply.body = if kept.is_plain() {
            ReplyBody::full(kept.first.unwrap_or_default())
        } else {
            ReplyBody::layer(kept)
        };
        Ok(reply)
    }

    async fn judge(
        &self,
        data: &Bytes,
        ended: bool,
        trailers: Option<HeaderMap>,
    ) -> Result<Judged, Refused> {
        let mut out = Judged::default();
        let data = data.clone();
        let decision = ask(self.session, self.timeout, |i| i.response_body(data, ended)).await?;
        out.settle(decision, ended)?;
        if let Some(mut t) = trailers {
            let asked = t.clone();
            let decision = ask(self.session, self.timeout, |i| i.response_trailers(asked)).await?;
            match decision {
                ResponseTrailersDecision::Pass { before, trailers } if before.is_empty() => {
                    checked(trailers)?.apply(&mut t);
                }
                ResponseTrailersDecision::Pass { .. } => {
                    return Err(Refused::Hook(HookFailure::NotReplaceable));
                }
                ResponseTrailersDecision::Deny(r) => return Err(Refused::Deny(Box::new(r))),
            }
            out.trailers = Some(t);
        }
        Ok(out)
    }

    async fn read(&self, body: &mut ReplyBody, wanted: usize) -> Result<Read, Refused> {
        let mut read = Read::default();
        let expected = body
            .size_hint()
            .exact()
            .and_then(|n| usize::try_from(n).ok());
        let expected = expected.map_or(wanted, |n| n.min(wanted));
        let mut buffer = match Buffer::new(expected, self.budget) {
            Ok(buffer) => buffer,
            Err(refused) => {
                self.survives(refused)?;
                read.no_memory = true;
                return Ok(read);
            }
        };
        loop {
            if body.is_end_stream() {
                read.ended = true;
                break;
            }
            let Some(frame) = body.next().await else {
                read.ended = true;
                break;
            };
            match frame.map_err(Refused::Backend)?.into_data() {
                Ok(chunk) => {
                    if let Err(refused) = buffer.push(&chunk, self.budget) {
                        self.survives(refused)?;
                        read.no_memory = true;
                        read.unbuffered = Some(chunk);
                        break;
                    }
                    if buffer.len() > wanted {
                        read.ended = body.is_end_stream();
                        break;
                    }
                }
                Err(frame) => {
                    read.trailers = frame.into_trailers().ok();
                    read.ended = true;
                    break;
                }
            }
        }
        read.data = buffer.finish();
        Ok(read)
    }
}

/// Headers about the bytes of a body that was replaced.
fn drop_descriptions(headers: &mut HeaderMap) {
    const DESCRIBING: [HeaderName; 7] = [
        header::ETAG,
        header::ACCEPT_RANGES,
        header::CONTENT_RANGE,
        HeaderName::from_static("content-md5"),
        HeaderName::from_static("digest"),
        HeaderName::from_static("content-digest"),
        HeaderName::from_static("repr-digest"),
    ];
    for name in DESCRIBING {
        headers.remove(name);
    }
}

#[derive(Default)]
struct Read {
    data: Bytes,
    /// A part there was no memory for.
    unbuffered: Option<Bytes>,
    trailers: Option<HeaderMap>,
    ended: bool,
    no_memory: bool,
}

#[derive(Default)]
struct Judged {
    changes: Vec<HeaderChanges>,
    body: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Judged {
    fn settle(&mut self, decision: ResponseBodyDecision, complete: bool) -> Result<(), Refused> {
        match decision {
            ResponseBodyDecision::Pass(c) => self.changes.push(checked(c)?),
            ResponseBodyDecision::Replace(c, body) if complete => {
                self.changes.push(checked(c)?);
                self.body = Some(body);
            }
            ResponseBodyDecision::Replace(..)
            | ResponseBodyDecision::Substitute(_)
            | ResponseBodyDecision::More(_) => {
                return Err(Refused::Hook(HookFailure::NotReplaceable));
            }
            ResponseBodyDecision::Continue => {
                return Err(Refused::Hook(HookFailure::NoFinalDecision));
            }
            ResponseBodyDecision::Deny(r) => return Err(Refused::Deny(Box::new(r))),
        }
        Ok(())
    }
}

/// A body whose beginning was read ahead.
pub(crate) struct Kept {
    pub(crate) first: Option<Bytes>,
    pub(crate) second: Option<Bytes>,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) rest: Option<ReplyBody>,
}

impl Kept {
    fn is_plain(&self) -> bool {
        self.second.is_none() && self.trailers.is_none() && self.rest.is_none()
    }
}

impl Layer for Kept {
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(data) = self.first.take().or_else(|| self.second.take()) {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(rest) = &mut self.rest {
            return Pin::new(rest).poll_frame(cx);
        }
        Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))))
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none()
            && self.second.is_none()
            && self.trailers.is_none()
            && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let held = [&self.first, &self.second];
        let held: usize = held.into_iter().flatten().map(Bytes::len).sum();
        let rest = self
            .rest
            .as_ref()
            .map_or(Some(0), |r| r.size_hint().exact());
        rest.map_or_else(SizeHint::default, |n| SizeHint::with_exact(n + held as u64))
    }
}

/// Lets a streamed body through part by part.
struct Gate {
    body: ReplyBody,
    session: Arc<Session>,
    timeout: Duration,
    on_failure: OnFailure,
    /// Bytes that are still to be inspected.
    left: u64,
    /// The hook may change the bytes.
    rewrite: bool,
    /// The hook has not decided on everything.
    open: bool,
    /// The hook has more output for this part, which is what is left of it.
    more: Option<Part>,
    memory: ClientMemory,
    /// What the hook keeps, and its reservations.
    held: HookMemory,
}

#[derive(Default)]
struct Part {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
    last: bool,
}

impl Gate {
    /// The next part that may be sent. The last bytes of a body with a known length wait for
    /// the final decision, because with them the client has the whole response.
    async fn step(&mut self) -> Result<Part, BodyError> {
        if let Some(part) = self.more.take() {
            return self.judge(part, Bytes::new(), false).await;
        }
        let mut part = Part::default();
        let mut next = self.body.next().await.transpose()?;
        if let Some(frame) = next.take_if(|f| f.is_data()) {
            part.data = frame.into_data().ok();
            if self.body.is_end_stream() {
                part.last = true;
            } else if self.body.at_declared_end() {
                next = self.body.next().await.transpose()?;
                part.last = true;
            }
        } else {
            part.last = true;
        }
        part.trailers = next.and_then(|f| f.into_trailers().ok());
        if !self.open || self.left == 0 {
            return Ok(part);
        }
        let end = part.last && part.trailers.is_none();
        if part.data.is_some() || end {
            let data = part.data.clone().unwrap_or_default();
            self.left = self.left.saturating_sub(data.len() as u64);
            return self.judge(part, data, end).await;
        }
        self.finish(part).await
    }

    /// Asks for the decision on `data`, which is `part` or empty for the next piece of it.
    async fn judge(&mut self, mut part: Part, data: Bytes, end: bool) -> Result<Part, BodyError> {
        let asked = ask(&self.session, self.timeout, |i| {
            Box::pin(async move {
                let decision = i.response_body(data, end).await?;
                Ok((decision, i.response_held()))
            })
        });
        let decision = match asked.await {
            Ok((decision, held)) => self.held.keep(held, &self.memory).map(|()| decision),
            Err(refused) => Err(refused),
        };
        if let Ok(ResponseBodyDecision::More(piece)) = &decision
            && self.rewrite
        {
            let piece = Some(piece.clone()).filter(|p| !p.is_empty());
            part.data = None;
            self.more = Some(part);
            return Ok(Part {
                data: piece,
                ..Part::default()
            });
        }
        let last = part.last && part.trailers.is_none();
        self.settle(decision, last, &mut part.data)?;
        self.finish(part).await
    }

    async fn finish(&mut self, mut part: Part) -> Result<Part, BodyError> {
        if let Some(t) = part.trailers.clone().filter(|_| self.open) {
            let asked = ask(&self.session, self.timeout, |i| i.response_trailers(t)).await;
            self.settle_trailers(asked, &mut part)?;
        }
        Ok(part)
    }

    /// A failure of the hook: the rest passes, or the response breaks off.
    fn failed(&mut self) -> Result<(), BodyError> {
        if self.rewrite || self.on_failure == OnFailure::Close {
            return Err(BodyError::Hook);
        }
        self.open = false;
        Ok(())
    }

    fn settle_trailers(
        &mut self,
        asked: Result<ResponseTrailersDecision, Refused>,
        part: &mut Part,
    ) -> Result<(), BodyError> {
        let (before, changes) = match asked {
            Ok(ResponseTrailersDecision::Pass { before, trailers })
                if self.rewrite || before.is_empty() =>
            {
                (before, trailers)
            }
            Ok(ResponseTrailersDecision::Deny(_)) => return Err(BodyError::Refused),
            Ok(_) | Err(_) => return self.failed(),
        };
        let Ok(changes) = checked(changes) else {
            return self.failed();
        };
        if let Some(t) = &mut part.trailers {
            changes.apply(t);
        }
        if !before.is_empty() {
            part.data = Some(match part.data.take() {
                Some(data) => [data, before].concat().into(),
                None => before,
            });
        }
        self.open = false;
        Ok(())
    }

    fn settle(
        &mut self,
        asked: Result<ResponseBodyDecision, Refused>,
        last: bool,
        data: &mut Option<Bytes>,
    ) -> Result<(), BodyError> {
        match asked {
            Ok(ResponseBodyDecision::Continue) if !last => return Ok(()),
            Ok(ResponseBodyDecision::Substitute(with)) if self.rewrite && !last => {
                *data = Some(with);
                return Ok(());
            }
            Ok(ResponseBodyDecision::Replace(_, with)) if self.rewrite => *data = Some(with),
            Ok(ResponseBodyDecision::Pass(_)) => {}
            Ok(ResponseBodyDecision::Deny(_)) => return Err(BodyError::Refused),
            Ok(_) | Err(_) => return self.failed(),
        }
        self.open = false;
        Ok(())
    }
}

type StepFuture = Pin<Box<dyn Future<Output = (Box<Gate>, Result<Part, BodyError>)> + Send>>;

enum GateState {
    Idle(Box<Gate>),
    Busy(StepFuture),
    Done,
}

struct Gated {
    state: GateState,
    trailers: Option<HeaderMap>,
    left: Option<u64>,
}

impl Gated {
    fn new(gate: Gate) -> Self {
        Gated {
            left: gate.body.size_hint().exact().filter(|_| !gate.rewrite),
            state: GateState::Idle(Box::new(gate)),
            trailers: None,
        }
    }
}

impl Layer for Gated {
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        loop {
            match std::mem::replace(&mut self.state, GateState::Done) {
                GateState::Done => {
                    let trailers = self.trailers.take();
                    return Poll::Ready(trailers.map(|t| Ok(Frame::trailers(t))));
                }
                GateState::Idle(mut gate) => {
                    self.state = GateState::Busy(Box::pin(async move {
                        let part = gate.step().await;
                        (gate, part)
                    }));
                }
                GateState::Busy(mut step) => {
                    let Poll::Ready((gate, part)) = step.as_mut().poll(cx) else {
                        self.state = GateState::Busy(step);
                        return Poll::Pending;
                    };
                    let part = match part {
                        Ok(part) => part,
                        Err(e) => return Poll::Ready(Some(Err(e))),
                    };
                    self.trailers = part.trailers;
                    if !part.last {
                        self.state = GateState::Idle(gate);
                    }
                    if let Some(data) = part.data.filter(|d| !d.is_empty()) {
                        if let Some(left) = &mut self.left {
                            *left = left.saturating_sub(data.len() as u64);
                        }
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, GateState::Done) && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        self.left
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}
