//! The inspection hook, and the proof that it allowed a request.
//!
//! Only an [`Approved`] request goes to a backend, and only this module can make one, after an
//! explicit decision to allow. An error, a panic or a timeout of the hook refuses the
//! request. When the hook asks for the body part by part, a part goes to the backend after its
//! own decision, and the end of the body only after the final one.

use std::future::Future;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body::Frame;
use tokio::sync::Notify;
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::body::{BodyError, BodyState, ClientBody, ForwardBody, Rest};
use crate::canonical::RequestHead;
use crate::headers::HeaderChanges;
use crate::observe::Observer;
use crate::response::{
    OnFailure, ResponseBodyDecision, ResponseDecision, ResponseHead, ResponseTrailersDecision,
};
use crate::routes::BodyMode;
use crate::upstream::Outgoing;
use crate::websocket::{MessageDecision, MessageInspection, WebSocketMessage};

/// First size of a body buffer.
const FIRST_BUFFER: usize = 8 * 1024;

/// Bytes reserved from a [`MemoryBudget`]; dropping the value gives them back.
pub type Reservation = Box<dyn Send + Sync>;

/// The memory that request bodies may take. Bytes are reserved before they are buffered.
pub trait MemoryBudget: Send + Sync + 'static {
    /// Reserves `bytes` now, or returns `None` when they are not available.
    fn try_reserve(&self, bytes: u64) -> Option<Reservation>;

    /// As [`Self::try_reserve`], for one client: `None` also when the client would then hold
    /// more than `percent` of the memory. The default does not tell clients apart.
    fn try_reserve_for(&self, client: IpAddr, percent: u8, bytes: u64) -> Option<Reservation> {
        let _ = (client, percent);
        self.try_reserve(bytes)
    }

    /// Counts `bytes` that are reserved already for one client as well: `None` when the client
    /// would then hold more than `percent` of the memory. The default counts nothing.
    fn count_for(&self, client: IpAddr, percent: u8, bytes: u64) -> Option<Reservation> {
        let _ = (client, percent, bytes);
        Some(Box::new(()))
    }

    /// Whether so little is left that a client that takes nothing of its response has to go
    /// earlier than usual.
    fn is_short(&self) -> bool {
        false
    }
}

/// The part of a [`MemoryBudget`] that one client may hold.
#[derive(Clone)]
pub(crate) struct ClientMemory {
    pub(crate) budget: Arc<dyn MemoryBudget>,
    pub(crate) client: IpAddr,
    /// `None`: all of it.
    pub(crate) percent: Option<u8>,
}

impl MemoryBudget for ClientMemory {
    fn try_reserve(&self, bytes: u64) -> Option<Reservation> {
        match self.percent {
            Some(p) => self.budget.try_reserve_for(self.client, p, bytes),
            None => self.budget.try_reserve(bytes),
        }
    }

    fn is_short(&self) -> bool {
        self.budget.is_short()
    }
}

impl ClientMemory {
    /// Counts bytes for the client that are reserved already.
    pub(crate) fn count(&self, bytes: u64) -> Option<Reservation> {
        match self.percent {
            Some(p) => self.budget.count_for(self.client, p, bytes),
            None => Some(Box::new(())),
        }
    }
}

/// Any error of an inspection.
pub type HookError = Box<dyn std::error::Error + Send + Sync>;

/// The future of an inspection step.
pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HookError>> + Send + 'a>>;

/// How the body is passed to [`Inspection::body`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyDelivery {
    /// In one call, once it is complete or longer than `max_bytes`. The backend gets nothing
    /// before the decision.
    Buffered {
        /// The most the hook inspects. The rule's own [`BodyMode::Inspect`] limit still holds.
        max_bytes: u64,
    },
    /// Part by part. A part is forwarded after [`BodyDecision::Continue`]. The head goes to the
    /// backend with the first part, so a denial of that part answers for the backend.
    Streamed,
    /// As [`Self::Streamed`], but the head goes to the backend at once: the backend may be the
    /// one that speaks first (gRPC).
    Duplex,
}

/// The decision on the request head. A change of a header that only the proxy writes counts
/// as an error of the hook.
#[derive(Clone, Debug)]
pub enum HeadDecision {
    /// Forward the request; its body needs no inspection.
    Allow(HeaderChanges),
    /// The body decides. Counts as an error when [`RequestHead::body_inspectable`] is not set
    /// although there is a body.
    InspectBody(HeaderChanges, BodyDelivery),
    /// Answer with this response; the backend gets nothing.
    Deny(DenyResponse),
}

/// The decision on a body part or the trailers.
#[derive(Clone, Debug)]
pub enum BodyDecision {
    /// Forward this part; the decision is still open. Counts as an error where a final
    /// decision is needed: for a buffered body and at the end of a streamed one.
    Continue,
    /// Forward everything without further inspection. Header changes take effect when the
    /// backend has not got the head yet, that is until the first streamed part.
    Allow(HeaderChanges),
    /// Answer with this response. A request that is already on its way is broken off.
    Deny(DenyResponse),
}

/// The response to a denied request.
#[derive(Clone, Debug)]
pub struct DenyResponse {
    /// The status.
    pub status: StatusCode,
    /// The headers; framing headers are ignored.
    pub headers: HeaderMap,
    /// The body.
    pub body: Bytes,
}

impl DenyResponse {
    /// An empty response with `status`.
    pub fn new(status: StatusCode) -> Self {
        DenyResponse {
            status,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }
}

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestEnd {
    /// The client got a complete response, a denial included.
    Completed,
    /// The client went away.
    ClientAborted,
    /// The hook or the backend failed.
    GatewayError,
    /// A time limit was reached.
    Timeout,
}

/// Starts the inspection of requests.
pub trait Inspector: Send + Sync + 'static {
    /// Called once for each routed request, with [`RequestHead::matched`] set.
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection>;

    /// Who gets the answers to requests that end before their inspection starts. Asked for
    /// each request; `None`, the default, while nobody watches.
    fn observer(&self) -> Option<Arc<dyn Observer>> {
        None
    }
}

/// The inspection of one request.
pub trait Inspection: Send {
    /// Decides on the head, before any byte of the body is read.
    fn head(&mut self) -> HookFuture<'_, HeadDecision>;

    /// Decides on a body part, as asked for with [`HeadDecision::InspectBody`]. `end` is set
    /// on the last part, which may be empty; a buffered body over its limit comes without it.
    fn body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, BodyDecision>;

    /// Bytes the hook keeps for a streamed request body until its next part, asked for after
    /// each part. They are reserved from the memory of the client. A hook around another one has
    /// to pass this on.
    fn request_held(&self) -> u64 {
        0
    }

    /// Decides on the trailers, in place of a last body part when the body is streamed.
    fn trailers(&mut self, trailers: HeaderMap) -> HookFuture<'_, BodyDecision>;

    /// Who gets the answer to this request, in place of [`Inspector::observer`]. Asked once,
    /// before [`Inspection::head`], and only while somebody watches.
    fn observer(&self) -> Option<Arc<dyn Observer>> {
        None
    }

    /// Whether the backend's response is inspected, and what a failure of that means. Asked
    /// once, when the response arrives; with `None`, the default, the methods below are never
    /// called. Responses of the proxy itself are not inspected.
    fn response(&self) -> Option<OnFailure> {
        None
    }

    /// Decides on the head of the response, before the client gets anything. The request body
    /// may still be on its way, and its parts are decided between these calls.
    fn response_head(&mut self, head: ResponseHead) -> HookFuture<'_, ResponseDecision> {
        let _ = head;
        Box::pin(async { Ok(ResponseDecision::Pass(HeaderChanges::default())) })
    }

    /// Decides on a part of the response body, as asked for with
    /// [`ResponseDecision::InspectBody`]. `end` is set on the last part, which may be empty; a
    /// buffered body over its limit comes without it. Trailers follow a complete buffered body,
    /// and take the place of the last part of a streamed one.
    fn response_body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, ResponseBodyDecision> {
        let _ = (data, end);
        Box::pin(async { Ok(ResponseBodyDecision::Pass(HeaderChanges::default())) })
    }

    /// Bytes the hook keeps for the response body until its next part, asked for after each
    /// part. They are reserved from the memory of the client.
    fn response_held(&self) -> u64 {
        0
    }

    /// Decides on the trailers of the response, after its last body part.
    fn response_trailers(&mut self, t: HeaderMap) -> HookFuture<'_, ResponseTrailersDecision> {
        let _ = t;
        Box::pin(async { Ok(ResponseTrailersDecision::default()) })
    }

    /// Whether and how the messages of an accepted WebSocket are inspected. Asked once, before the handshake goes to the backend; with `None`, the default,
    /// [`Self::websocket_message`] is never called.
    fn websocket(&self) -> Option<MessageInspection> {
        None
    }

    /// Decides on a complete text or binary message, which is forwarded after that. Both
    /// directions take turns.
    fn websocket_message(&mut self, m: WebSocketMessage) -> HookFuture<'_, MessageDecision> {
        let _ = m;
        Box::pin(async { Ok(MessageDecision::Forward) })
    }

    /// Called exactly once, after everything else. It must not block.
    fn finish(self: Box<Self>, end: RequestEnd);
}

/// Why a hook gave no usable decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookFailure {
    Error,
    Panic,
    Timeout,
    ReservedHeader,
    NoFinalDecision,
    BodyNotInspectable,
    NotReplaceable,
}

#[derive(Debug)]
pub(crate) enum Refused {
    Deny(Box<DenyResponse>),
    Hook(HookFailure),
    TooLarge,
    NoMemory,
    Body(BodyError),
    /// The backend's response failed before its head was sent.
    Backend(BodyError),
}

impl Refused {
    /// The reason for [`Answered`](crate::Answered).
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Refused::Deny(_) => "denied",
            Refused::Hook(_) => "inspection_failed",
            Refused::TooLarge => "body_too_large",
            Refused::NoMemory => "no_memory",
            Refused::Body(_) => "request_body",
            Refused::Backend(_) => "backend_failed",
        }
    }
}

#[derive(Default)]
struct Slot {
    inspection: Option<Box<dyn Inspection>>,
    end: Option<RequestEnd>,
}

/// Owns an inspection until the request ended, and tells it so exactly once.
pub(crate) struct Session {
    slot: Mutex<Slot>,
    /// The steps of the request and of the response take turns.
    returned: Notify,
}

impl Session {
    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self, end: RequestEnd) {
        let inspection = {
            let mut slot = self.lock();
            slot.end.get_or_insert(end);
            slot.inspection.take()
        };
        // While a step runs its `Checkout` has the inspection and finishes it.
        if let Some(i) = inspection {
            finish(i, end);
        }
    }

    /// Waits until no other step runs; `None` after the end of the request.
    async fn checkout(self: &Arc<Self>) -> Option<Checkout> {
        loop {
            let returned = self.returned.notified();
            {
                let mut slot = self.lock();
                if slot.end.is_some() {
                    return None;
                }
                if let Some(inspection) = slot.inspection.take() {
                    return Some(Checkout {
                        session: Arc::clone(self),
                        inspection: Some(inspection),
                    });
                }
            }
            returned.await;
        }
    }
}

fn finish(inspection: Box<dyn Inspection>, end: RequestEnd) {
    let _ = catch_unwind(AssertUnwindSafe(|| inspection.finish(end)));
}

struct Checkout {
    session: Arc<Session>,
    inspection: Option<Box<dyn Inspection>>,
}

impl Drop for Checkout {
    fn drop(&mut self) {
        let Some(inspection) = self.inspection.take() else {
            return;
        };
        let end = {
            let mut slot = self.session.lock();
            match slot.end {
                None => {
                    slot.inspection = Some(inspection);
                    self.session.returned.notify_one();
                    return;
                }
                Some(end) => end,
            }
        };
        finish(inspection, end);
    }
}

/// Ends the inspection when the exchange does; without another end the client went away.
pub(crate) struct Ending {
    session: Arc<Session>,
    end: Option<RequestEnd>,
}

impl Ending {
    /// Sets the end unless one is set.
    pub(crate) fn set(&mut self, end: RequestEnd) {
        self.end.get_or_insert(end);
    }

    pub(crate) fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        self.session
            .end(self.end.unwrap_or(RequestEnd::ClientAborted));
    }
}

/// A request that the inspection allowed.
pub(crate) struct Approved {
    head: Arc<RequestHead>,
    changes: Vec<HeaderChanges>,
    body: ForwardBody,
    state: Arc<BodyState>,
}

impl Approved {
    /// The request with the changes of the inspection.
    pub(crate) fn into_outgoing(self) -> Outgoing {
        let mut headers = self.head.headers.clone();
        for c in &self.changes {
            c.apply(&mut headers);
        }
        Outgoing {
            head: self.head,
            headers,
            body: self.body,
            state: self.state,
        }
    }
}

/// Runs one step of the hook with its failures contained.
pub(crate) async fn ask<T>(
    session: &Arc<Session>,
    timeout: Duration,
    start: impl for<'a> FnOnce(&'a mut dyn Inspection) -> HookFuture<'a, T>,
) -> Result<T, Refused> {
    let step = async {
        let mut checkout = session.checkout().await.ok_or(HookFailure::Error)?;
        let inspection = checkout.inspection.as_deref_mut();
        let inspection = inspection.ok_or(HookFailure::Error)?;
        let mut future =
            catch_unwind(AssertUnwindSafe(|| start(inspection))).map_err(|_| HookFailure::Panic)?;
        std::future::poll_fn(|cx| {
            match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
                Ok(Poll::Pending) => Poll::Pending,
                Ok(Poll::Ready(Ok(decision))) => Poll::Ready(Ok(decision)),
                Ok(Poll::Ready(Err(_))) => Poll::Ready(Err(HookFailure::Error)),
                Err(_) => Poll::Ready(Err(HookFailure::Panic)),
            }
        })
        .await
    };
    match tokio::time::timeout(timeout, step).await {
        Err(_) => Err(Refused::Hook(HookFailure::Timeout)),
        Ok(Err(failure)) => Err(Refused::Hook(failure)),
        Ok(Ok(decision)) => Ok(decision),
    }
}

/// What the hook says about itself. One that fails here fails closed.
pub(crate) async fn wants<T: Send + 'static>(
    session: &Arc<Session>,
    timeout: Duration,
    what: impl FnOnce(&dyn Inspection) -> Option<T>,
) -> Result<Option<T>, Refused> {
    ask(session, timeout, |i| {
        let wanted = what(i);
        Box::pin(async move { Ok(wanted) })
    })
    .await
}

pub(crate) fn checked(changes: HeaderChanges) -> Result<HeaderChanges, Refused> {
    if changes.reserved_header().is_some() {
        return Err(Refused::Hook(HookFailure::ReservedHeader));
    }
    Ok(changes)
}

/// Opens the inspection of a request.
pub(crate) struct Opened {
    session: Arc<Session>,
    head: Arc<RequestHead>,
    timeout: Duration,
}

/// Starts the inspection; the [`Ending`] reports how the request ended.
pub(crate) fn open(
    inspector: &dyn Inspector,
    head: Arc<RequestHead>,
    timeout: Duration,
) -> Result<(Opened, Ending), Refused> {
    let inspection = catch_unwind(AssertUnwindSafe(|| inspector.start(Arc::clone(&head))))
        .map_err(|_| Refused::Hook(HookFailure::Panic))?;
    let session = Arc::new(Session {
        slot: Mutex::new(Slot {
            inspection: Some(inspection),
            end: None,
        }),
        returned: Notify::new(),
    });
    let ending = Ending {
        session: Arc::clone(&session),
        end: None,
    };
    Ok((
        Opened {
            session,
            head,
            timeout,
        },
        ending,
    ))
}

impl Opened {
    /// Who gets the answer ([`Inspection::observer`]).
    pub(crate) fn observer(&self) -> Option<Arc<dyn Observer>> {
        let slot = self.session.lock();
        slot.inspection.as_ref().and_then(|i| i.observer())
    }

    /// Asks for the decisions that must come before the backend gets anything. The body is
    /// first polled after the decision on the head, which is also when a waiting client gets
    /// `100 Continue`.
    pub(crate) async fn run(
        self,
        body: ClientBody,
        mode: BodyMode,
        budget: &ClientMemory,
    ) -> Result<Approved, Refused> {
        let state = body.state();
        let length = self.head.content_length;
        let decision = ask(&self.session, self.timeout, |i| i.head()).await?;
        let (first, delivery) = match decision {
            HeadDecision::Deny(response) => return Err(Refused::Deny(Box::new(response))),
            HeadDecision::Allow(changes) => (checked(changes)?, None),
            HeadDecision::InspectBody(changes, d) => (checked(changes)?, Some(d)),
        };
        let mut changes = vec![first];
        let body = match (delivery, mode) {
            (None, _) if body.is_empty() => ForwardBody::empty(),
            (None, _) => ForwardBody::new(None, Rest::Open(body), length),
            (Some(_), _) if body.is_empty() => {
                changes.push(self.last(Bytes::new(), true).await?);
                ForwardBody::empty()
            }
            (Some(_), BodyMode::Stream) => {
                return Err(Refused::Hook(HookFailure::BodyNotInspectable));
            }
            (
                Some(BodyDelivery::Buffered { max_bytes: wanted }),
                BodyMode::Inspect { max_bytes },
            ) => {
                self.buffered(body, wanted, max_bytes, budget, &mut changes)
                    .await?
            }
            (
                Some(d @ (BodyDelivery::Streamed | BodyDelivery::Duplex)),
                BodyMode::Inspect { .. },
            ) => {
                let mut gate = Gate {
                    body,
                    session: self.session,
                    timeout: self.timeout,
                    decided: false,
                    memory: budget.clone(),
                    held: HookMemory::default(),
                };
                if d == BodyDelivery::Duplex {
                    let rest = Rest::Gated(Gated::new(gate));
                    return Ok(Approved {
                        head: self.head,
                        changes,
                        body: ForwardBody::new(None, rest, length),
                        state,
                    });
                }
                let part = gate.step().await?;
                changes.extend(part.changes);
                let rest = match (part.last, part.trailers) {
                    (false, _) => Rest::Gated(Gated::new(gate)),
                    (true, Some(t)) => Rest::Trailers(t),
                    (true, None) => Rest::End,
                };
                ForwardBody::new(part.data, rest, length)
            }
        };
        Ok(Approved {
            head: self.head,
            changes,
            body,
            state,
        })
    }

    /// A body call that needs a final decision.
    async fn last(&self, data: Bytes, end: bool) -> Result<HeaderChanges, Refused> {
        final_decision(ask(&self.session, self.timeout, |i| i.body(data, end)).await?)
    }

    async fn buffered(
        &self,
        mut body: ClientBody,
        wanted: u64,
        max: usize,
        budget: &dyn MemoryBudget,
        changes: &mut Vec<HeaderChanges>,
    ) -> Result<ForwardBody, Refused> {
        let length = self.head.content_length;
        let wanted = usize::try_from(wanted).unwrap_or(usize::MAX);
        if wanted >= max && length.is_some_and(|n| n > max as u64) {
            return Err(Refused::TooLarge);
        }
        let read = buffer(&mut body, length, wanted, max, budget).await?;
        changes.push(self.last(read.data.clone(), !read.more).await?);
        let rest = if read.more {
            Rest::Open(body)
        } else if let Some(trailers) = read.trailers {
            let asked = trailers.clone();
            let ask = ask(&self.session, self.timeout, |i| i.trailers(asked));
            changes.push(final_decision(ask.await?)?);
            Rest::Trailers(trailers)
        } else {
            Rest::End
        };
        let length = if read.more {
            length
        } else {
            Some(read.data.len() as u64)
        };
        let first = Some(read.data).filter(|d| !d.is_empty());
        Ok(ForwardBody::new(first, rest, length))
    }
}

fn final_decision(decision: BodyDecision) -> Result<HeaderChanges, Refused> {
    match decision {
        BodyDecision::Allow(changes) => checked(changes),
        BodyDecision::Continue => Err(Refused::Hook(HookFailure::NoFinalDecision)),
        BodyDecision::Deny(response) => Err(Refused::Deny(Box::new(response))),
    }
}

/// A buffer together with the reservation that covers its capacity.
struct Held {
    data: Vec<u8>,
    _reserved: Reservation,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Buffer::growing(0)
    }
}

/// A growing buffer whose capacity is reserved from the budget.
pub(crate) struct Buffer {
    held: Held,
    /// Growth beyond what is needed stops here.
    expected: usize,
}

fn reserve(budget: &dyn MemoryBudget, bytes: usize) -> Result<Reservation, Refused> {
    budget.try_reserve(bytes as u64).ok_or(Refused::NoMemory)
}

impl Buffer {
    /// A buffer that reserves nothing until something is appended.
    pub(crate) fn growing(expected: usize) -> Self {
        Buffer {
            held: Held {
                data: Vec::new(),
                _reserved: Box::new(()),
            },
            expected,
        }
    }

    pub(crate) fn new(expected: usize, budget: &dyn MemoryBudget) -> Result<Self, Refused> {
        let first = expected.min(FIRST_BUFFER);
        let held = Held {
            _reserved: reserve(budget, first)?,
            data: Vec::with_capacity(first),
        };
        Ok(Buffer { held, expected })
    }

    pub(crate) fn len(&self) -> usize {
        self.held.data.len()
    }

    /// Appends `chunk`; on an error the buffer keeps what it had.
    pub(crate) fn push(&mut self, chunk: &[u8], budget: &dyn MemoryBudget) -> Result<(), Refused> {
        let need = self.len() + chunk.len();
        let now = self.held.data.capacity();
        if need > now {
            let capacity = need.max((now * 2).min(self.expected));
            // The old buffer lives until its bytes are copied, so both are reserved.
            let mut bigger = Held {
                _reserved: reserve(budget, capacity)?,
                data: Vec::with_capacity(capacity),
            };
            bigger.data.extend_from_slice(&self.held.data);
            self.held = bigger;
        }
        self.held.data.extend_from_slice(chunk);
        Ok(())
    }

    /// `data` that is in memory already, with a reservation.
    pub(crate) fn hold(data: Bytes, budget: &dyn MemoryBudget) -> Result<Bytes, Refused> {
        struct Whole {
            data: Bytes,
            _reserved: Reservation,
        }
        impl AsRef<[u8]> for Whole {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        let _reserved = reserve(budget, data.len())?;
        Ok(Bytes::from_owner(Whole { data, _reserved }))
    }

    /// The bytes; the reservation lives as long as they do.
    pub(crate) fn finish(self) -> Bytes {
        if self.held.data.is_empty() {
            Bytes::new()
        } else {
            Bytes::from_owner(self.held)
        }
    }
}

struct Buffered {
    data: Bytes,
    trailers: Option<HeaderMap>,
    /// The body goes on; `data` is longer than the hook wanted.
    more: bool,
}

/// Reads the body until it ends or is longer than `wanted`; more than `max` bytes are refused.
async fn buffer(
    body: &mut ClientBody,
    length: Option<u64>,
    wanted: usize,
    max: usize,
    budget: &dyn MemoryBudget,
) -> Result<Buffered, Refused> {
    let mut trailers = None;
    let mut more = false;
    let expected = length.map_or(max, |n| usize::try_from(n).unwrap_or(max).min(max));
    let mut buffer = Buffer::new(expected, budget)?;
    while let Some(frame) = body.next().await {
        let chunk = match frame.map_err(Refused::Body)?.into_data() {
            Ok(chunk) => chunk,
            Err(frame) => {
                trailers = frame.into_trailers().ok();
                break;
            }
        };
        if buffer.len() + chunk.len() > max {
            return Err(Refused::TooLarge);
        }
        buffer.push(&chunk, budget)?;
        if buffer.len() > wanted && !body.state().is_complete() {
            more = true;
            break;
        }
    }
    Ok(Buffered {
        data: buffer.finish(),
        trailers,
        more,
    })
}

/// Lets a streamed body through part by part.
struct Gate {
    body: ClientBody,
    session: Arc<Session>,
    timeout: Duration,
    decided: bool,
    memory: ClientMemory,
    held: HookMemory,
}

/// What a hook keeps of a body, reserved for the client. It only grows until it is dropped.
#[derive(Default)]
pub(crate) struct HookMemory {
    bytes: u64,
    reserved: Vec<Reservation>,
}

impl HookMemory {
    pub(crate) fn new(bytes: u64, reserved: Reservation) -> Self {
        HookMemory {
            bytes,
            reserved: vec![reserved],
        }
    }

    pub(crate) fn keep(&mut self, bytes: u64, memory: &ClientMemory) -> Result<(), Refused> {
        const STEP: u64 = 64 * 1024;
        if bytes > self.bytes {
            let more = (bytes - self.bytes).next_multiple_of(STEP);
            let reserved = memory.try_reserve(more).ok_or(Refused::NoMemory)?;
            self.reserved.push(reserved);
            self.bytes += more;
        }
        Ok(())
    }
}

struct Part {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
    last: bool,
    changes: Option<HeaderChanges>,
}

impl Gate {
    async fn frame(&mut self) -> Result<Option<Frame<Bytes>>, Refused> {
        self.body.next().await.transpose().map_err(Refused::Body)
    }

    /// The next part that may be forwarded. The last bytes of a body with a known length are
    /// held until the final decision, because with them the backend has the whole request.
    async fn step(&mut self) -> Result<Part, Refused> {
        let mut part = Part {
            data: None,
            trailers: None,
            last: false,
            changes: None,
        };
        let mut next = self.frame().await?;
        if let Some(frame) = next.take_if(|f| f.is_data()) {
            part.data = frame.into_data().ok();
            if self.body.is_complete() {
                part.last = true;
            } else if self.body.at_declared_end() {
                next = self.frame().await?;
                part.last = true;
            }
        } else {
            part.last = true;
        }
        part.trailers = next.and_then(|f| f.into_trailers().ok());
        if self.decided {
            return Ok(part);
        }
        let end = part.last && part.trailers.is_none();
        if part.data.is_some() || end {
            let data = part.data.clone().unwrap_or_default();
            let asked = ask(&self.session, self.timeout, |i| {
                Box::pin(async move {
                    let decision = i.body(data, end).await?;
                    Ok((decision, i.request_held()))
                })
            });
            let (decision, held) = asked.await?;
            if matches!(decision, BodyDecision::Continue) {
                self.held.keep(held, &self.memory)?;
            }
            self.settle(decision, end, &mut part)?;
        }
        if let Some(trailers) = part.trailers.clone().filter(|_| !self.decided) {
            let decision = ask(&self.session, self.timeout, |i| i.trailers(trailers)).await?;
            self.settle(decision, true, &mut part)?;
        }
        Ok(part)
    }

    fn settle(&mut self, d: BodyDecision, last: bool, part: &mut Part) -> Result<(), Refused> {
        if last || !matches!(d, BodyDecision::Continue) {
            part.changes = Some(final_decision(d)?);
            self.decided = true;
            self.held = HookMemory::default();
        }
        Ok(())
    }
}

type StepFuture = Pin<Box<dyn Future<Output = (Box<Gate>, Result<Part, Refused>)> + Send>>;

enum GateState {
    Idle(Box<Gate>),
    Busy(StepFuture),
    Done,
}

/// The rest of a body whose parts are decided one by one.
pub(crate) struct Gated {
    state: GateState,
    trailers: Option<HeaderMap>,
}

impl Gated {
    fn new(gate: Gate) -> Self {
        Gated {
            state: GateState::Idle(Box::new(gate)),
            trailers: None,
        }
    }

    pub(crate) fn end_with(&mut self, over: WaitForCancellationFutureOwned) {
        if let GateState::Idle(gate) = &mut self.state {
            gate.body.end_with(over);
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.state, GateState::Done) && self.trailers.is_none()
    }

    pub(crate) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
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
                        Err(Refused::Body(e)) => return Poll::Ready(Some(Err(e))),
                        Err(refused) => {
                            gate.body.state().refuse(refused);
                            return Poll::Ready(Some(Err(BodyError::Refused)));
                        }
                    };
                    self.trailers = part.trailers;
                    if !part.last {
                        self.state = GateState::Idle(gate);
                    }
                    if let Some(data) = part.data {
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                }
            }
        }
    }
}
