//! Response processors (response validation, data-loss prevention): the hook the engine drives
//! in the response phases.
//!
//! A processor compiles once per policy and opens one [`ResponseSession`] per response. The
//! engine decompresses the body and calls the session with decoded bytes. A session never sees
//! or changes the framing: it returns edits ([`ResponseOutput::replace`]) and the engine
//! rewrites the body and the headers that describe it.
//!
//! The body comes in windows: each holds the bytes the session kept back
//! ([`ResponseOutput::hold`]) followed by at most 64 KiB of new ones, so a pattern that spans two
//! windows is still seen whole. With streamed delivery the gateway sends on what a session let
//! go; with buffered delivery nothing leaves before the last window
//! ([`ResponseOutput::may_replace_all`]).

use std::ops::Range;

use bytes::Bytes;

use crate::decision::Reason;
use crate::decode::{Denial, PluginContext};
use crate::error::{CompileError, InspectError};
use crate::finding::{Finding, Findings};
use crate::ids::{HeaderList, HeaderPair};
use crate::phase::TxView;
use crate::plugin::Feature;
use crate::request::ResponseHead;

/// Most bytes a session can hold back between two windows of a streamed body.
pub const MAX_RESPONSE_HOLD: usize = 64 * 1024;

/// A response processor plugin.
pub trait ResponseProcessor: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Compiles the processor's object from the snapshot.
    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError>;
}

/// What a compiled response processor needs from the gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseNeeds {
    /// The response body, not only the head.
    pub body: bool,
    /// The processor may change the body. A streamed response then loses its `content-length`
    /// and content coding at the head, before anything is known about its body.
    pub edits: bool,
}

/// A compiled response processor.
pub trait CompiledResponseProcessor: Send + Sync {
    /// What it needs.
    fn needs(&self) -> ResponseNeeds;
    /// True when the sessions choose the media types they read, whatever the content types of
    /// the policy say.
    fn chooses_media(&self) -> bool {
        false
    }
    /// Opens a session for one response.
    fn begin(&self) -> Box<dyn ResponseSession>;
}

/// One response on its way through a processor.
pub trait ResponseSession: Send {
    /// The response head. Returns whether the session wants this response's body.
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<bool, InspectError>;

    /// A window of the decoded body. `end` is set with the last one; what the session holds
    /// back is ignored then.
    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError>;

    /// [`ResponseSession::on_body`] with a question: once `stop` is true the response is out of
    /// time, and the session ends with [`InspectError::BudgetExceeded`]. A session whose work on
    /// one window can take longer than a millisecond implements this and asks in between. The
    /// default runs `on_body`.
    fn on_body_until(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        stop: &dyn Fn() -> bool,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let _ = stop;
        self.on_body(window, end, tx, out)
    }

    /// Response trailers. Headers set or removed in `out` apply to the trailers.
    fn on_trailers(
        &mut self,
        trailers: &HeaderList,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let _ = (trailers, tx, out);
        Ok(())
    }
}

/// What a session wants done with the part it was given.
#[derive(Debug, Default)]
pub struct ResponseOutput {
    /// Findings, logged with the request. They never count toward the request's score.
    pub findings: Findings,
    /// Set when the response must not reach the client.
    pub denial: Option<Denial>,
    /// Headers (trailers) to set.
    pub set_headers: Vec<HeaderPair>,
    /// Headers (trailers) to remove, lowercase.
    pub remove_headers: Vec<String>,
    edits: Vec<BodyEdit>,
    whole: Option<Bytes>,
    hold: usize,
    held_back: bool,
}

/// A range of the window and the bytes that take its place.
pub type BodyEdit = (Range<usize>, Bytes);

impl ResponseOutput {
    /// Adds a finding.
    pub fn finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Refuses the response; the first refusal stays.
    pub fn deny(&mut self, reason: Reason, code: &'static str) {
        self.denial.get_or_insert(Denial { reason, code });
    }

    /// Replaces `range` of the window. Ranges must be in order and must not overlap; one that
    /// is not is ignored and reported as `false`.
    pub fn replace(&mut self, range: Range<usize>, with: impl Into<Bytes>) -> bool {
        let after = self.edits.last().map_or(0, |(r, _)| r.end);
        if range.start > range.end || range.start < after {
            return false;
        }
        self.edits.push((range, with.into()));
        true
    }

    /// Output for a window of a body that the gateway holds back until its end.
    pub fn held_back() -> Self {
        ResponseOutput {
            held_back: true,
            ..ResponseOutput::default()
        }
    }

    /// True when nothing of the body leaves before its end, so that
    /// [`ResponseOutput::replace_all`] works with every window.
    pub fn may_replace_all(&self) -> bool {
        self.held_back
    }

    /// Replaces the whole body. Possible only while nothing of it was sent: with buffered
    /// delivery, or when the first window is the last. The session gets no more windows.
    pub fn replace_all(&mut self, with: impl Into<Bytes>) {
        self.whole = Some(with.into());
    }

    /// Keeps the last `bytes` of the window back: they start the next window. At most
    /// [`MAX_RESPONSE_HOLD`]. An edit that reaches into them is dropped with them, since the
    /// session sees those bytes again.
    pub fn hold(&mut self, bytes: usize) {
        self.hold = bytes;
    }

    /// Takes the body changes: the edits, the replacement of the whole body and the held-back
    /// length.
    pub fn take_body(&mut self) -> (Vec<BodyEdit>, Option<Bytes>, usize) {
        (
            std::mem::take(&mut self.edits),
            self.whole.take(),
            std::mem::take(&mut self.hold),
        )
    }
}

/// Changes to a response the adapter applies, returned next to a phase's
/// [`Step`](crate::phase::Step).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResponseChanges {
    /// Headers (trailers) to set, replacing every value of the same name.
    pub set_headers: Vec<HeaderPair>,
    /// Headers (trailers) to remove, lowercase.
    pub remove_headers: Vec<String>,
    /// Bytes that replace the body: the part of this call when streamed, everything held back
    /// so far when buffered. `None` forwards the body as it came.
    pub body: Option<Bytes>,
    /// With the head and [`Step::NeedBody`](crate::phase::Step): the body is wanted part by
    /// part, and the head leaves before it. Otherwise head and body are held back until the
    /// whole body is inspected.
    pub streamed: bool,
    /// `body` is only the beginning of what this part of a streamed body became. The adapter
    /// asks for the next piece with an empty part before it passes on anything else.
    pub more: bool,
    /// Bytes the engine keeps for this body between two calls: the state of a decoder, what is
    /// not decoded yet, and what a processor holds back.
    pub held: u64,
}

impl ResponseChanges {
    /// True when nothing changes.
    pub fn is_empty(&self) -> bool {
        self.set_headers.is_empty() && self.remove_headers.is_empty() && self.body.is_none()
    }
}
