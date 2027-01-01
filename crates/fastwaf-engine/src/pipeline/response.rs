//! Response phases: decompression, the response processors' sessions, edits and the headers
//! that describe an edited body, and the decision.
//!
//! Buffered: the body is collected (at most `response.maxBodyBytes`, as sent and decoded) and
//! passed to one session after the other. Streamed: every part is decoded and passed on, however
//! far it expands; what the sessions hold back leaves with a later part. In both modes a session
//! gets windows of at most 64 KiB of new bytes, and the time is looked at between them and by
//! the sessions themselves.
//! When the adapter has to send the decoded bytes, each window is a call of its own
//! ([`ResponseChanges::more`]), and all calls for a part share its CPU budget. When a processor of an enforcing policy may
//! edit a streamed body, the head already announces the decoded body without a length, because
//! it leaves before the body is known. A `text/event-stream` response never ends, so it is
//! always streamed.
//!
//! The adapter ends the body with an empty last part before it passes trailers.
//!
//! In monitor and shadow mode nothing is changed: edits are dropped and a refusal is logged.
//!
//! A processor that fails, runs out of the CPU budget or meets a body it cannot decode gives
//! the policy's failure mode. Under `failOpen` the rest passes uninspected, with one exception:
//! a coded body that is being sent on decoded cannot continue once decoding fails, so it is
//! broken off.

use std::collections::HashSet;
use std::time::Instant;

use bytes::Bytes;
use fastwaf_core::{
    Action, BodyChunk, BodyEdit, Enforcement, HeaderList, HeaderPair, InspectError,
    MAX_RESPONSE_HOLD, Reason, ResponseChanges, ResponseHead, ResponseOutput, ResponseSession,
    Step, TxView, Verdict,
};
use fastwaf_ir::{OversizeAction, ResponseBodyMode};
use fastwaf_rules::ScanBudget;

use super::{BodyParser, Transaction};
use crate::decompress::{DecodeError, DecodeLimits, Decoder, parse_content_encoding};
use crate::normalize::MediaType;
use crate::policy::CompiledPolicy;
use crate::schema::FreeTextSet;

/// Bytes after which a window is complete; a decoder adds at most 32 KiB.
const WINDOW: usize = 32 * 1024;

/// Headers that describe the bytes of a body, dropped when the body changes.
const BODY_VALIDATORS: [&str; 7] = [
    "etag",
    "content-md5",
    "digest",
    "content-digest",
    "repr-digest",
    "want-repr-digest",
    "accept-ranges",
];

struct Stage {
    session: Box<dyn ResponseSession>,
    wants_body: bool,
    /// Bytes the session held back.
    carry: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    /// Waiting for the head.
    Head,
    /// Inspecting the body.
    Body,
    /// The rest of the body passes without inspection.
    Pass,
    /// Nothing more to do, or refused.
    Done,
}

/// How a response was judged, for the decision trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResponseOutcome {
    Passed,
    Refused,
    Failed,
}

pub(super) struct ResponseState {
    stages: Vec<Stage>,
    progress: Progress,
    streamed: bool,
    /// Streamed and enforced with an editing processor: every part is replaced by its decoded,
    /// edited form.
    rewriting: bool,
    decoder: Option<Box<Decoder>>,
    coded: bool,
    /// Coded bytes of a streamed body whose turn comes with the next call.
    rest: Vec<u8>,
    /// The last part of a streamed body is here.
    ended: bool,
    /// The last call left output of its part for this one.
    more: bool,
    buf: Vec<u8>,
    received: u64,
    declared: Option<u64>,
    changes: ResponseChanges,
    pub(super) outcome: ResponseOutcome,
}

enum Stop {
    /// A session refused the response.
    Denied(Reason, &'static str),
    /// A session failed; the bytes that no session has released, in order.
    Failed(Reason, &'static str, Vec<u8>),
}

/// What a session did with one window.
struct Passed {
    edits: Vec<BodyEdit>,
    whole: Option<Bytes>,
    /// Bytes at the start of the window that the session is done with.
    release: usize,
}

/// A body after the sessions, and whether any byte changed.
type Output = (Vec<u8>, bool);

/// What the sessions of one call work with.
struct Call<'a> {
    /// Changes are applied; otherwise they are only logged.
    apply: bool,
    tx: &'a TxView<'a>,
    stop: &'a dyn Fn() -> bool,
    findings: &'a mut Vec<fastwaf_core::Finding>,
}

/// Appends `window` to `out` with the edits that end in it. True when there was one.
fn edit(window: &[u8], edits: Vec<BodyEdit>, out: &mut Vec<u8>) -> bool {
    let mut at = 0;
    let mut changed = false;
    for (r, with) in edits {
        if r.end > window.len() {
            break;
        }
        out.extend_from_slice(&window[at..r.start]);
        out.extend_from_slice(&with);
        at = r.end;
        changed = true;
    }
    out.extend_from_slice(&window[at..]);
    changed
}

impl Stage {
    fn pass(
        &mut self,
        window: &[u8],
        end: bool,
        held: bool,
        call: &mut Call<'_>,
        changes: &mut ResponseChanges,
    ) -> Result<Passed, Stop> {
        let mut out = if held {
            ResponseOutput::held_back()
        } else {
            ResponseOutput::default()
        };
        let r = self
            .session
            .on_body_until(window, end, call.tx, call.stop, &mut out);
        let findings = std::mem::take(&mut out.findings);
        call.findings.extend(findings.into_vec());
        if let Some(d) = out.denial {
            return Err(Stop::Denied(d.reason, d.code));
        }
        if let Err(e) = r {
            let (reason, code) = failure_of(e);
            return Err(Stop::Failed(reason, code, Vec::new()));
        }
        changes.set_headers.append(&mut out.set_headers);
        changes.remove_headers.append(&mut out.remove_headers);
        let (edits, whole, hold) = out.take_body();
        let keep = if end {
            0
        } else {
            hold.min(MAX_RESPONSE_HOLD).min(window.len())
        };
        let mut release = window.len() - keep;
        if let Some((r, _)) = edits
            .iter()
            .find(|(r, _)| r.start < release && r.end > release && r.end <= window.len())
            && window.len() - r.start <= MAX_RESPONSE_HOLD
        {
            release = r.start;
        }
        Ok(Passed {
            edits,
            whole,
            release,
        })
    }
}

impl ResponseState {
    fn new(policy: &CompiledPolicy) -> Self {
        ResponseState {
            stages: policy
                .response
                .iter()
                .map(|p| Stage {
                    session: p.begin(),
                    wants_body: false,
                    carry: Vec::new(),
                })
                .collect(),
            progress: Progress::Head,
            streamed: false,
            rewriting: false,
            decoder: None,
            coded: false,
            rest: Vec::new(),
            ended: false,
            more: false,
            buf: Vec::new(),
            received: 0,
            declared: None,
            changes: ResponseChanges::default(),
            outcome: ResponseOutcome::Passed,
        }
    }

    /// Passes decoded bytes through every session that wants the body. Returns what leaves the
    /// last one and whether any byte changed.
    fn run(&mut self, input: &[u8], end: bool, call: &mut Call<'_>) -> Result<Output, Stop> {
        let mut data = input.to_vec();
        let mut changed = false;
        for i in 0..self.stages.len() {
            let stage = &mut self.stages[i];
            if !stage.wants_body {
                continue;
            }
            let window = if stage.carry.is_empty() {
                data
            } else {
                let mut w = std::mem::take(&mut stage.carry);
                w.extend_from_slice(&data);
                w
            };
            let passed = match stage.pass(&window, end, false, call, &mut self.changes) {
                Ok(p) => p,
                Err(Stop::Failed(reason, code, _)) => {
                    let mut rest = Vec::new();
                    for s in self.stages[i + 1..].iter_mut().rev() {
                        rest.append(&mut s.carry);
                    }
                    rest.extend_from_slice(&window);
                    for s in self.stages[..i].iter_mut().rev() {
                        rest.append(&mut s.carry);
                    }
                    return Err(Stop::Failed(reason, code, rest));
                }
                Err(denied) => return Err(denied),
            };
            if call.apply
                && let Some(w) = passed.whole
            {
                data = w.to_vec();
                changed = true;
                continue;
            }
            let release = passed.release;
            stage.carry = window[release..].to_vec();
            if !call.apply || passed.edits.is_empty() {
                let mut w = window;
                w.truncate(release);
                data = w;
                continue;
            }
            let mut next = Vec::with_capacity(release);
            changed |= edit(&window[..release], passed.edits, &mut next);
            data = next;
        }
        Ok((data, changed))
    }

    /// Passes a whole body that waits for its end through one session after the other.
    fn run_held(&mut self, body: Vec<u8>, call: &mut Call<'_>) -> Result<Output, Stop> {
        let mut data = body;
        let mut changed = false;
        for stage in self.stages.iter_mut().filter(|s| s.wants_body) {
            let mut next: Option<Vec<u8>> = None;
            let (mut from, mut to) = (0, 0);
            loop {
                if (call.stop)() {
                    let code = "response.budget";
                    return Err(Stop::Failed(Reason::BudgetExceeded, code, Vec::new()));
                }
                to = data.len().min(to + WINDOW);
                let end = to == data.len();
                let passed = stage.pass(&data[from..to], end, true, call, &mut self.changes)?;
                if let Some(w) = passed.whole {
                    if call.apply {
                        next = Some(w.to_vec());
                        changed = true;
                    }
                    break;
                }
                let released = from + passed.release;
                if call.apply && (next.is_some() || !passed.edits.is_empty()) {
                    let next = next.get_or_insert_with(|| data[..from].to_vec());
                    changed |= edit(&data[from..released], passed.edits, next);
                }
                from = released;
                if end {
                    break;
                }
            }
            if let Some(n) = next {
                data = n;
            }
        }
        Ok((data, changed))
    }

    /// Whether the body is compressed.
    pub(super) fn coded(&self) -> bool {
        self.decoder.is_some()
    }

    /// Bytes kept until the next call.
    fn held(&self) -> u64 {
        let carried: usize = self.stages.iter().map(|s| s.carry.capacity()).sum();
        let decoder = self.decoder.as_ref().map_or(0, |d| d.held());
        (carried + self.rest.capacity() + self.buf.capacity()) as u64 + decoder
    }

    /// Takes or decodes the next window of a streamed body; true when there is more of `input`.
    /// The end of the body is checked with the last window.
    fn next_window(
        &mut self,
        input: &mut &[u8],
        ended: bool,
    ) -> Result<(Vec<u8>, bool), DecodeError> {
        if !self.coded {
            let (window, rest) = input.split_at(input.len().min(2 * WINDOW));
            *input = rest;
            return Ok((window.to_vec(), !rest.is_empty()));
        }
        let decoder = self.decoder.as_mut().ok_or(DecodeError::Corrupt)?;
        let mut out = Vec::new();
        let mut emit = |chunk: &[u8]| -> Result<(), ()> {
            out.extend_from_slice(chunk);
            Ok(())
        };
        let more = decoder.feed_some(input, WINDOW, &mut emit)?;
        if ended && !more {
            decoder.finish(&mut emit)?;
        }
        Ok((out, more))
    }

    fn drop_header(&mut self, name: &str) {
        if !self.changes.remove_headers.iter().any(|h| h == name) {
            self.changes.remove_headers.push(name.to_owned());
        }
    }

    /// Header changes for a body whose bytes change: the coding and the validators go; the
    /// length is `length`, or absent.
    fn describe_changed_body(&mut self, length: Option<usize>) {
        if self.coded {
            self.drop_header("content-encoding");
        }
        for name in BODY_VALIDATORS {
            self.drop_header(name);
        }
        match length {
            Some(n) => self
                .changes
                .set_headers
                .push(HeaderPair::new("content-length", n.to_string())),
            None => self.drop_header("content-length"),
        }
    }
}

fn failure_of(e: InspectError) -> (Reason, &'static str) {
    match e {
        InspectError::BudgetExceeded => (Reason::BudgetExceeded, "response.budget"),
        InspectError::Parse => (Reason::InternalError, "response.parse"),
        InspectError::Limit => (Reason::InternalError, "response.limit"),
        InspectError::Internal => (Reason::InternalError, "response.processor"),
    }
}

/// Decodes one part into memory; stops at the decoder's limits.
fn decode(decoder: &mut Decoder, data: &[u8], end: bool) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let mut emit = |chunk: &[u8]| -> Result<(), ()> {
        out.extend_from_slice(chunk);
        Ok(())
    };
    decoder.feed(data, &mut emit)?;
    if end {
        decoder.finish(&mut emit)?;
    }
    Ok(out)
}

impl Transaction {
    /// Whether the policy inspects the response of this request. False for a request that was
    /// refused, that a static `allow` rule exempted, or whose policy has no response processor.
    pub fn wants_response(&self) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|p| p.needs.response_headers)
            && !self
                .verdict
                .as_ref()
                .is_some_and(|v| v.action == Action::Block)
            && (self.learns_outcomes() || !self.skip_inspection && self.reads_responses())
    }

    fn learns_outcomes(&self) -> bool {
        self.visits.iter().any(|v| v.wants_response())
            || self
                .policy
                .as_ref()
                .is_some_and(|p| p.guards.iter().any(|g| g.wants_outcome()))
    }

    fn reads_responses(&self) -> bool {
        self.policy.as_ref().is_some_and(|p| !p.response.is_empty())
    }

    /// Whether a response body will be inspected: the gateway must then not let the client pick
    /// a part of it or a coding FastWAF cannot decode.
    pub fn wants_response_body(&self) -> bool {
        !self.skip_inspection
            && self.wants_response()
            && self.policy.as_ref().is_some_and(|p| p.needs.response_body)
    }

    /// The response has no body whatever its headers say. Called before its head.
    pub fn set_response_bodyless(&mut self) {
        self.response_bodyless = true;
    }

    /// True once a response phase changed the decision of the request.
    pub fn response_decided(&self) -> bool {
        self.response_decided
    }

    fn enforcing(&self) -> bool {
        self.enforcement == Enforcement::Enforced
    }

    /// Replaces the decision by a stronger one from the response.
    fn upgrade(&mut self, mut v: Verdict, code: &'static str) {
        let current = self.verdict.as_ref();
        let stronger = match (current.map(|c| c.action), v.action) {
            (_, Action::Block) => true,
            (Some(Action::Block), _) => false,
            _ => current.is_none_or(|c| c.would_be.is_none()),
        };
        if !stronger {
            return;
        }
        if let Some(c) = current {
            v.score = c.score;
            v.threshold = c.threshold;
            if v.action != Action::Block {
                v.tags.clone_from(&c.tags);
            }
        }
        self.detail = Some(code);
        self.response_decided = true;
        self.verdict = Some(v);
    }

    /// Refuses the response, or logs that it would be.
    fn refuse_response(
        &mut self,
        state: &mut ResponseState,
        reason: Reason,
        code: &'static str,
    ) -> Step {
        state.outcome = ResponseOutcome::Refused;
        let status = self
            .policy
            .as_ref()
            .map_or(403, |p| p.ir.block_response.status);
        if self.enforcing()
            && let Some(Ok(v)) = self
                .block_response(status)
                .or_else(|| self.block_response(403))
                .map(|r| Verdict::block(reason, r, 0, 0))
        {
            state.progress = Progress::Done;
            self.upgrade(v.clone(), code);
            return Step::Done(v);
        }
        state.progress = Progress::Pass;
        self.upgrade(Verdict::suppressed_block(reason, 0, 0), code);
        Step::Continue
    }

    /// The failure mode for the response. `rest` are bytes no session released yet.
    fn fail_response(
        &mut self,
        state: &mut ResponseState,
        reason: Reason,
        code: &'static str,
        rest: Vec<u8>,
    ) -> Step {
        state.outcome = ResponseOutcome::Failed;
        let reason = self.late_reason(reason);
        let undecodable = state.rewriting && state.coded && state.decoder.is_none();
        let v = if undecodable && self.enforcing() {
            self.forced_failure(reason)
        } else {
            self.failure_verdict(reason, 0, 0)
        };
        self.upgrade(v.clone(), code);
        if v.action == Action::Block {
            state.progress = Progress::Done;
            return Step::Done(v);
        }
        state.progress = Progress::Pass;
        if state.rewriting {
            state.changes.body = Some(Bytes::from(rest));
            return Step::NeedBody;
        }
        Step::Continue
    }

    /// Runs `f` with the transaction view for the sessions.
    fn with_view<T>(&mut self, f: impl FnOnce(&TxView<'_>) -> T) -> Option<T> {
        let view = self.view.take()?;
        let op = self.operation_id().map(str::to_owned);
        let others = self.other_paths();
        let path = self
            .path
            .as_ref()
            .map_or(&b"/"[..], |p| p.canonical.as_bytes());
        let r = f(&TxView {
            request_id: &self.meta.request_id,
            method: &view.method,
            path,
            other_paths: &others,
            body_bytes: self.body_decoded,
            path_resolved: self.path_resolved(),
            authority: &view.authority,
            headers: &view.headers,
            client_ip: view.client_ip,
            client_geo: self.client_geo,
            client_ja4: self.client_ja4,
            challenge_keys: self.challenge_keys.as_deref(),
            caller: self.caller.as_ref(),
            file_scanner: self.file_scanner.as_ref(),
            operation_id: op.as_deref(),
        });
        self.view = Some(view);
        Some(r)
    }

    fn note_response_findings(&mut self, findings: Vec<fastwaf_core::Finding>) {
        if findings.is_empty() {
            return;
        }
        for mut f in findings {
            f.counted = false;
            self.findings.push(f);
        }
        if self
            .verdict
            .as_ref()
            .is_some_and(|v| v.action == Action::Allow)
        {
            self.upgrade(
                Verdict::log(Reason::ResponseViolation, 0, 0),
                "response.finding",
            );
        }
    }

    /// Whether the last response call used more than the CPU budget.
    fn response_over_budget(&mut self) -> bool {
        self.budget.check_time().is_err()
    }

    pub(super) fn response_call(
        &mut self,
        f: impl FnOnce(&mut Self, &mut ResponseState) -> Step,
    ) -> Step {
        if !self.wants_response() {
            return Step::Continue;
        }
        let Some(policy) = self.policy.clone() else {
            return Step::Continue;
        };
        let mut state = match self.response.take() {
            Some(s) => s,
            None => Box::new(ResponseState::new(&policy)),
        };
        if !std::mem::take(&mut state.more) {
            self.renew_budget();
        }
        state.changes = ResponseChanges::default();
        self.enter();
        let step = f(self, &mut state);
        self.leave();
        if !matches!(step, Step::NeedBody) {
            state.rest = Vec::new();
            state.decoder = None;
        }
        state.changes.held = state.held();
        self.response_changes = std::mem::take(&mut state.changes);
        self.response = Some(state);
        step
    }

    pub(super) fn response_head(
        &mut self,
        state: &mut ResponseState,
        head: &ResponseHead<'_>,
    ) -> Step {
        // 101 is the last answer of an upgraded connection.
        if state.progress != Progress::Head || (head.status < 200 && head.status != 101) {
            return Step::Continue;
        }
        let Some(policy) = self.policy.clone() else {
            return Step::Continue;
        };
        if let Some(at) = self.decided_at {
            let latency = Instant::now().saturating_duration_since(at);
            let route = self.route_key.clone();
            for g in policy.guards.iter().filter(|g| g.wants_outcome()) {
                g.on_outcome(route.as_deref().unwrap_or(""), head.status, latency);
            }
        }
        let documented = policy.api.is_some().then(|| self.operation_id().is_some());
        for v in &mut self.visits {
            v.on_response(head, documented);
        }
        self.visits.clear();
        state.progress = Progress::Done;
        if state.stages.is_empty() || self.skip_inspection || head.status == 101 {
            return Step::Continue;
        }
        let mut findings = Vec::new();
        let mut denied = None;
        let mut failed = None;
        let ran = self.with_view(|tx| {
            for stage in &mut state.stages {
                let mut out = ResponseOutput::default();
                let r = stage.session.on_headers(head, tx, &mut out);
                findings.extend(std::mem::take(&mut out.findings).into_vec());
                state.changes.set_headers.append(&mut out.set_headers);
                state.changes.remove_headers.append(&mut out.remove_headers);
                if let Some(d) = out.denial {
                    denied = Some(d);
                    return;
                }
                match r {
                    Ok(wants) => stage.wants_body = wants,
                    Err(e) => {
                        failed = Some(failure_of(e));
                        return;
                    }
                }
            }
        });
        self.note_response_findings(findings);
        if !self.enforcing() {
            state.changes = ResponseChanges::default();
        }
        if ran.is_none() {
            failed = Some((Reason::InternalError, "response.processor"));
        }
        if let Some(d) = denied {
            return self.refuse_response(state, d.reason, d.code);
        }
        if let Some((reason, code)) = failed {
            return self.fail_response(state, reason, code, Vec::new());
        }
        if self.response_over_budget() {
            return self.fail_response(state, Reason::BudgetExceeded, "response.budget", vec![]);
        }
        self.response_body_setup(&policy, state, head)
    }

    fn response_body_setup(
        &mut self,
        policy: &CompiledPolicy,
        state: &mut ResponseState,
        head: &ResponseHead<'_>,
    ) -> Step {
        let bodyless = self.response_bodyless
            || matches!(head.status, 204 | 205 | 304)
            || self
                .view
                .as_ref()
                .is_some_and(|v| v.method.eq_ignore_ascii_case(b"HEAD"));
        let Some((ir, ranges)) = policy.response_body.as_ref() else {
            return Step::Continue;
        };
        if bodyless || !state.stages.iter().any(|s| s.wants_body) {
            return Step::Continue;
        }
        let media = head.headers.first(b"content-type").and_then(|raw| {
            MediaType::parse(raw)
                .ok()
                .or_else(|| MediaType::parse_lenient(raw))
        });
        let range = media.as_ref().and_then(MediaType::as_range);
        if let Some(r) = &range
            && !ranges.iter().any(|x| x.matches(r))
        {
            for (stage, p) in state.stages.iter_mut().zip(&policy.response) {
                stage.wants_body &= p.chooses_media();
            }
            if !state.stages.iter().any(|s| s.wants_body) {
                return Step::Continue;
            }
        }
        let events = range
            .as_ref()
            .is_some_and(|r| r.main_type() == "text" && r.subtype() == "event-stream");
        state.streamed = events || ir.body_mode == ResponseBodyMode::Streamed;
        state.changes.streamed = state.streamed;
        state.rewriting =
            state.streamed && self.enforcing() && policy.response.iter().any(|p| p.needs().edits);
        let coding = match parse_content_encoding(head.headers) {
            Ok(c) => c,
            Err(_) => {
                state.rewriting = false;
                return self.fail_response(
                    state,
                    Reason::InternalError,
                    "response.encodingUnsupported",
                    Vec::new(),
                );
            }
        };
        state.coded = coding.is_some();
        state.decoder = coding.map(|c| {
            Box::new(Decoder::new(
                c,
                DecodeLimits {
                    max_bytes: if state.streamed {
                        u64::MAX
                    } else {
                        ir.max_body_bytes
                    },
                    max_ratio: ir.max_ratio,
                },
            ))
        });
        state.declared = head
            .headers
            .first(b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok()?.trim().parse().ok());
        if !state.streamed && state.declared.is_some_and(|n| n > ir.max_body_bytes) {
            return self.response_oversize(state, ir.oversize_action);
        }
        if state.rewriting {
            state.describe_changed_body(None);
        }
        state.progress = Progress::Body;
        Step::NeedBody
    }

    fn response_oversize(&mut self, state: &mut ResponseState, action: OversizeAction) -> Step {
        match action {
            OversizeAction::Block => {
                self.refuse_response(state, Reason::BodyOversize, "response.tooLarge")
            }
            OversizeAction::AllowUninspected => {
                state.progress = Progress::Pass;
                self.upgrade(
                    Verdict::log(Reason::BodyOversize, 0, 0),
                    "response.tooLarge",
                );
                Step::Continue
            }
        }
    }

    pub(super) fn response_part(
        &mut self,
        state: &mut ResponseState,
        chunk: BodyChunk<'_>,
    ) -> Step {
        let end = chunk.end_of_stream;
        match state.progress {
            Progress::Body => {}
            Progress::Pass if state.rewriting && state.coded => {}
            Progress::Pass if state.rewriting && !end => return Step::NeedBody,
            _ => return Step::Continue,
        }
        if state.streamed {
            return self.response_stream(state, chunk);
        }
        state.received = state.received.saturating_add(chunk.data.len() as u64);
        let Some(policy) = self.policy.clone() else {
            return Step::Continue;
        };
        let Some((ir, _)) = policy.response_body.as_ref() else {
            return Step::Continue;
        };
        if state.received > ir.max_body_bytes {
            return self.cut_response(state, chunk.data, ir.oversize_action);
        }
        let cut = chunk.last_delivery && !end;
        let complete = end || (cut && state.declared == Some(state.received));
        if cut && !complete {
            return self.cut_response(state, chunk.data, ir.oversize_action);
        }
        let decoded = match state.decoder.as_mut() {
            None => Ok(chunk.data.to_vec()),
            Some(d) => decode(d, chunk.data, complete),
        };
        let decoded = match decoded {
            Ok(d) => d,
            Err(DecodeError::TooLarge) => {
                return self.response_oversize(state, ir.oversize_action);
            }
            Err(e) => {
                state.decoder = None;
                return self.fail_response(state, Reason::InternalError, e.code(), Vec::new());
            }
        };
        state.buf.extend_from_slice(&decoded);
        if state.buf.len() as u64 > ir.max_body_bytes {
            return self.response_oversize(state, ir.oversize_action);
        }
        if !complete {
            return Step::NeedBody;
        }
        let body = std::mem::take(&mut state.buf);
        self.response_window(state, body, true)
    }

    /// A part of a streamed body, or an empty one that asks for the rest of the last. A body
    /// that is only read goes through at once, window by window. With `last_delivery` before
    /// the end the adapter cannot take more of a part: it expanded too far.
    fn response_stream(&mut self, state: &mut ResponseState, chunk: BodyChunk<'_>) -> Step {
        state.ended |= chunk.end_of_stream;
        let mut kept = std::mem::take(&mut state.rest);
        let mut input = chunk.data;
        if !kept.is_empty() {
            kept.extend_from_slice(input);
            input = &kept;
        }
        let too_far = chunk.last_delivery && !chunk.end_of_stream;
        // What a part without a coding became is about as long as the part, and leaves at once.
        let mut whole = Vec::new();
        loop {
            let decoded = if too_far {
                Err(DecodeError::Ratio)
            } else {
                state.next_window(&mut input, state.ended)
            };
            let (window, more) = match decoded {
                Ok(d) => d,
                Err(e) => {
                    state.decoder = None;
                    return self.fail_response(state, Reason::InternalError, e.code(), Vec::new());
                }
            };
            let last = state.ended && !more;
            let step = if state.progress == Progress::Body {
                self.response_window(state, window, last)
            } else {
                state.changes.body = Some(Bytes::from(window));
                if last { Step::Continue } else { Step::NeedBody }
            };
            let done = !more || !matches!(step, Step::NeedBody);
            if state.rewriting && !state.coded && !matches!(step, Step::Done(_)) {
                whole.extend_from_slice(&state.changes.body.take().unwrap_or_default());
                if done {
                    whole.extend_from_slice(input);
                    state.changes.body = Some(Bytes::from(whole));
                    return step;
                }
                continue;
            }
            if done {
                return step;
            }
            if state.rewriting {
                state.rest = input.to_vec();
                state.more = true;
                state.changes.more = true;
                return step;
            }
        }
    }

    /// Inspects a window; `end`: the last one.
    fn response_window(&mut self, state: &mut ResponseState, data: Vec<u8>, end: bool) -> Step {
        let apply = self.enforcing() && (state.rewriting || !state.streamed);
        let r = self.run_sessions(state, data, end, apply);
        if !apply {
            state.changes.set_headers.clear();
            state.changes.remove_headers.clear();
        }
        match r {
            Err(Stop::Denied(reason, code)) => {
                let step = self.refuse_response(state, reason, code);
                if matches!(step, Step::Done(_)) {
                    return step;
                }
                Step::Continue
            }
            Err(Stop::Failed(reason, code, rest)) => {
                let step = self.fail_response(state, reason, code, rest);
                if end && matches!(step, Step::NeedBody) {
                    return Step::Continue;
                }
                step
            }
            Ok((out, changed)) => {
                if state.rewriting {
                    state.changes.body = Some(Bytes::from(out));
                } else if changed {
                    state.describe_changed_body(Some(out.len()));
                    state.changes.body = Some(Bytes::from(out));
                }
                if self.response_over_budget() {
                    let released = state.changes.body.take().unwrap_or_default().to_vec();
                    let mut rest = released;
                    for s in state.stages.iter_mut().rev() {
                        rest.append(&mut s.carry);
                    }
                    let step =
                        self.fail_response(state, Reason::BudgetExceeded, "response.budget", rest);
                    return match step {
                        Step::NeedBody if end => Step::Continue,
                        s => s,
                    };
                }
                if end {
                    state.progress = Progress::Done;
                    return Step::Continue;
                }
                Step::NeedBody
            }
        }
    }

    /// Passes `data` to the sessions within the time of this call; `end`: the last of the body.
    fn run_sessions(
        &mut self,
        state: &mut ResponseState,
        data: Vec<u8>,
        end: bool,
        apply: bool,
    ) -> Result<Output, Stop> {
        if !state.streamed {
            self.grow_budget(0, super::growth(state.received, data.len() as u64));
        }
        let mut findings = Vec::new();
        let budget = std::mem::replace(&mut self.budget, ScanBudget::unlimited());
        let mut data = Some(data);
        let r = self.with_view(|tx| {
            let mut call = Call {
                apply,
                tx,
                stop: &|| budget.is_over(),
                findings: &mut findings,
            };
            let data = data.take().unwrap_or_default();
            if state.streamed {
                state.run(&data, end, &mut call)
            } else {
                state.run_held(data, &mut call)
            }
        });
        self.budget = budget;
        self.note_response_findings(findings);
        r.unwrap_or_else(|| {
            let rest = data.unwrap_or_default();
            Err(Stop::Failed(
                Reason::InternalError,
                "response.processor",
                rest,
            ))
        })
    }

    /// A buffered body that is longer than the limit, or that the gateway cut: what arrived is
    /// inspected first, then the oversize action applies. Edits to a part whose rest will pass
    /// as sent are possible only without a content coding.
    fn cut_response(
        &mut self,
        state: &mut ResponseState,
        data: &[u8],
        action: OversizeAction,
    ) -> Step {
        if action == OversizeAction::Block {
            return self.response_oversize(state, action);
        }
        let mut decoded = std::mem::take(&mut state.buf);
        match state.decoder.as_mut() {
            None => decoded.extend_from_slice(data),
            Some(d) => decoded.extend(decode(d, data, false).unwrap_or_default()),
        }
        let apply = self.enforcing();
        match self.run_sessions(state, decoded, true, apply) {
            Err(Stop::Denied(reason, code)) => {
                let step = self.refuse_response(state, reason, code);
                if matches!(step, Step::Done(_)) {
                    return step;
                }
            }
            Ok((_, true)) if state.coded => {
                return self.refuse_response(
                    state,
                    Reason::ResponseViolation,
                    "response.partialEdit",
                );
            }
            Ok((out, true)) => {
                state.describe_changed_body(None);
                state.changes.body = Some(Bytes::from(out));
            }
            Err(Stop::Failed(reason, code, _)) => {
                return self.fail_response(state, reason, code, Vec::new());
            }
            Ok(_) => {}
        }
        if !apply {
            state.changes.set_headers.clear();
            state.changes.remove_headers.clear();
        }
        self.response_oversize(state, action)
    }

    pub(super) fn response_end(
        &mut self,
        state: &mut ResponseState,
        trailers: &HeaderList,
    ) -> Step {
        if state.stages.is_empty() || self.skip_inspection {
            return Step::Continue;
        }
        if state.progress == Progress::Body {
            return self.response_part(
                state,
                BodyChunk {
                    data: &[],
                    end_of_stream: true,
                    last_delivery: true,
                },
            );
        }
        if state.progress == Progress::Pass {
            return Step::Continue;
        }
        let mut findings = Vec::new();
        let mut denied = None;
        let mut failed = None;
        self.with_view(|tx| {
            for stage in &mut state.stages {
                let mut out = ResponseOutput::default();
                let r = stage.session.on_trailers(trailers, tx, &mut out);
                findings.extend(std::mem::take(&mut out.findings).into_vec());
                state.changes.set_headers.append(&mut out.set_headers);
                state.changes.remove_headers.append(&mut out.remove_headers);
                if denied.is_none() {
                    denied = out.denial;
                }
                if let Err(e) = r {
                    failed.get_or_insert(failure_of(e));
                }
            }
        });
        self.note_response_findings(findings);
        if !self.enforcing() {
            state.changes.set_headers.clear();
            state.changes.remove_headers.clear();
        }
        if let Some(d) = denied {
            return self.refuse_response(state, d.reason, d.code);
        }
        if let Some((reason, code)) = failed {
            state.rewriting = false;
            return self.fail_response(state, reason, code, Vec::new());
        }
        Step::Continue
    }

    /// A block for a failure that `failOpen` cannot pass on.
    fn forced_failure(&self, reason: Reason) -> Verdict {
        let flavor = fastwaf_core::BodyFlavor::from_accept(self.accept.as_deref());
        fastwaf_core::BlockResponse::fail_closed(reason, &self.meta.request_id, flavor)
            .and_then(|r| Verdict::fail_closed(reason, r))
            .unwrap_or_else(|_| self.failure_verdict(reason, 0, 0))
    }
}

/// Names of body fields up to this size stay as they are.
const KEPT_BYTES: usize = 16 * 1024;
/// More and longer names than an audit event has.
const KEPT_NAMES: usize = 256;
const KEPT_NAME_BYTES: usize = 1024;
/// The longest name an audit event has uncut.
const LISTED_NAME_BYTES: usize = 128;

fn kept(name: &str) -> &str {
    let end = name.floor_char_boundary(KEPT_NAME_BYTES);
    name.get(..end).unwrap_or(name)
}

/// What a free-text field or a member name takes besides its text: its entry and its pointer.
const FIELD_BYTES: usize = 64;

fn text_held(text: &FreeTextSet) -> usize {
    // A buffer that grows has up to twice the room.
    2 * text.text_bytes() + FIELD_BYTES * (text.len() + text.names_len())
}

impl Transaction {
    /// Frees the text of the request body once it was judged: the response can take long.
    /// The first field names stay for [`Transaction::body_names`].
    pub(super) fn release_body(&mut self) {
        self.body_free
            .release_text(KEPT_BYTES, KEPT_NAMES, KEPT_NAME_BYTES);
        let size = |(n, _): &(String, Vec<u8>)| n.len() + FIELD_BYTES;
        if self.body_text.iter().map(size).sum::<usize>() <= KEPT_BYTES {
            for (_, value) in &mut self.body_text {
                *value = Vec::new();
            }
        } else {
            let mut seen = HashSet::new();
            let mut names: Vec<(String, Vec<u8>)> = Vec::new();
            for (name, _) in std::mem::take(&mut self.body_text) {
                if names.len() >= KEPT_NAMES {
                    break;
                }
                // A long name is listed as often as it comes, because it is listed cut.
                let long = name.len() > LISTED_NAME_BYTES;
                if long || seen.insert(name.clone()) {
                    names.push((kept(&name).to_owned(), Vec::new()));
                }
            }
            self.body_text = names;
        }
        self.body_raw = None;
        self.raw_body = None;
        self.part_values = None;
    }

    /// Bytes kept of the request body between two of its parts, for the memory budget of a
    /// proxy: what the parsers and the decoders collect until the body ends. An estimate that
    /// is rather too high. A message stream is not in it: its decoder bounds what it keeps.
    pub fn request_held(&self) -> u64 {
        let Some(body) = &self.body else {
            return 0;
        };
        let decoded = usize::try_from(body.decoded).unwrap_or(usize::MAX);
        let parsed = match &body.parser {
            BodyParser::Json { tok, val, .. } => {
                // The tokenizer keeps the room of the last string.
                let text = val.free_text();
                let last = tok.unfinished_string().map_or(0, <[u8]>::len);
                text_held(text) + text.text_bytes() + 2 * last
            }
            BodyParser::Buffer { buf, .. } => buf.capacity(),
            BodyParser::Multipart { parser, .. } => {
                let parts = parser.parts().iter();
                let (size, kept) = parts.fold((0, 0), |(size, kept), p| {
                    (size + p.size, kept + p.data.capacity())
                });
                // Headers, and what is outside of the parts.
                let rest = body.decoded.saturating_sub(size);
                kept + usize::try_from(rest).unwrap_or(usize::MAX)
            }
            BodyParser::Ndjson(nd) => nd.line.capacity() + text_held(&nd.free),
            BodyParser::Count | BodyParser::Skip => 0,
        };
        let copies = [&body.tee, &body.raw].into_iter().flatten();
        let copies: usize = copies.map(Vec::capacity).sum();
        // A decoder that is not made for streams collects the body as well.
        let decoders = self.decoders.iter().filter(|d| !d.unbounded_stream());
        let decoders = decoders.count().saturating_mul(decoded);
        let decoder = body.decoder.as_ref().map_or(0, |d| d.held());
        parsed.saturating_add(copies).saturating_add(decoders) as u64 + decoder
    }
}
