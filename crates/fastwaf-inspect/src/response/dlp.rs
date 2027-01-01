//! Data-loss prevention: finds the policy's data patterns in response bodies and logs, masks or
//! refuses them, and finds error details of the application.
//!
//! A match that is masked keeps its length and the shape around it (separators, JSON escapes),
//! so the document stays valid. Only the bytes at the end of a window that could still become a
//! match wait for the next one; in an event stream none wait past the end of an event.

use std::ops::Range;
use std::sync::Arc;

use fastwaf_core::{
    CompileError, CompiledResponseProcessor, Feature, Finding, FindingKind, InspectError, Location,
    MAX_RESPONSE_HOLD, MediaRange, PluginContext, Reason, ResponseHead, ResponseNeeds,
    ResponseOutput, ResponseProcessor, ResponseSession, TxView,
};
use fastwaf_engine::bounded::{StopFn, Stopped};
use fastwaf_engine::normalize::MediaType;
use fastwaf_ir::plugins::{DlpActionIr, DlpIr, LeakActionIr, ids};

use crate::response::invalid;
use crate::response::leaks::{Leaks, generic_body};
use crate::response::patterns::{Detector, LOOK_BEHIND, mask};

/// Rules per policy.
const MAX_RULES: usize = 64;

/// The `response-dlp` plugin.
pub struct ResponseDlp;

struct Rule {
    id: String,
    detector: Detector,
    action: DlpActionIr,
}

struct Compiled {
    rules: Vec<Rule>,
    leaks: Option<Leaks>,
}

struct Processor(Arc<Compiled>);

struct Session {
    policy: Arc<Compiled>,
    media: Option<MediaRange>,
    json: bool,
    events: bool,
    leaks: bool,
    /// Rules reported already.
    reported: Vec<String>,
    /// The last bytes in front of the next window.
    before: Vec<u8>,
    /// The last byte that is not white space in front of the next window.
    before_text: Option<u8>,
    previous: Vec<u8>,
    started: bool,
}

impl ResponseProcessor for ResponseDlp {
    fn id(&self) -> &'static str {
        ids::RESPONSE_DLP
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        let ir: DlpIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| invalid(e.to_string()))?;
        if ir.rules.len() > MAX_RULES {
            return Err(invalid("too many data patterns"));
        }
        let mut rules: Vec<Rule> = Vec::with_capacity(ir.rules.len());
        for r in &ir.rules {
            let id = format!("dlp.{}", r.name);
            if r.name.is_empty() || r.name.len() > 63 || rules.iter().any(|x| x.id == id) {
                return Err(invalid(
                    "data patterns need unique names of 1-63 characters",
                ));
            }
            if matches!(r.action, DlpActionIr::Mask { keep_last } if keep_last > 4) {
                return Err(invalid("a mask keeps at most 4 characters"));
            }
            rules.push(Rule {
                id,
                detector: Detector::new(&r.detect)?,
                action: r.action,
            });
        }
        let leaks = match ir.leaks {
            Some(l) if l.stack_traces || l.database_errors => Some(
                Leaks::new(l).map_err(|_| invalid("the error-detail patterns do not compile"))?,
            ),
            _ => None,
        };
        Ok(Box::new(Processor(Arc::new(Compiled { rules, leaks }))))
    }
}

impl CompiledResponseProcessor for Processor {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds {
            body: true,
            edits: self
                .0
                .rules
                .iter()
                .any(|r| matches!(r.action, DlpActionIr::Mask { .. }))
                || self
                    .0
                    .leaks
                    .as_ref()
                    .is_some_and(|l| l.ir.action == LeakActionIr::Replace),
        }
    }

    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(Session {
            policy: Arc::clone(&self.0),
            media: None,
            json: false,
            events: false,
            leaks: false,
            reported: Vec::new(),
            before: Vec::new(),
            before_text: None,
            previous: Vec::new(),
            started: false,
        })
    }
}

struct Match {
    at: Range<usize>,
    rule: usize,
}

/// The run of bytes of a number in front of the last match that asked for it.
#[derive(Default)]
struct Number {
    start: usize,
    end: usize,
}

fn out_of_time(_: Stopped) -> InspectError {
    InspectError::BudgetExceeded
}

/// The end of the last complete event or line of an event stream.
fn last_event(w: &[u8]) -> usize {
    let mut i = w.len();
    while i >= 2 {
        if w[i - 1] == b'\n' && (w[i - 2] == b'\n' || w[..i - 1].ends_with(b"\n\r")) {
            return i;
        }
        i -= 1;
    }
    0
}

impl Session {
    fn report(&mut self, id: &str, family: &str, out: &mut ResponseOutput) {
        if self.reported.iter().any(|r| r == id) {
            return;
        }
        self.reported.push(id.to_owned());
        let mut f = Finding::new(FindingKind::Detector, Location::ResponseBody, 0);
        f.rule = Some(id.to_owned());
        f.family = Some(family.to_owned());
        out.finding(f);
    }

    /// Looks for error details. True when nothing else is left to do.
    fn check_leaks(
        &mut self,
        policy: &Compiled,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        stop: StopFn<'_>,
        out: &mut ResponseOutput,
    ) -> Result<bool, Stopped> {
        let Some(leaks) = policy.leaks.as_ref().filter(|_| self.leaks) else {
            return Ok(false);
        };
        let found = if self.previous.is_empty() {
            leaks.find(window, stop)?
        } else {
            let mut joined = std::mem::take(&mut self.previous);
            joined.extend_from_slice(window);
            leaks.find(&joined, stop)?
        };
        for id in &found {
            self.report(id, "leak", out);
        }
        if found.is_empty() || leaks.ir.action == LeakActionIr::Log {
            if !end {
                self.previous = Leaks::overlap(window);
            }
            return Ok(false);
        }
        let whole = out.may_replace_all() || end && !self.started;
        if leaks.ir.action == LeakActionIr::Replace && whole {
            out.replace_all(generic_body(self.media.as_ref(), tx.request_id.as_str()));
        } else {
            out.deny(Reason::ResponseViolation, "response.leak");
        }
        Ok(true)
    }

    /// A digit of a bare JSON number must stay a digit. Matches come in order, and `number` goes
    /// from one to the next.
    fn masked_digit(&self, window: &[u8], at: &Range<usize>, number: &mut Number) -> u8 {
        if !self.json || !window[at.clone()].iter().all(u8::is_ascii_digit) {
            return b'*';
        }
        // The digits may follow a sign, a fraction or an exponent of the same number.
        let start = window[number.end..at.start]
            .iter()
            .rposition(|b| !(b.is_ascii_digit() || b"+-.eE".contains(b)))
            .map_or(number.start, |i| number.end + i + 1);
        *number = Number {
            start,
            end: at.start,
        };
        let front = &window[..start];
        let before = front
            .iter()
            .rev()
            .find(|b| !b.is_ascii_whitespace())
            .copied()
            .or(self.before_text);
        match before {
            Some(b':' | b'[' | b',' | b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') | None => {
                b'9'
            }
            _ => b'*',
        }
    }
}

impl ResponseSession for Session {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        _tx: &TxView<'_>,
        _out: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        self.media = head
            .headers
            .first(b"content-type")
            .and_then(|v| MediaType::parse(v).ok())
            .and_then(|m| m.as_range());
        let sub = self.media.as_ref().map_or("", MediaRange::subtype);
        self.json = sub == "json" || sub.ends_with("+json") || sub.ends_with("ndjson");
        self.events = sub == "event-stream";
        self.leaks = self
            .policy
            .leaks
            .as_ref()
            .is_some_and(|l| l.ir.any_status || head.status >= 400);
        Ok(self.leaks || !self.policy.rules.is_empty())
    }

    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        self.on_body_until(window, end, tx, &|| false, out)
    }

    fn on_body_until(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        stop: &dyn Fn() -> bool,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let policy = Arc::clone(&self.policy);
        let refused = self.check_leaks(&policy, window, end, tx, stop, out);
        if refused.map_err(out_of_time)? {
            return Ok(());
        }
        self.started = true;
        let mut release = window.len();
        if !end {
            let tail = policy
                .rules
                .iter()
                .map(|r| r.detector.tail(window, out.may_replace_all()))
                .max()
                .unwrap_or(0);
            release -= tail.min(MAX_RESPONSE_HOLD);
            if self.events {
                release = release.max(last_event(window));
            }
        }
        let mut matches: Vec<Match> = Vec::new();
        let mut ranges = Vec::new();
        let from = self.before.len();
        let mut text = std::mem::take(&mut self.before);
        text.extend_from_slice(window);
        for (rule, r) in policy.rules.iter().enumerate() {
            if stop() {
                return Err(InspectError::BudgetExceeded);
            }
            let found = r.detector.find(&text, from, stop, &mut ranges);
            found.map_err(out_of_time)?;
            matches.extend(ranges.drain(..).map(|at| Match { at, rule }));
        }
        matches.sort_by_key(|m| (m.at.start, m.rule));
        let mut covered = 0;
        let mut number = Number::default();
        for m in matches {
            if m.at.start < covered {
                continue;
            }
            if m.at.start >= release {
                break;
            }
            if m.at.end > release {
                if window.len() - m.at.start <= MAX_RESPONSE_HOLD {
                    release = m.at.start;
                    break;
                }
                release = m.at.end;
            }
            covered = m.at.end;
            let rule = &policy.rules[m.rule];
            self.report(&rule.id, "dlp", out);
            match rule.action {
                DlpActionIr::Log => {}
                DlpActionIr::Block => {
                    out.deny(Reason::ResponseViolation, "response.dlp");
                    return Ok(());
                }
                DlpActionIr::Mask { keep_last } => {
                    let digit = self.masked_digit(window, &m.at, &mut number);
                    let with = mask(&window[m.at.clone()], usize::from(keep_last), digit);
                    out.replace(m.at, with);
                }
            }
        }
        if !end {
            out.hold(window.len() - release);
            text.truncate(from + release);
            self.before = text.split_off(text.len().saturating_sub(LOOK_BEHIND));
            let text_end = window[..release]
                .iter()
                .rev()
                .find(|b| !b.is_ascii_whitespace());
            if let Some(b) = text_end {
                self.before_text = Some(*b);
            }
        }
        Ok(())
    }
}
