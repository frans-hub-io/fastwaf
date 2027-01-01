//! The response side of an exchange: the phase calls after the request was decided, run under
//! the same evaluation slots, deadlines and failure mode as the request.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use fastwaf_core::names::labels;
use fastwaf_core::{
    Action, BodyChunk, HeaderList, HeaderPair, Reason, ResponseChanges, ResponseHead, Step, Verdict,
};

use super::{Exchange, Inspect, Slot};

/// What the adapter does with a response part: the step, and the changes to apply unless the
/// step blocks.
pub type ResponseStep = (Step, ResponseChanges);

/// The most that one part of a streamed body may become for a gateway that takes a single
/// answer for each part.
const MAX_JOINED: usize = 4 * 1024 * 1024;

/// Content codings the engine decodes.
const DECODABLE: [&[u8]; 4] = [b"gzip", b"x-gzip", b"deflate", b"br"];

/// `accept-encoding` reduced to the codings the engine decodes; `identity` when none is left.
fn decodable_encodings(headers: &HeaderList) -> Vec<u8> {
    let mut kept: Vec<&[u8]> = Vec::new();
    for v in headers.get_all(b"accept-encoding") {
        for item in v.split(|b| *b == b',') {
            let item = item.trim_ascii();
            let coding = item
                .split(|b| *b == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if DECODABLE.iter().any(|c| c.eq_ignore_ascii_case(coding)) {
                kept.push(item);
            }
        }
    }
    if kept.is_empty() {
        b"identity".to_vec()
    } else {
        kept.join(&b", "[..])
    }
}

impl Exchange {
    /// Bytes the engine keeps of the request body until its next part.
    pub fn request_held(&self) -> u64 {
        match &self.slot {
            Slot::Idle(tx) => tx.request_held(),
            _ => 0,
        }
    }

    /// Whether the policy inspects the response of this request.
    pub fn wants_response(&self) -> bool {
        self.verdict
            .as_ref()
            .is_none_or(|v| v.action != Action::Block)
            && matches!(&self.slot, Slot::Idle(tx) if tx.wants_response())
    }

    /// Request headers to remove and to set so that the response body can be inspected: no
    /// partial content, and only codings the engine decodes. Empty when no body is inspected.
    pub fn response_request_headers(&self, head: &HeaderList) -> (Vec<String>, Vec<HeaderPair>) {
        if !matches!(&self.slot, Slot::Idle(tx) if tx.wants_response_body()) {
            return (Vec::new(), Vec::new());
        }
        let remove = ["range", "if-range"]
            .into_iter()
            .filter(|n| head.first(n.as_bytes()).is_some())
            .map(str::to_owned)
            .collect();
        (
            remove,
            vec![HeaderPair::new(
                "accept-encoding",
                decodable_encodings(head),
            )],
        )
    }

    /// The response head. `end_of_stream`: no body follows. [`Step::NeedBody`] asks for the
    /// body, streamed or whole as [`ResponseChanges::streamed`] says.
    pub async fn response_headers(
        &mut self,
        head: &ResponseHead<'_>,
        end_of_stream: bool,
        deadline: Instant,
    ) -> ResponseStep {
        let (step, changes) = self
            .response_call(labels::PHASE_RESPONSE_HEADERS, deadline, |tx| {
                if end_of_stream {
                    tx.set_response_bodyless();
                }
                tx.on_response_headers(head)
            })
            .await;
        self.response_rewritten =
            changes.streamed && changes.remove_headers.iter().any(|h| h == "content-length");
        (step, changes)
    }

    /// A response body part with all it became, for a gateway that takes a single answer for
    /// each part. A part that becomes more than [`MAX_JOINED`] is treated as one over
    /// `maxRatio`.
    pub async fn response_body(
        &mut self,
        data: impl AsRef<[u8]> + Send + 'static,
        end_of_stream: bool,
        last_delivery: bool,
        deadline: Instant,
    ) -> ResponseStep {
        let (mut step, mut changes) = self
            .response_piece(data, end_of_stream, last_delivery, deadline)
            .await;
        if !changes.more {
            return (step, changes);
        }
        let mut joined = changes.body.take().unwrap_or_default().to_vec();
        while changes.more {
            let too_far = joined.len() > MAX_JOINED;
            let set = std::mem::take(&mut changes.set_headers);
            let remove = std::mem::take(&mut changes.remove_headers);
            (step, changes) = self
                .response_piece(Vec::new(), false, too_far, deadline)
                .await;
            changes.set_headers.splice(0..0, set);
            changes.remove_headers.splice(0..0, remove);
            if matches!(&step, Step::Done(v) if v.action == Action::Block) {
                return (step, changes);
            }
            joined.extend_from_slice(&changes.body.take().unwrap_or_default());
        }
        changes.body = Some(joined.into());
        (step, changes)
    }

    /// A response body part; `last_delivery` as for the request. Parts that can be a lot of
    /// work run on the blocking pool. After [`ResponseChanges::more`] an empty part gives the
    /// next piece.
    pub async fn response_piece(
        &mut self,
        data: impl AsRef<[u8]> + Send + 'static,
        end_of_stream: bool,
        last_delivery: bool,
        deadline: Instant,
    ) -> ResponseStep {
        let len = data.as_ref().len();
        self.response_bytes = self.response_bytes.saturating_add(len as u64);
        let last = end_of_stream || last_delivery;
        let call = move |tx: &mut dyn Inspect| {
            tx.on_response_body(BodyChunk {
                data: data.as_ref(),
                end_of_stream,
                last_delivery,
            })
        };
        if self.heavy(len, last, self.response_bytes) {
            return self.response_blocking(call, deadline).await;
        }
        self.response_call(labels::PHASE_RESPONSE_BODY, deadline, call)
            .await
    }

    /// Response trailers, after the body ended ([`Self::response_body`] with `end_of_stream`).
    pub async fn response_trailers(
        &mut self,
        trailers: &HeaderList,
        deadline: Instant,
    ) -> ResponseStep {
        if self.heavy(0, true, self.response_bytes) {
            let trailers = trailers.clone();
            return self
                .response_blocking(move |tx| tx.on_response_trailers(&trailers), deadline)
                .await;
        }
        self.response_call(labels::PHASE_RESPONSE_BODY, deadline, |tx| {
            tx.on_response_trailers(trailers)
        })
        .await
    }

    /// Refuses a response whose last bytes cannot be delivered.
    pub fn response_undeliverable(&mut self) -> Verdict {
        let v = self.closed_verdict(Reason::InternalError);
        self.verdict = Some(v.clone());
        v
    }

    async fn response_call<F>(
        &mut self,
        phase: &'static str,
        deadline: Instant,
        f: F,
    ) -> ResponseStep
    where
        F: FnOnce(&mut dyn Inspect) -> Step,
    {
        if !self.wants_response() {
            return (Step::Continue, ResponseChanges::default());
        }
        let before = self.verdict.take();
        let window = deadline.saturating_duration_since(Instant::now());
        let Some(_slot) = self.admit(deadline).await else {
            return self.response_failed(before);
        };
        let Slot::Idle(tx) = &mut self.slot else {
            self.verdict = before;
            return (Step::Continue, ResponseChanges::default());
        };
        let started = Instant::now();
        tx.set_deadline(deadline, window);
        let r = catch_unwind(AssertUnwindSafe(|| {
            let step = f(tx.as_mut());
            (step, tx.take_response_changes(), tx.response_verdict())
        }));
        self.phase_time(phase, started);
        match r {
            Ok(r) => self.response_answer(r, before),
            Err(_) => {
                self.panicked();
                self.response_failed(before)
            }
        }
    }

    fn response_answer(
        &mut self,
        (step, changes, verdict): (Step, ResponseChanges, Option<Verdict>),
        before: Option<Verdict>,
    ) -> ResponseStep {
        let late = |v: &Option<Verdict>| v.as_ref().is_some_and(|v| v.reason == Reason::Overloaded);
        if late(&verdict) && !late(&before) {
            self.count_late(Reason::Overloaded);
        }
        self.verdict = verdict.or(before);
        (step, changes)
    }

    /// The failure verdict in `self.verdict` as an answer. A body that leaves rewritten cannot
    /// go on without the engine, so it is broken off whatever the failure mode.
    fn response_failed(&mut self, before: Option<Verdict>) -> ResponseStep {
        let failure = self.verdict.take();
        let reason = failure.as_ref().map_or(Reason::InternalError, |v| v.reason);
        let v = match failure {
            Some(v) if v.action == Action::Block || !self.response_rewritten => v,
            _ => self.closed_verdict(reason),
        };
        if v.action == Action::Block {
            self.verdict = Some(v.clone());
            return (Step::Done(v), ResponseChanges::default());
        }
        self.verdict = match before {
            Some(b) if b.action != Action::Allow => Some(b),
            _ => Some(v),
        };
        (Step::Continue, ResponseChanges::default())
    }

    async fn response_blocking<F>(&mut self, f: F, deadline: Instant) -> ResponseStep
    where
        F: FnOnce(&mut dyn Inspect) -> Step + Send + 'static,
    {
        if !self.wants_response() {
            return (Step::Continue, ResponseChanges::default());
        }
        let before = self.verdict.take();
        let window = deadline.saturating_duration_since(Instant::now());
        let Some(eval_slot) = self.admit(deadline).await else {
            return self.response_failed(before);
        };
        let Slot::Idle(mut tx) = std::mem::replace(&mut self.slot, Slot::Gone) else {
            self.verdict = before;
            return (Step::Continue, ResponseChanges::default());
        };
        let started = Instant::now();
        let mut handle = tokio::task::spawn_blocking(move || {
            let _eval_slot = eval_slot;
            tx.set_deadline(deadline, window);
            let r = catch_unwind(AssertUnwindSafe(|| {
                let step = f(tx.as_mut());
                (step, tx.take_response_changes(), tx.response_verdict())
            }));
            (tx, r.ok())
        });
        let done = tokio::time::timeout_at(self.patience(deadline), &mut handle).await;
        self.phase_time(labels::PHASE_RESPONSE_BODY, started);
        match done {
            Ok(Ok((tx, Some(answer)))) => {
                self.slot = Slot::Idle(tx);
                self.response_answer(answer, before)
            }
            Ok(_) => {
                self.panicked();
                self.response_failed(before)
            }
            Err(_) => {
                self.cancel.set();
                let reason = self.deadline_reason(window);
                self.count_late(reason);
                self.slot = Slot::Running(tokio::spawn(async move {
                    match handle.await {
                        Ok((tx, r)) => (tx, r.is_some()),
                        Err(e) => std::panic::resume_unwind(e.into_panic()),
                    }
                }));
                self.verdict = Some(self.failure_verdict(reason));
                self.response_failed(before)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding_keeps_only_what_the_engine_decodes() {
        let enc = |v: &[&str]| {
            let mut h = HeaderList::new();
            for x in v {
                h.push(b"accept-encoding".to_vec(), x.as_bytes().to_vec());
            }
            String::from_utf8(decodable_encodings(&h)).expect("text")
        };
        assert_eq!(enc(&[]), "identity");
        assert_eq!(enc(&["zstd"]), "identity");
        assert_eq!(enc(&["zstd, gzip;q=0.5", "BR"]), "gzip;q=0.5, BR");
    }
}

#[cfg(test)]
mod event_tests;
