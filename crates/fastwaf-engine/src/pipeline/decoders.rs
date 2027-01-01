//! Protocol decoders (GraphQL, gRPC, MCP): detector plugins that turn a request into fields for
//! the signature scan, findings and refusals.

use std::time::Duration;

use fastwaf_core::{Decoded, InspectError, Reason, RequestHead, TxView};
use fastwaf_ir::BodyMode;
use fastwaf_rules::{FieldExclusions, Pair, RequestFields, ScanBudget};

use super::{PatchExclusions, Transaction, eval_rules, live_exclusions};
use crate::normalize::MediaType;
use crate::policy::CompiledPolicy;

/// Findings kept of a message stream that goes on.
const MAX_STREAM_FINDINGS: usize = 64;
/// Decoded bytes held at once for one request, one part of a message stream or one message,
/// unless a decoder needs more.
pub(super) const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;

impl Transaction {
    pub(super) fn detector_error(&mut self, e: InspectError) {
        match e.reason() {
            Reason::BudgetExceeded | Reason::InternalError => {
                self.set_failure(e.reason(), "detector.failure");
            }
            Reason::LimitExceeded => self.set_hard(Reason::LimitExceeded, 400, "detector.limit"),
            _ => self.set_hard(Reason::ParseError, 400, "detector.parse"),
        }
    }

    /// The status of a decoder's refusal.
    fn denial_status(&self, reason: Reason) -> u16 {
        match reason {
            Reason::LimitExceeded | Reason::ParseError | Reason::ProtocolViolation => 400,
            Reason::Unauthenticated => 401,
            Reason::AccessDenied => 403,
            Reason::RateLimited => 429,
            _ => self
                .policy
                .as_ref()
                .map_or(403, |p| p.ir.block_response.status),
        }
    }

    /// Takes findings and a refusal; true when the request is decided.
    fn take_decoded(&mut self, out: &mut Decoded) -> bool {
        self.findings
            .extend(std::mem::take(&mut out.findings).into_vec());
        if let Some(d) = out.denial.take() {
            self.set_hard(d.reason, self.denial_status(d.reason), d.code);
            return true;
        }
        false
    }

    /// Decoders that look at the request head. Returns true when the request is decided.
    pub(super) fn decode_head(&mut self, policy: &CompiledPolicy, head: &RequestHead<'_>) -> bool {
        if self.skip_inspection || !policy.detectors.iter().any(|d| d.wants_head()) {
            return false;
        }
        let mut out = Decoded::with_room(MAX_DECODED_BYTES);
        let r = self.with_facts(head, |facts| {
            policy
                .detectors
                .iter()
                .filter(|d| d.wants_head())
                .try_for_each(|d| d.inspect_head(facts, &mut out))
        });
        self.decoded_query
            .extend(out.fields.drain(..).map(|f| (f.name, f.value.to_vec())));
        if self.take_decoded(&mut out) {
            return true;
        }
        if let Err(e) = r {
            self.detector_error(e);
            return true;
        }
        if self.budget.check_time().is_err() {
            self.set_failure(Reason::BudgetExceeded, self.budget_detail());
            return true;
        }
        false
    }

    /// Opens the decoders of a request body.
    pub(super) fn begin_decoders(&mut self, policy: &CompiledPolicy, media: Option<&MediaType>) {
        if self.skip_inspection || !policy.detectors.iter().any(|d| d.decodes_bodies()) {
            return;
        }
        let range = media.and_then(MediaType::as_range);
        let Some(view) = self.view.take() else {
            return;
        };
        let op = self.operation_id().map(str::to_owned);
        let others = self.other_paths();
        let tx = TxView {
            request_id: &self.meta.request_id,
            method: &view.method,
            path: self
                .path
                .as_ref()
                .map_or(&b"/"[..], |p| p.canonical.as_bytes()),
            other_paths: &others,
            body_bytes: 0,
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
        };
        self.decoders = policy
            .detectors
            .iter()
            .filter(|d| d.decodes_bodies())
            .filter_map(|d| d.begin_body(&tx, range.as_ref()))
            .collect();
        self.view = Some(view);
        self.message_stream = (self.parts || policy.ir.body.mode == BodyMode::Streamed)
            && self.decoders.iter().any(|d| d.unbounded_stream());
    }

    /// Passes decoded body bytes to the decoders; false stops the body.
    pub(super) fn feed_decoders(&mut self, data: &[u8], end: bool) -> bool {
        let mut sessions = std::mem::take(&mut self.decoders);
        let mut ok = true;
        for s in &mut sessions {
            if !self.charge(data.len()) {
                ok = false;
                break;
            }
            let room = MAX_DECODED_BYTES.max(s.decoded_bytes());
            let left = room.saturating_sub(self.decoded_bytes);
            let mut out = Decoded::with_room(left);
            let r = s.feed_until(data, end, &|| self.budget.is_over(), &mut out);
            let used = left - out.room().unwrap_or(left);
            self.decoded_bytes = self.decoded_bytes.saturating_add(used);
            self.body_text
                .extend(out.fields.drain(..).map(|f| (f.name, f.value.to_vec())));
            if self.take_decoded(&mut out) {
                ok = false;
                break;
            }
            if let Err(e) = r {
                self.detector_error(e);
                ok = false;
                break;
            }
            if !self.charge(used) {
                ok = false;
                break;
            }
            if self.budget.check_time().is_err() {
                self.set_failure(Reason::BudgetExceeded, self.budget_detail());
                ok = false;
                break;
            }
        }
        self.decoders = sessions;
        ok
    }

    /// Starts a new budget: the next part of a stream is judged on its own.
    pub(super) fn renew_budget(&mut self) {
        let Some(policy) = self.policy.as_ref() else {
            return;
        };
        let ms = policy.ir.timeouts.request_cpu_budget_ms;
        self.cpu_budget = Duration::from_millis(ms);
        self.cpu_spent = Duration::ZERO;
        self.wall_spent = Duration::ZERO;
        self.budget = ScanBudget::from_cpu_budget_ms(ms).with_cancel(self.cancel.clone());
    }

    /// Scans the messages decoded from this part of a message stream. Their score alone decides:
    /// a stream does not add up findings until it is refused. False when the request is decided.
    pub(super) fn judge_messages(&mut self) -> bool {
        let Some(policy) = self.policy.clone() else {
            return true;
        };
        let from = self.scored_until;
        let fields = std::mem::take(&mut self.body_text);
        self.decoded_bytes = 0;
        let skip = self
            .operation
            .and_then(|i| policy.api.as_ref()?.operations.get(i))
            .is_some_and(|op| op.skip_signatures && self.op_relaxed);
        if !fields.is_empty() {
            let pairs: Vec<Pair<'_>> = fields
                .iter()
                .map(|(n, v)| Pair::new(n.as_bytes(), v))
                .collect();
            let f = RequestFields {
                body_free_text: &pairs,
                ..RequestFields::default()
            };
            let live = live_exclusions(&policy, self.matched_operation(), self.path.as_ref());
            if let Some((set, sel)) = policy.patches.parts() {
                self.patch_state.reset();
                let sel = self.patch_selection.as_ref().unwrap_or(sel);
                let judge = live.as_ref().map(|live| PatchExclusions {
                    live,
                    patches: &policy.patches,
                });
                let judge = judge.as_ref().map(|j| j as &dyn FieldExclusions);
                let (state, budget) = (&mut self.patch_state, &mut self.budget);
                let (found, r) = eval_rules(set, sel, &f, judge, state, budget);
                if self.take_patch_findings(&policy, found) {
                    return false;
                }
                if let Err(e) = r {
                    self.eval_error(&e);
                    return false;
                }
            }
            if !skip
                && let (Some(set), Some(sel)) =
                    (policy.signatures.rule_set(), policy.signatures.selection())
            {
                self.sig_state.reset();
                let judge = live.as_ref().map(|l| l as &dyn FieldExclusions);
                let (state, budget) = (&mut self.sig_state, &mut self.budget);
                let (found, r) = eval_rules(set, sel, &f, judge, state, budget);
                self.findings.extend(found.into_vec());
                if let Err(e) = r {
                    self.eval_error(&e);
                    return false;
                }
            }
        }
        if self.findings.len() <= from {
            return true;
        }
        self.withhold_sensitive();
        self.step8_exclusions();
        if self.findings.score() >= policy.ir.signatures.threshold {
            return false;
        }
        let mut all = std::mem::take(&mut self.findings).into_vec();
        for f in &mut all[from..] {
            f.counted = false;
        }
        all.truncate(MAX_STREAM_FINDINGS.max(from));
        self.findings.extend(all);
        self.scored_until = self.findings.len();
        true
    }
}
