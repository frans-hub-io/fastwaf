//! Message inspection of an upgraded connection (WebSocket). It outlives the handshake request:
//! [`Transaction::message_inspection`] hands over what the messages are judged with.
//!
//! Every complete message is judged alone: its own CPU budget, its own score. A connection does
//! not add up findings until it is closed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    Action, Decoded, Enforcement, Finding, Findings, InspectError, Message, MessageDirection,
    MessageSession, Mode, Reason, TxView,
};
use fastwaf_ir::FailureMode;
use fastwaf_rules::clock::thread_cpu_time;
use fastwaf_rules::{FieldExclusions, Pair, RequestFields, RuleSelection, ScanBudget, ScanState};

use super::{
    DEFAULT_WALL_CEILING, PatchExclusions, Transaction, eval_rules, exclude_findings,
    patch_findings,
};
use crate::exclusions::ExclusionContext;
use crate::policy::CompiledPolicy;

/// What to do with a message.
#[derive(Clone, Debug, PartialEq)]
pub struct MessageVerdict {
    /// `Allow` and `Log` forward the message; `Block` closes the connection without it.
    pub action: Action,
    /// `Block` when monitor or shadow mode let through what would have been refused.
    pub would_be: Option<Action>,
    /// Why.
    pub reason: Reason,
    /// Anomaly score of this message.
    pub score: u32,
    /// Stable detail code.
    pub detail: Option<&'static str>,
    /// What was found in this message.
    pub findings: Vec<Finding>,
    /// The enforcement applied.
    pub enforcement: Enforcement,
}

impl MessageVerdict {
    /// The WebSocket close code of a refused message (RFC 6455 §7.4.1).
    pub fn close_code(&self) -> u16 {
        match self.reason {
            Reason::ParseError => 1007,
            Reason::BodyOversize => 1009,
            Reason::RateLimited | Reason::Overloaded => 1013,
            r if r.is_failure_mode() => 1011,
            _ => 1008,
        }
    }
}

/// The messages of one connection.
pub struct MessageInspection {
    policy: Arc<CompiledPolicy>,
    sessions: Vec<Box<dyn MessageSession>>,
    mode: Mode,
    enforcement: Enforcement,
    operation: Option<String>,
    path: String,
    sensitive: bool,
    skip_signatures: bool,
    /// The operation was matched loosely: its exclusions do not apply.
    loose_path: bool,
    /// The patches of the handshake's scope.
    patch_selection: Option<RuleSelection>,
    sig_state: ScanState,
    patch_state: ScanState,
    deadline: Option<Instant>,
}

impl Transaction {
    /// The message inspection of this connection, after its handshake was let through. `None`
    /// when the policy inspects no messages, refused the handshake or exempted it with a static
    /// `allow` rule.
    pub fn message_inspection(&self) -> Option<MessageInspection> {
        let policy = self.policy.as_ref()?;
        if policy.message_inspectors.is_empty()
            || self.skip_inspection
            || self
                .verdict
                .as_ref()
                .is_some_and(|v| v.action == Action::Block)
        {
            return None;
        }
        let view = self.view.as_ref()?;
        let path = self
            .path
            .as_ref()
            .map_or_else(|| "/".to_owned(), |p| p.canonical.clone());
        let operation = self.operation_id().map(str::to_owned);
        let tx = TxView {
            request_id: &self.meta.request_id,
            method: &view.method,
            path: path.as_bytes(),
            other_paths: &[],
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
            operation_id: operation.as_deref(),
        };
        let sessions = policy
            .message_inspectors
            .iter()
            .map(|i| i.begin(&tx))
            .collect();
        let sensitive = policy
            .api
            .as_ref()
            .and_then(|a| a.operations.get(self.operation?))
            .is_some_and(|op| op.sensitive);
        let skip_signatures = self.op_relaxed
            && policy
                .api
                .as_ref()
                .and_then(|a| a.operations.get(self.operation?))
                .is_some_and(|op| op.skip_signatures);
        Some(MessageInspection {
            skip_signatures,
            loose_path: self.loose_path,
            patch_selection: self.patch_selection.clone(),
            sessions,
            mode: self.mode,
            enforcement: self.enforcement,
            operation,
            path,
            sensitive,
            sig_state: ScanState::new(),
            patch_state: ScanState::new(),
            deadline: None,
            policy: Arc::clone(policy),
        })
    }
}

impl MessageInspection {
    /// The longest message to reassemble; a longer one is refused with
    /// [`Self::too_large`] as soon as it grows past this.
    pub fn max_message_bytes(&self) -> u64 {
        self.policy
            .message_inspectors
            .iter()
            .map(|i| i.max_message_bytes())
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Whether messages of this direction are inspected.
    pub fn inspects(&self, direction: MessageDirection) -> bool {
        self.policy
            .message_inspectors
            .iter()
            .any(|i| i.inspects(direction))
    }

    /// The policy.
    pub fn policy(&self) -> &Arc<CompiledPolicy> {
        &self.policy
    }

    /// The effective mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The enforcement applied.
    pub fn enforcement(&self) -> Enforcement {
        self.enforcement
    }

    /// The operation of the handshake.
    pub fn operation_id(&self) -> Option<&str> {
        self.operation.as_deref()
    }

    /// The normalized path of the handshake.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The verdict for a message longer than [`Self::max_message_bytes`]. When it is not
    /// `Block` (monitor and shadow mode), the message passes without inspection.
    pub fn too_large(&self) -> MessageVerdict {
        self.refusal(
            Reason::BodyOversize,
            Some("message.tooLarge"),
            0,
            Vec::new(),
        )
    }

    /// The failure mode's verdict for a message that could not be judged.
    pub fn failure(&self, reason: Reason, detail: Option<&'static str>) -> MessageVerdict {
        let closed = self.policy.ir.failure_mode == FailureMode::FailClosed;
        let (action, would_be) = match (closed, self.enforcement) {
            (true, Enforcement::Enforced) => (Action::Block, None),
            (true, _) => (Action::Log, Some(Action::Block)),
            (false, _) => (Action::Log, None),
        };
        MessageVerdict {
            action,
            would_be,
            reason,
            score: 0,
            detail,
            findings: Vec::new(),
            enforcement: self.enforcement,
        }
    }

    fn refusal(
        &self,
        reason: Reason,
        detail: Option<&'static str>,
        score: u32,
        findings: Vec<Finding>,
    ) -> MessageVerdict {
        let (action, would_be) = if self.enforcement == Enforcement::Enforced {
            (Action::Block, None)
        } else {
            (Action::Log, Some(Action::Block))
        };
        MessageVerdict {
            action,
            would_be,
            reason,
            score,
            detail,
            findings,
            enforcement: self.enforcement,
        }
    }

    /// Sets when the judgement of the next message has to end.
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
    }

    /// Judges one complete message.
    pub fn message(&mut self, message: &Message<'_>) -> MessageVerdict {
        if message.data.len() as u64 > self.max_message_bytes() {
            return self.too_large();
        }
        let policy = Arc::clone(&self.policy);
        let ms = policy.ir.timeouts.request_cpu_budget_ms;
        let cpu = Duration::from_millis(ms);
        let mut budget = ScanBudget::from_cpu_budget_ms(ms).with_segment(
            Instant::now(),
            thread_cpu_time(),
            cpu,
            DEFAULT_WALL_CEILING.max(cpu),
        );
        if let Some(d) = self.deadline {
            budget = budget.with_deadline(d);
        }
        let mut findings = Findings::new();
        let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
        for s in &mut self.sessions {
            let mut out = Decoded::with_room(super::decoders::MAX_DECODED_BYTES);
            let r = s.on_message(message, &mut out);
            findings.extend(std::mem::take(&mut out.findings).into_vec());
            if let Some(d) = out.denial {
                return self.refusal(
                    d.reason,
                    Some(d.code),
                    findings.score(),
                    findings.into_vec(),
                );
            }
            if let Err(e) = r {
                return match e {
                    InspectError::Parse => self.refusal(
                        Reason::ParseError,
                        Some("message.parse"),
                        findings.score(),
                        findings.into_vec(),
                    ),
                    InspectError::Limit => self.refusal(
                        Reason::LimitExceeded,
                        Some("message.limit"),
                        findings.score(),
                        findings.into_vec(),
                    ),
                    InspectError::BudgetExceeded => {
                        self.failure(Reason::BudgetExceeded, Some("message.budget"))
                    }
                    InspectError::Internal => {
                        self.failure(Reason::InternalError, Some("message.inspector"))
                    }
                };
            }
            fields.extend(out.fields.drain(..).map(|f| (f.name, f.value.to_vec())));
        }
        if budget.check_time().is_err() {
            return self.failure(Reason::BudgetExceeded, Some("message.budget"));
        }
        let pairs: Vec<Pair<'_>> = fields
            .iter()
            .map(|(n, v)| Pair::new(n.as_bytes(), v))
            .collect();
        let scan = RequestFields {
            body_free_text: &pairs,
            ..RequestFields::default()
        };
        let mut failed = false;
        let ctx = ExclusionContext {
            operation_id: self.operation.as_deref().filter(|_| !self.loose_path),
            path: &self.path,
        };
        let live = policy.exclusions.live(&ctx);
        let live = (!live.is_empty()).then_some(&live);
        if !pairs.is_empty() {
            if let Some((set, sel)) = policy.patches.parts() {
                self.patch_state.reset();
                let sel = self.patch_selection.as_ref().unwrap_or(sel);
                let judge = live.map(|live| PatchExclusions {
                    live,
                    patches: &policy.patches,
                });
                let judge = judge.as_ref().map(|j| j as &dyn FieldExclusions);
                let state = &mut self.patch_state;
                let (found, r) = eval_rules(set, sel, &scan, judge, state, &mut budget);
                let (found, blocked) = patch_findings(&policy, found);
                findings.extend(found);
                if blocked {
                    return self.refusal(
                        Reason::VirtualPatch,
                        Some("virtualPatch.block"),
                        findings.score(),
                        findings.into_vec(),
                    );
                }
                failed |= r.is_err();
            }
            if let (Some(set), Some(sel)) =
                (policy.signatures.rule_set(), policy.signatures.selection())
                && !failed
                && !self.skip_signatures
            {
                self.sig_state.reset();
                let judge = live.map(|l| l as &dyn FieldExclusions);
                let state = &mut self.sig_state;
                let (found, r) = eval_rules(set, sel, &scan, judge, state, &mut budget);
                findings.extend(found.into_vec());
                failed |= r.is_err();
            }
        }
        if live.is_some() {
            exclude_findings(&policy, &ctx, &mut findings);
        }
        if self.sensitive {
            for m in findings.iter_mut().filter_map(|f| f.match_meta.as_mut()) {
                m.snippet = None;
            }
        }
        let score = findings.score();
        if score >= policy.ir.signatures.threshold {
            return self.refusal(Reason::SignatureScore, None, score, findings.into_vec());
        }
        if failed {
            let mut v = self.failure(Reason::BudgetExceeded, Some("message.budget"));
            v.score = score;
            v.findings = findings.into_vec();
            return v;
        }
        let (action, reason) = if findings.is_empty() {
            (Action::Allow, Reason::Allowed)
        } else {
            (Action::Log, Reason::SignatureScore)
        };
        MessageVerdict {
            action,
            would_be: None,
            reason,
            score,
            detail: None,
            findings: findings.into_vec(),
            enforcement: self.enforcement,
        }
    }

    /// The longest a message may wait for its turn and its judgement.
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.policy.ir.timeouts.message_timeout_ms.saturating_mul(3) / 4)
    }
}
