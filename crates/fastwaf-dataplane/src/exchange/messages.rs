//! Messages of an upgraded connection: judged on the WAF's runtime under the same evaluation
//! slots as requests, each with an audit event of its own under the request id of the handshake.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use fastwaf_core::names::labels;
use fastwaf_core::{Action, Message, MessageDirection, MessageKind, Reason, Verdict};
use fastwaf_engine::{MessageInspection, MessageVerdict};

use super::{BLOCKING_THRESHOLD, Exchange, Record, TxFacts};
use crate::metrics::{AdapterLabels, KindLabels};
use crate::state::Shared;

/// Audit events one connection may write; its refusal is written in any case.
const MAX_EVENTS: u32 = 100;

/// What to do with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageDecision {
    /// Forward it unchanged.
    Forward,
    /// Do not forward it; close both sides with this WebSocket close code.
    Close {
        /// The close code (RFC 6455 §7.4.1).
        code: u16,
    },
}

struct State {
    shared: Arc<Shared>,
    inspection: MessageInspection,
    record: Record,
    events: u32,
}

/// The messages of one connection, both directions, in the order they arrive.
pub struct MessageStream {
    runtime: tokio::runtime::Handle,
    max_message_bytes: u64,
    to_backend: bool,
    to_client: bool,
    state: Option<Box<State>>,
}

impl Exchange {
    /// Message inspection of the connection this request opens, after it was let through;
    /// `None` when the policy inspects no messages. Called on the WAF's runtime.
    pub fn messages(&self) -> Option<MessageStream> {
        let super::Slot::Idle(tx) = &self.slot else {
            return None;
        };
        let inspection = tx.message_inspection()?;
        let mut record = self.record();
        record.message = true;
        Some(MessageStream {
            runtime: tokio::runtime::Handle::current(),
            max_message_bytes: inspection.max_message_bytes(),
            to_backend: inspection.inspects(MessageDirection::ToBackend),
            to_client: inspection.inspects(MessageDirection::ToClient),
            state: Some(Box::new(State {
                shared: Arc::clone(&self.shared),
                inspection,
                record,
                events: 0,
            })),
        })
    }
}

impl MessageStream {
    /// The longest message to reassemble. When one grows past it, call [`Self::too_large`]
    /// instead of collecting the rest.
    pub fn max_message_bytes(&self) -> u64 {
        self.max_message_bytes
    }

    /// Whether messages of this direction must be passed; frames of the other one may be
    /// forwarded as they come.
    pub fn inspects(&self, direction: MessageDirection) -> bool {
        match direction {
            MessageDirection::ToBackend => self.to_backend,
            MessageDirection::ToClient => self.to_client,
        }
    }

    /// Judges one complete message, unmasked and decompressed. A stream whose earlier call was
    /// dropped before it answered closes the connection.
    pub async fn message(
        &mut self,
        direction: MessageDirection,
        kind: MessageKind,
        data: Bytes,
    ) -> MessageDecision {
        self.call(data.len(), move |i| {
            i.message(&Message {
                direction,
                kind,
                data: &data,
            })
        })
        .await
    }

    /// A message longer than [`Self::max_message_bytes`]. `Forward` (monitor and shadow mode)
    /// means that it passes without inspection.
    pub async fn too_large(&mut self) -> MessageDecision {
        self.call(0, |i| i.too_large()).await
    }

    async fn call<F>(&mut self, len: usize, f: F) -> MessageDecision
    where
        F: FnOnce(&mut MessageInspection) -> MessageVerdict + Send + 'static,
    {
        const LOST: MessageDecision = MessageDecision::Close { code: 1011 };
        let Some(state) = self.state.take() else {
            return LOST;
        };
        match self.runtime.spawn(state.judge(len, f)).await {
            Ok((state, d)) => {
                if d == MessageDecision::Forward {
                    self.state = Some(state);
                }
                d
            }
            Err(_) => LOST,
        }
    }
}

impl State {
    /// Long messages are judged on the blocking pool; all end at the deadline.
    async fn judge<F>(mut self: Box<Self>, len: usize, f: F) -> (Box<Self>, MessageDecision)
    where
        F: FnOnce(&mut MessageInspection) -> MessageVerdict + Send + 'static,
    {
        let started = Instant::now();
        let deadline = started + self.inspection.timeout();
        let slot = self
            .shared
            .limiter
            .acquire(deadline, &self.shared.metrics)
            .await;
        let v = match slot {
            Err(_) => {
                self.shared
                    .metrics
                    .shed
                    .get_or_create(&AdapterLabels {
                        adapter: self.record.adapter.as_str(),
                    })
                    .inc();
                self.inspection.failure(Reason::Overloaded, None)
            }
            Ok(_slot) => {
                self.inspection.set_deadline(deadline);
                let run = move |mut state: Box<Self>| {
                    let r = catch_unwind(AssertUnwindSafe(|| f(&mut state.inspection)));
                    (state, r)
                };
                let (state, r) = if len < BLOCKING_THRESHOLD {
                    run(self)
                } else {
                    tokio::task::spawn_blocking(move || run(self))
                        .await
                        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
                };
                self = state;
                r.unwrap_or_else(|_| {
                    self.shared
                        .metrics
                        .internal_errors
                        .get_or_create(&KindLabels {
                            kind: labels::INTERNAL_PANIC,
                        })
                        .inc();
                    self.inspection.failure(Reason::InternalError, None)
                })
            }
        };
        let decision = if v.action == Action::Block {
            MessageDecision::Close {
                code: v.close_code(),
            }
        } else {
            MessageDecision::Forward
        };
        if v.action != Action::Allow {
            self.record(v, started);
        }
        (self, decision)
    }

    fn record(&mut self, v: MessageVerdict, started: Instant) {
        if self.events >= MAX_EVENTS && v.action != Action::Block {
            return;
        }
        self.events += 1;
        let i = &self.inspection;
        let threshold = i.policy().ir.signatures.threshold;
        let mut verdict = Verdict::log(v.reason, v.score, threshold);
        verdict.action = v.action;
        verdict.would_be = v.would_be;
        let mut record = self.record.clone_for_message();
        record.verdict = Some(verdict);
        record.waf_time = started.elapsed();
        record.emit(
            &self.shared,
            Some(TxFacts {
                trace: None,
                rule_sets: Vec::new(),
                body_names: Vec::new(),
                cookie_names: Vec::new(),
                findings: v.findings,
                operation_id: i.operation_id().map(str::to_owned),
                path: Some(i.path().to_owned()),
                query_names: Vec::new(),
                mode: i.mode(),
                detail: v.detail,
                backtrack_limited: Vec::new(),
                hard: None,
                summary: Some((v.action, v.reason, v.score, v.enforcement)),
                decided_by: None,
            }),
            fastwaf_core::StreamEnd::Completed,
        );
    }
}
