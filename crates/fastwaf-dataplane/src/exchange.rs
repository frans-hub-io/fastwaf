//! One request's lifecycle shared by every adapter: policy selection from the snapshot taken
//! once per request, phase calls with panics caught (FW-R92), per-message deadlines, the
//! failure modes, and on finish the metrics and the audit event (§9.1, §9.2).
//!
//! Every engine call is a synchronous evaluation segment on one thread and runs only while it
//! holds a slot of the process's [`crate::limiter::EvalLimiter`], so at most one segment per
//! available CPU runs at a time and the rest wait in a bounded queue. A full queue or an
//! expired wait gives `overloaded` under the failure mode and counts in `fastwaf_shed_total`.
//! The engine charges each segment the CPU time of its own thread against
//! `timeouts.requestCpuBudget` and bounds the wall time by `evaluation.wallCeilingMillis`;
//! the per-message deadline remains the outer wall-clock bound for large bodies, which run on
//! the blocking pool.

use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::names::labels;
use fastwaf_core::{
    Action, AdapterKind, AuditBinding, AuditBindingKind, AuditDecision, AuditEvent, AuditNote,
    AuditOrigin, AuditPolicy, AuditRequest, BindingKey, BindingResolution, BlockResponse,
    BodyChunk, BodyFlavor, ClientIpSource, DecisionKey, Enforcement, Finding, FindingKind,
    Findings, GatewayKind, HardContext, HeaderList, Mode, PendingOutcome, Phases, Reason,
    RequestHead, RequestId, RouteKind, RuleSetRef, SnapshotRef, Step, StreamEnd, TxMeta, Verdict,
};
use fastwaf_engine::{
    CompiledPolicy, DecisionTrace, MessageInspection, PolicySelection, PolicySource, Transaction,
};
use fastwaf_ir::FailureMode;
use fastwaf_snapshot::EngineSnapshot;
use tokio::task::JoinHandle;

mod messages;
mod response;

pub use messages::{MessageDecision, MessageStream};

use crate::config::NoSnapshotAction;
use crate::limiter::Slot as EvalSlot;
use crate::mapping::Resolved;
use crate::metrics::{
    AdapterGatewayLabels, AdapterLabels, AdapterPhaseLabels, CauseLabels, FailureLabels,
    KindLabels, LimitLabels, ParserLabels, PolicyClassLabels, PolicyLabels, RequestLabels,
    RuleIdLabels, RuleLabels, StreamResultLabels,
};
use crate::state::Shared;

/// Bodies and messages at least this large are evaluated on the blocking pool.
pub(crate) const BLOCKING_THRESHOLD: usize = 64 * 1024;
/// Most `Step::Pending` rounds per phase call.
const MAX_PENDING_ROUNDS: usize = 16;
/// Message budget when no policy is selected (ms).
const DEFAULT_MESSAGE_TIMEOUT_MS: u64 = 200;
/// Longest query-name list and name written to the audit event.
const MAX_QUERY_NAMES: usize = 64;
const MAX_QUERY_NAME_CHARS: usize = 128;

/// The gRPC status ext_proc and ext_authz answer when the gateway decides
/// ([`Exchange::gateway_decides`]): `UNAVAILABLE`, which Envoy handles like an unreachable
/// processor, so the filter's `failure_mode_allow` applies (an ext_authz `CheckResponse` with a
/// non-OK code would be a deny instead). The message names the reason and the request id for the
/// gateway's logs.
pub fn no_snapshot_status(request_id: &RequestId) -> tonic::Status {
    tonic::Status::unavailable(format!(
        "fastwaf_no_snapshot;request_id={}",
        request_id.as_str()
    ))
}

/// What the engine exposes for the audit event, besides [`Phases`].
pub trait Inspect: Phases + Send + 'static {
    /// Findings so far.
    fn findings(&self) -> &Findings;
    /// Matched operation id.
    fn operation_id(&self) -> Option<&str>;
    /// Normalized path without the query.
    fn canonical_path(&self) -> Option<&str>;
    /// Query argument names.
    fn query_names(&self) -> Vec<String>;
    /// Effective mode.
    fn mode(&self) -> Mode;
    /// Stable code of the hard reason or notable condition.
    fn detail(&self) -> Option<&'static str>;
    /// Message inspection of an upgraded connection.
    fn message_inspection(&self) -> Option<MessageInspection> {
        None
    }
    /// Whether the request body is read as a stream of messages; known after the headers.
    fn reads_messages(&self) -> bool {
        false
    }
    /// Ids of rules that hit their backtrack limit (counted as no match), each once.
    fn backtrack_limited_rules(&self) -> Vec<String> {
        Vec::new()
    }
    /// Context of the hard reason for the audit event.
    fn hard(&self) -> Option<HardContext> {
        None
    }
    /// The decision trace (contract §15.12.2).
    fn decision_trace(&self) -> Option<DecisionTrace> {
        None
    }
    /// Rule sets the request ran on.
    fn rule_sets(&self) -> Vec<RuleSetRef> {
        Vec::new()
    }
    /// Body field names (bounded).
    fn body_names(&self) -> Vec<String> {
        Vec::new()
    }
    /// Cookie names (bounded).
    fn cookie_names(&self) -> Vec<String> {
        Vec::new()
    }
    /// Keep plaintext snippets of at most `max_bytes` for payload capture.
    fn set_capture(&mut self, _max_bytes: usize) {}
    /// A flag that ends the evaluation soon after it is set.
    fn set_cancel(&mut self, _cancel: Arc<AtomicBool>) {}
    /// When the next call has to end, and the time from the arrival of its message until then.
    fn set_deadline(&mut self, _deadline: Instant, _window: Duration) {}
    /// Whether the body of the request or the response is compressed.
    fn reads_coded_body(&self) -> bool {
        false
    }
    /// Whether the policy inspects the response of this request.
    fn wants_response(&self) -> bool {
        false
    }
    /// Whether it inspects the response body.
    fn wants_response_body(&self) -> bool {
        false
    }
    /// The response has no body whatever its headers say.
    fn set_response_bodyless(&mut self) {}
    /// Bytes of the request body kept until its next part. A wrapper has to pass it on.
    fn request_held(&self) -> u64 {
        0
    }
    /// The verdict, when a response phase changed the request's.
    fn response_verdict(&self) -> Option<Verdict> {
        None
    }
}

impl Inspect for Transaction {
    fn message_inspection(&self) -> Option<MessageInspection> {
        self.message_inspection()
    }
    fn reads_messages(&self) -> bool {
        self.reads_body_messages()
    }
    fn findings(&self) -> &Findings {
        Transaction::findings(self)
    }
    fn operation_id(&self) -> Option<&str> {
        Transaction::operation_id(self)
    }
    fn canonical_path(&self) -> Option<&str> {
        self.normalized_path().map(|p| p.canonical.as_str())
    }
    fn query_names(&self) -> Vec<String> {
        self.query()
            .iter()
            .take(MAX_QUERY_NAMES)
            .map(|a| {
                String::from_utf8_lossy(&a.name)
                    .chars()
                    .take(MAX_QUERY_NAME_CHARS)
                    .collect()
            })
            .collect()
    }
    fn mode(&self) -> Mode {
        Transaction::mode(self)
    }
    fn detail(&self) -> Option<&'static str> {
        Transaction::detail(self)
    }
    fn backtrack_limited_rules(&self) -> Vec<String> {
        Transaction::backtrack_limited_rules(self)
    }
    fn hard(&self) -> Option<HardContext> {
        self.hard_context()
    }
    fn decision_trace(&self) -> Option<DecisionTrace> {
        Some(Transaction::decision_trace(self))
    }
    fn rule_sets(&self) -> Vec<RuleSetRef> {
        Transaction::rule_sets(self)
    }
    fn body_names(&self) -> Vec<String> {
        Transaction::body_names(
            self,
            crate::detail::MAX_BODY_NAMES,
            crate::detail::MAX_BODY_NAME_BYTES,
        )
    }
    fn cookie_names(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for c in self.cookies() {
            if out.len() >= crate::detail::MAX_COOKIE_NAMES {
                break;
            }
            let n = crate::detail::clean(&c.name, crate::detail::MAX_COOKIE_NAME_BYTES);
            if !out.contains(&n) {
                out.push(n);
            }
        }
        out
    }
    fn set_capture(&mut self, max_bytes: usize) {
        Transaction::set_capture(self, max_bytes);
    }
    fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        Transaction::set_cancel(self, cancel);
    }
    fn set_deadline(&mut self, deadline: Instant, window: Duration) {
        Transaction::set_deadline(self, deadline, window);
    }
    fn reads_coded_body(&self) -> bool {
        Transaction::reads_coded_body(self)
    }
    fn wants_response(&self) -> bool {
        Transaction::wants_response(self)
    }
    fn wants_response_body(&self) -> bool {
        Transaction::wants_response_body(self)
    }
    fn set_response_bodyless(&mut self) {
        Transaction::set_response_bodyless(self);
    }
    fn request_held(&self) -> u64 {
        Transaction::request_held(self)
    }
    fn response_verdict(&self) -> Option<Verdict> {
        self.response_decided()
            .then(|| self.verdict().cloned())
            .flatten()
    }
}

/// Request facts for the audit event (never values beyond the contract's list).
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// Method.
    pub method: String,
    /// Host (≤ 256 bytes).
    pub host: String,
    /// Raw path, normalized for the audit event when the engine did not.
    pub raw_path: Vec<u8>,
    /// Client IP (resolved, contract §7.9).
    pub client_ip: Option<IpAddr>,
    /// Where the client IP came from.
    pub client_ip_source: Option<ClientIpSource>,
    /// Country and network of the client IP, looked up when the exchange begins.
    pub client_geo: fastwaf_core::ClientGeo,
    /// TLS fingerprint of the client.
    pub client_ja4: Option<fastwaf_core::Ja4>,
    /// Private peer with forwarding headers FastWAF did not use ([`crate::client_ip`]).
    pub client_ip_shared_peer: bool,
    /// Media type of `content-type`, without parameters.
    pub content_type: Option<String>,
    /// The gateway's `x-request-id` when it is a printable token (≤ 128 bytes).
    pub gateway_request_id: Option<String>,
    /// Trace id from `traceparent`.
    pub trace_id: Option<String>,
    /// `X-CRS-Test` marker (test mode only).
    pub ftw_marker: Option<String>,
    /// `Accept` (block page flavor).
    pub accept: Option<Vec<u8>>,
    /// Safe request context from the head (contract §15.12.3), taken by
    /// [`Exchange::headers`] for requests that may be recorded.
    pub head: Option<Box<crate::detail::HeadDetail>>,
    /// The `traceparent` context, parsed only while OTLP export is on.
    pub span_parent: Option<fastwaf_observe::SpanParent>,
    /// The listener only observes: a policy that enforces is evaluated in monitor mode.
    pub observe: bool,
    /// The adapter passes a stream of messages part by part whatever the policy says.
    pub message_parts: bool,
}

fn printable_token(v: &[u8], max: usize) -> Option<String> {
    (!v.is_empty()
        && v.len() <= max
        && v.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':')))
    .then(|| String::from_utf8_lossy(v).into_owned())
}

impl Facts {
    /// Collects facts from a request head.
    pub fn from_head(head: &RequestHead<'_>, ftw_markers: bool) -> Self {
        let lossy = |b: &[u8]| AuditRequest::truncate_path(&String::from_utf8_lossy(b));
        let content_type = head.headers.first(b"content-type").map(|v| {
            let media = v.split(|c| *c == b';').next().unwrap_or(&[]);
            let s = String::from_utf8_lossy(media).trim().to_ascii_lowercase();
            s.chars().take(128).collect()
        });
        let trace_id = head.trace_parent.and_then(|t| {
            let parts: Vec<&[u8]> = t.split(|c| *c == b'-').collect();
            match parts.as_slice() {
                [v, id, span, flags]
                    if v.len() == 2
                        && id.len() == 32
                        && span.len() == 16
                        && flags.len() == 2
                        && id
                            .iter()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                        && id.iter().any(|c| *c != b'0') =>
                {
                    Some(String::from_utf8_lossy(id).into_owned())
                }
                _ => None,
            }
        });
        Facts {
            method: lossy(head.method).chars().take(32).collect(),
            host: lossy(head.authority),
            raw_path: head.path_and_query.to_vec(),
            client_ip: head.client_ip,
            client_ip_source: head.client_ip.map(|_| ClientIpSource::Peer),
            client_geo: fastwaf_core::ClientGeo::default(),
            client_ja4: None,
            client_ip_shared_peer: false,
            content_type,
            gateway_request_id: head
                .gateway_request_id
                .and_then(|v| printable_token(v, RequestHead::MAX_GATEWAY_REQUEST_ID_LEN)),
            trace_id,
            ftw_marker: if ftw_markers {
                head.headers
                    .first(fastwaf_core::names::FTW_MARKER_HEADER.as_bytes())
                    .and_then(|v| printable_token(v, 128))
            } else {
                None
            },
            accept: head.headers.first(b"accept").map(<[u8]>::to_vec),
            head: None,
            span_parent: if fastwaf_observe::active() {
                head.trace_parent
                    .and_then(fastwaf_observe::SpanParent::parse)
            } else {
                None
            },
            observe: false,
            message_parts: false,
        }
    }
}

enum Slot {
    Idle(Box<dyn Inspect>),
    Running(JoinHandle<(Box<dyn Inspect>, bool)>),
    Gone,
}

/// The flag that ends the evaluation of a request nobody waits for any more: set at the message
/// deadline and when the request is dropped or finished. The evaluation sees it at its next look
/// at the time and gives its slot back when it has ended.
struct Cancel(Arc<AtomicBool>);

impl Cancel {
    fn set(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Drop for Cancel {
    fn drop(&mut self) {
        self.set();
    }
}

/// One request.
pub struct Exchange {
    shared: Arc<Shared>,
    adapter: AdapterKind,
    gateway: GatewayKind,
    request_id: RequestId,
    snapshot: Option<Arc<EngineSnapshot>>,
    policy: Option<Arc<CompiledPolicy>>,
    binding: AuditBinding,
    slot: Slot,
    cancel: Cancel,
    verdict: Option<Verdict>,
    facts: Facts,
    waf_time: Duration,
    body_bytes: u64,
    response_bytes: u64,
    message_timeout: Duration,
    gateway_decides: bool,
    otel: Option<Box<fastwaf_observe::RequestSpan>>,
    /// The response body leaves decoded or edited: once a part of it is out, the rest cannot
    /// follow as the backend sent it.
    response_rewritten: bool,
}

/// The `fastwaf.franshub.io` binding reference written to the audit event.
pub fn binding_ref(resolved: &Resolved) -> AuditBinding {
    let key = match &resolved.resolution {
        BindingResolution::Bound { key, .. } | BindingResolution::NoPolicy { key } => {
            resolved.named.as_ref().unwrap_or(key)
        }
        BindingResolution::Unmapped { .. } | BindingResolution::Refused { .. } => {
            return AuditBinding {
                kind: AuditBindingKind::Unmapped,
                reference: None,
            };
        }
    };
    match key {
        BindingKey::Route {
            kind,
            namespace,
            name,
            rule,
        } => {
            let k = match kind {
                RouteKind::HttpRoute => "httproute",
                RouteKind::GrpcRoute => "grpcroute",
            };
            AuditBinding {
                kind: AuditBindingKind::Route,
                reference: Some(match rule {
                    Some(r) => format!("{k}/{namespace}/{name}/rule/{r}"),
                    None => format!("{k}/{namespace}/{name}"),
                }),
            }
        }
        BindingKey::Glue { namespace, name } => AuditBinding {
            kind: AuditBindingKind::Glue,
            reference: Some(format!(
                "{}/{namespace}/{name}",
                resolved
                    .glue_kind
                    .as_deref()
                    .unwrap_or("glue")
                    .to_ascii_lowercase()
            )),
        },
    }
}

fn policy_label(policy: Option<&Arc<CompiledPolicy>>) -> String {
    policy
        .and_then(|p| p.ir.origins.first())
        .map_or_else(|| labels::POLICY_UNMAPPED.to_owned(), |o| o.key.to_string())
}

impl Exchange {
    /// Starts a request on `snapshot` (taken once by the adapter) with the engine.
    pub fn begin(
        shared: Arc<Shared>,
        adapter: AdapterKind,
        snapshot: Option<Arc<EngineSnapshot>>,
        resolved: Option<&Resolved>,
        request_id: RequestId,
        mut facts: Facts,
    ) -> Self {
        let gateway = resolved.map_or(GatewayKind::Unknown, |r| r.gateway);
        facts.client_geo = shared.geo.lookup(facts.client_ip);
        let meta = TxMeta {
            request_id: request_id.clone(),
            adapter,
            gateway,
            started: Instant::now(),
        };
        let (policy, slot) = match (&snapshot, resolved) {
            (Some(s), Some(r)) => {
                let selection = s.select(&r.resolution);
                let policy = match &selection {
                    PolicySelection::Policy(p) => Some(Arc::clone(p)),
                    _ => None,
                };
                let mut tx = Transaction::from_selection(selection, meta);
                if let Some(cap) = &shared.payload
                    && let Some(pc) = policy.as_ref().and_then(|p| p.ir.payload_capture.as_ref())
                    && cap.has_key(pc.key_id.as_deref())
                {
                    tx.set_capture(usize::from(pc.max_bytes).min(cap.max_bytes()));
                }
                tx.set_wall_ceiling(shared.limiter.wall_ceiling());
                tx.set_route_kind(r.route_kind);
                tx.set_client_geo(facts.client_geo);
                tx.set_client_ja4(facts.client_ja4);
                tx.set_challenge_keys(Arc::clone(&shared.challenge));
                let scanner: Arc<dyn fastwaf_core::FileScanner> = shared.scanner.clone();
                tx.set_file_scanner(scanner);
                if facts.observe {
                    tx.observe_only();
                }
                if facts.message_parts {
                    tx.pass_messages_in_parts();
                }
                if policy.as_ref().is_some_and(|p| {
                    !p.limiters.is_empty() || !p.guards.is_empty() || !p.limit_keyers.is_empty()
                }) && let Some(key) = binding_ref(r).reference
                {
                    tx.set_route_key(key.into());
                }
                let tx: Box<dyn Inspect> = Box::new(tx);
                (policy, Slot::Idle(tx))
            }
            _ => (None, Slot::Gone),
        };
        Self::assemble(
            shared, adapter, gateway, request_id, snapshot, policy, resolved, slot, facts,
        )
    }

    /// Starts a request with a given transaction (tests).
    #[allow(clippy::too_many_arguments)]
    pub fn with_phases(
        shared: Arc<Shared>,
        adapter: AdapterKind,
        gateway: GatewayKind,
        request_id: RequestId,
        snapshot: Option<Arc<EngineSnapshot>>,
        policy: Option<Arc<CompiledPolicy>>,
        tx: Box<dyn Inspect>,
        facts: Facts,
    ) -> Self {
        Self::assemble(
            shared,
            adapter,
            gateway,
            request_id,
            snapshot,
            policy,
            None,
            Slot::Idle(tx),
            facts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        shared: Arc<Shared>,
        adapter: AdapterKind,
        gateway: GatewayKind,
        request_id: RequestId,
        snapshot: Option<Arc<EngineSnapshot>>,
        policy: Option<Arc<CompiledPolicy>>,
        resolved: Option<&Resolved>,
        mut slot: Slot,
        facts: Facts,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        if let Slot::Idle(tx) = &mut slot {
            tx.set_cancel(Arc::clone(&cancel));
        }
        let ms = policy
            .as_ref()
            .map_or(DEFAULT_MESSAGE_TIMEOUT_MS, |p| {
                p.ir.timeouts.message_timeout_ms
            })
            .max(1);
        let binding = resolved.map_or(
            AuditBinding {
                kind: AuditBindingKind::Unmapped,
                reference: None,
            },
            binding_ref,
        );
        if facts.client_ip_source.is_some() {
            shared.client_ip_stats.record(
                gateway,
                binding.reference.as_deref(),
                facts.client_ip_shared_peer,
            );
            shared.metrics.client_ip(
                gateway,
                facts.client_ip_source.as_ref(),
                facts.client_ip_shared_peer,
            );
        }
        let otel = fastwaf_observe::RequestSpan::start(facts.span_parent.as_ref());
        let mut ex = Exchange {
            shared,
            adapter,
            gateway,
            request_id,
            snapshot,
            policy,
            binding,
            slot,
            cancel: Cancel(cancel),
            verdict: None,
            facts,
            waf_time: Duration::ZERO,
            body_bytes: 0,
            response_bytes: 0,
            message_timeout: Duration::from_millis(ms.saturating_mul(3) / 4),
            gateway_decides: false,
            otel,
            response_rewritten: false,
        };
        if ex.snapshot.is_none() {
            ex.shared
                .metrics
                .internal_errors
                .get_or_create(&KindLabels {
                    kind: labels::INTERNAL_NO_SNAPSHOT,
                })
                .inc();
            let (v, gateway_decides) = ex.no_snapshot_verdict();
            ex.verdict = Some(v);
            ex.gateway_decides = gateway_decides;
        }
        ex
    }

    /// The request id.
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// The selected policy.
    pub fn policy(&self) -> Option<&Arc<CompiledPolicy>> {
        self.policy.as_ref()
    }

    /// The gateway kind.
    pub fn gateway(&self) -> GatewayKind {
        self.gateway
    }

    /// The verdict, once decided.
    pub fn verdict(&self) -> Option<&Verdict> {
        self.verdict.as_ref()
    }

    /// True when the request is left to the gateway's own fail mode (no snapshot,
    /// `noSnapshotAction: gateway`): ext_proc and ext_authz then fail the call with
    /// [`no_snapshot_status`] instead of answering a verdict; forward-auth answers the 503 of
    /// [`Self::verdict`], which the gateway interprets.
    pub fn gateway_decides(&self) -> bool {
        self.gateway_decides
    }

    /// Deadline for answering a message that arrived at `at` (75 % of the message timeout).
    pub fn message_deadline(&self, at: Instant) -> Instant {
        at + self.message_timeout
    }

    /// Whether the selected policy needs the request body.
    pub fn needs_body(&self) -> bool {
        self.policy.as_ref().is_none_or(|p| p.needs.request_body)
    }

    /// Whether the request body is read as a stream of messages, each decided on its own. Known
    /// after [`Self::headers`]; the gateway can then pass every part on after its decision.
    pub fn reads_messages(&self) -> bool {
        matches!(&self.slot, Slot::Idle(tx) if tx.reads_messages())
    }

    fn enforced(&self) -> bool {
        self.policy
            .as_ref()
            .is_none_or(|p| !p.ir.shadow && p.ir.mode != Mode::Monitor)
    }

    fn flavor(&self) -> BodyFlavor {
        BodyFlavor::from_accept(self.facts.accept.as_deref())
    }

    fn closed_verdict(&self, reason: Reason) -> Verdict {
        BlockResponse::fail_closed(reason, &self.request_id, self.flavor())
            .and_then(|r| Verdict::fail_closed(reason, r))
            .unwrap_or_else(|_| Verdict::suppressed_block(reason, 0, 0))
    }

    /// The verdict of an internal failure under the policy's failure mode.
    pub fn failure_verdict(&self, reason: Reason) -> Verdict {
        let mode = self
            .policy
            .as_ref()
            .map_or(FailureMode::FailClosed, |p| p.ir.failure_mode);
        match mode {
            FailureMode::FailOpen => Verdict::log(reason, 0, 0),
            FailureMode::FailClosed if !self.enforced() => Verdict::suppressed_block(reason, 0, 0),
            FailureMode::FailClosed => self.closed_verdict(reason),
        }
    }

    /// The verdict without a snapshot, and whether the gateway decides. Under `gateway` the
    /// gRPC adapters record `log` (FastWAF itself neither allows nor blocks; the gateway's fail
    /// mode does) and forward-auth answers 503, which Traefik passes on and Envoy's HTTP
    /// ext_authz treats as a server error. The embedded WAF has no gateway to defer to and
    /// refuses the request.
    fn no_snapshot_verdict(&self) -> (Verdict, bool) {
        match self.shared.cfg.snapshot.no_snapshot_action {
            NoSnapshotAction::Gateway => match self.adapter {
                AdapterKind::ForwardAuth => (self.closed_verdict(Reason::NoSnapshot), true),
                AdapterKind::ExtProc | AdapterKind::ExtAuthz => {
                    (Verdict::log(Reason::NoSnapshot, 0, 0), true)
                }
                AdapterKind::Embedded => (self.closed_verdict(Reason::NoSnapshot), false),
            },
            NoSnapshotAction::FailClosed => (self.closed_verdict(Reason::NoSnapshot), false),
            NoSnapshotAction::Allow => (Verdict::log(Reason::NoSnapshot, 0, 0), false),
        }
    }

    fn decided(&mut self, step: Step) -> Step {
        if let Step::Done(v) = &step {
            self.verdict = Some(v.clone());
            if v.reason == Reason::Overloaded {
                self.count_late(v.reason);
            }
        }
        step
    }

    /// Counts an evaluation that the message deadline ended.
    fn count_late(&self, reason: Reason) {
        let metrics = &self.shared.metrics;
        if reason == Reason::Overloaded {
            metrics
                .shed
                .get_or_create(&AdapterLabels {
                    adapter: self.adapter.as_str(),
                })
                .inc();
            metrics
                .eval_rejected
                .get_or_create(&CauseLabels {
                    cause: labels::EVAL_DEADLINE,
                })
                .inc();
        } else {
            metrics
                .internal_errors
                .get_or_create(&KindLabels {
                    kind: labels::INTERNAL_BUDGET,
                })
                .inc();
        }
    }

    /// How long to wait for an evaluation that has to end at `deadline`: the engine looks at the
    /// clock itself and then knows the reason, so this is for one that does not get to it.
    fn patience(&self, deadline: Instant) -> tokio::time::Instant {
        tokio::time::Instant::from_std(deadline + self.message_timeout / 15)
    }

    /// Whether the next part of a body of `bytes` so far may be more work than a thread of the
    /// runtime should do: it is long, compressed, or the last of a long body.
    fn heavy(&self, len: usize, last: bool, bytes: u64) -> bool {
        len >= BLOCKING_THRESHOLD
            || (last && bytes >= BLOCKING_THRESHOLD as u64)
            || matches!(&self.slot, Slot::Idle(tx) if tx.reads_coded_body())
    }

    fn panicked(&mut self) -> Step {
        self.shared
            .metrics
            .internal_errors
            .get_or_create(&KindLabels {
                kind: labels::INTERNAL_PANIC,
            })
            .inc();
        self.slot = Slot::Gone;
        let v = self.failure_verdict(Reason::InternalError);
        self.verdict = Some(v.clone());
        Step::Done(v)
    }

    fn phase_time(&mut self, phase: &'static str, started: Instant) {
        let d = started.elapsed();
        self.waf_time += d;
        self.shared
            .metrics
            .phase_duration
            .get_or_create(&AdapterPhaseLabels {
                adapter: self.adapter.as_str(),
                phase,
            })
            .observe(d.as_secs_f64());
    }

    fn run_sync<F>(&mut self, phase: &'static str, f: F) -> Step
    where
        F: FnOnce(&mut dyn Inspect) -> Step,
    {
        if let Some(v) = &self.verdict {
            return Step::Done(v.clone());
        }
        let Slot::Idle(tx) = &mut self.slot else {
            return Step::Continue;
        };
        let started = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(|| f(tx.as_mut())));
        self.phase_time(phase, started);
        match r {
            Ok(step) => self.decided(step),
            Err(_) => self.panicked(),
        }
    }

    /// Waits for an evaluation slot until the queue timeout or `deadline`; without one the
    /// request is decided `overloaded` under the failure mode and `None` is returned.
    async fn admit(&mut self, deadline: Instant) -> Option<EvalSlot> {
        match self
            .shared
            .limiter
            .acquire(deadline, &self.shared.metrics)
            .await
        {
            Ok(slot) => Some(slot),
            Err(_) => {
                self.shared
                    .metrics
                    .shed
                    .get_or_create(&AdapterLabels {
                        adapter: self.adapter.as_str(),
                    })
                    .inc();
                let v = self.failure_verdict(Reason::Overloaded);
                self.verdict = Some(v);
                None
            }
        }
    }

    fn decided_step(&self) -> Step {
        self.verdict.clone().map_or(Step::Continue, Step::Done)
    }

    /// [`Self::run_sync`] while holding an evaluation slot.
    async fn run_gated<F>(&mut self, phase: &'static str, deadline: Instant, f: F) -> Step
    where
        F: FnOnce(&mut dyn Inspect) -> Step,
    {
        if let Some(v) = &self.verdict {
            return Step::Done(v.clone());
        }
        if !matches!(self.slot, Slot::Idle(_)) {
            return Step::Continue;
        }
        let window = deadline.saturating_duration_since(Instant::now());
        let Some(_slot) = self.admit(deadline).await else {
            return self.decided_step();
        };
        self.run_sync(phase, |tx| {
            tx.set_deadline(deadline, window);
            f(tx)
        })
    }

    /// Request headers; `deadline` bounds the wait for an evaluation slot and the evaluation.
    /// The safe request context of the head is kept unless the request was decided here as an
    /// allow that will not be recorded.
    pub async fn headers(&mut self, head: &RequestHead<'_>, deadline: Instant) -> Step {
        let step = self
            .run_gated(labels::PHASE_REQUEST_HEADERS, deadline, |tx| {
                tx.on_request_headers(head)
            })
            .await;
        let keep = match &step {
            Step::Done(v) => v.action != Action::Allow || self.allow_recorded(),
            _ => true,
        };
        if keep && self.facts.head.is_none() {
            self.facts.head = Some(Box::new(crate::detail::HeadDetail::capture(head)));
        }
        step
    }

    /// Whether an allow of this request would be recorded (test mode or allow sampling).
    fn allow_recorded(&self) -> bool {
        let test_mode = self.shared.cfg.test_mode.enabled
            || self
                .snapshot
                .as_ref()
                .is_some_and(|s| s.settings.test_mode.enabled);
        let permille = self
            .policy
            .as_ref()
            .map(|p| p.ir.audit.allow_sample_permille)
            .or_else(|| {
                self.snapshot
                    .as_ref()
                    .map(|s| s.settings.allow_sample_permille)
            })
            .unwrap_or(0);
        test_mode || sampled(&self.request_id, permille)
    }

    /// Request trailers; `deadline` bounds the wait for an evaluation slot and the evaluation.
    pub async fn trailers(&mut self, trailers: &HeaderList, deadline: Instant) -> Step {
        let step = if self.heavy(0, !self.reads_messages(), self.body_bytes) {
            let trailers = trailers.clone();
            self.run_pooled(labels::PHASE_REQUEST_BODY, deadline, move |tx| {
                tx.on_request_trailers(&trailers)
            })
            .await
        } else {
            self.run_gated(labels::PHASE_REQUEST_BODY, deadline, |tx| {
                tx.on_request_trailers(trailers)
            })
            .await
        };
        self.settle(step, deadline).await
    }

    /// Resolves `Step::Pending` by awaiting the work (bounded by its own deadline and the
    /// message deadline) and resuming.
    pub async fn settle(&mut self, mut step: Step, mut deadline: Instant) -> Step {
        let mut rounds = 0;
        while let Step::Pending(p) = step {
            rounds += 1;
            if rounds > MAX_PENDING_ROUNDS {
                let v = self.failure_verdict(Reason::BudgetExceeded);
                self.verdict = Some(v.clone());
                return Step::Done(v);
            }
            let until = if p.extends {
                p.deadline
            } else {
                p.deadline.min(deadline)
            };
            let until = tokio::time::Instant::from_std(until);
            let outcome = tokio::time::timeout_at(until, p.work)
                .await
                .unwrap_or(PendingOutcome::DeadlineExceeded);
            if p.extends {
                deadline = deadline.max(Instant::now() + self.message_timeout);
            }
            let phase = labels::PHASE_REQUEST_HEADERS;
            step = if self.heavy(0, true, self.body_bytes) {
                self.run_pooled(phase, deadline, |tx| tx.resume(outcome))
                    .await
            } else {
                self.run_gated(phase, deadline, |tx| tx.resume(outcome))
                    .await
            };
        }
        step
    }

    /// A request body chunk, evaluated while holding an evaluation slot (waiting for one at
    /// most until the queue timeout or `deadline`). The engine ends the evaluation at the
    /// deadline. Chunks that can be a lot of work run on the blocking pool.
    pub async fn body(
        &mut self,
        data: impl AsRef<[u8]> + Send + 'static,
        end_of_stream: bool,
        last_delivery: bool,
        deadline: Instant,
    ) -> Step {
        let len = data.as_ref().len();
        self.body_bytes = self.body_bytes.saturating_add(len as u64);
        let last = (end_of_stream || last_delivery) && !self.reads_messages();
        let call = move |tx: &mut dyn Inspect| {
            tx.on_request_body(BodyChunk {
                data: data.as_ref(),
                end_of_stream,
                last_delivery,
            })
        };
        let phase = labels::PHASE_REQUEST_BODY;
        let step = if self.heavy(len, last, self.body_bytes) {
            self.run_pooled(phase, deadline, call).await
        } else {
            self.run_gated(phase, deadline, call).await
        };
        self.settle(step, deadline).await
    }

    /// [`Self::run_gated`] on the blocking pool. An evaluation that has not ended soon after the
    /// deadline is told to end, and the request gets the failure mode with
    /// [`Self::deadline_reason`]. It keeps its slot until it has ended, so that late
    /// evaluations never add to the CPU and memory the slots allow.
    async fn run_pooled<F>(&mut self, phase: &'static str, deadline: Instant, f: F) -> Step
    where
        F: FnOnce(&mut dyn Inspect) -> Step + Send + 'static,
    {
        if let Some(v) = &self.verdict {
            return Step::Done(v.clone());
        }
        if !matches!(self.slot, Slot::Idle(_)) {
            return Step::Continue;
        }
        let window = deadline.saturating_duration_since(Instant::now());
        let Some(eval_slot) = self.admit(deadline).await else {
            return self.decided_step();
        };
        let Slot::Idle(mut tx) = std::mem::replace(&mut self.slot, Slot::Gone) else {
            return Step::Continue;
        };
        let started = Instant::now();
        let busy = self.shared.metrics.busy_blocking.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _eval_slot = eval_slot;
            let running = Instant::now();
            tx.set_deadline(deadline, window);
            let r = catch_unwind(AssertUnwindSafe(|| f(tx.as_mut())));
            busy.inc_by(running.elapsed().as_secs_f64());
            match r {
                Ok(step) => {
                    let ok = !matches!(step, Step::Pending(_));
                    (tx, ok, Some(step))
                }
                Err(_) => (tx, false, None),
            }
        });
        let mut handle = handle;
        match tokio::time::timeout_at(self.patience(deadline), &mut handle).await {
            Ok(Ok((tx, _, Some(step)))) => {
                self.slot = Slot::Idle(tx);
                self.phase_time(phase, started);
                self.decided(step)
            }
            Ok(Ok((_, _, None))) | Ok(Err(_)) => {
                self.phase_time(phase, started);
                self.panicked()
            }
            Err(_) => {
                self.cancel.set();
                self.phase_time(phase, started);
                let reason = self.deadline_reason(window);
                self.count_late(reason);
                let mapped = tokio::spawn(async move {
                    match handle.await {
                        Ok((tx, ok, _)) => (tx, ok),
                        Err(e) => std::panic::resume_unwind(e.into_panic()),
                    }
                });
                self.slot = Slot::Running(mapped);
                let v = self.failure_verdict(reason);
                self.verdict = Some(v.clone());
                Step::Done(v)
            }
        }
    }

    /// The reason when an admitted evaluation still runs after the message deadline; `window` is
    /// the time from the message's arrival at the evaluation to its deadline.
    ///
    /// The engine ends an evaluation itself at the policy's CPU budget and at the deadline, so
    /// one that is still running did not get the CPU for it: `overloaded`, counted as shed. The
    /// deadline is wall time and also covers the wait for a slot, the start on the blocking pool
    /// and the pod's CPU quota. Only a window shorter than the CPU budget (a message timeout
    /// too short for the budget) makes it `budget_exceeded`.
    fn deadline_reason(&self, window: Duration) -> Reason {
        let budget = self.policy.as_ref().map_or(Duration::ZERO, |p| {
            Duration::from_millis(p.ir.timeouts.request_cpu_budget_ms)
        });
        if window >= budget {
            Reason::Overloaded
        } else {
            Reason::BudgetExceeded
        }
    }

    /// What the metrics and the audit event need besides the transaction.
    fn record(&self) -> Record {
        let settings = self.snapshot.as_ref().map(|s| &s.settings);
        Record {
            adapter: self.adapter,
            gateway: self.gateway,
            request_id: self.request_id.clone(),
            snapshot_ref: self.snapshot.as_ref().map(|s| SnapshotRef {
                epoch: s.manifest.epoch,
                sequence: s.manifest.sequence,
            }),
            allow_sample_permille: self
                .policy
                .as_ref()
                .map(|p| p.ir.audit.allow_sample_permille)
                .or_else(|| settings.map(|s| s.allow_sample_permille))
                .unwrap_or(0),
            test_mode: settings.is_some_and(|s| s.test_mode.enabled),
            policy: self.policy.clone(),
            binding: self.binding.clone(),
            verdict: self.verdict.clone(),
            facts: self.facts.clone(),
            waf_time: self.waf_time,
            body_bytes: self.body_bytes,
            gateway_decides: self.gateway_decides,
            otel: None,
            message: false,
        }
    }

    /// Ends the request: finishes the transaction exactly once (in the background when it is
    /// still running), then records metrics and the audit event.
    pub fn finish(mut self, end: StreamEnd) {
        let otel = self.otel.take();
        let mut rec = self.record();
        rec.otel = otel;
        let Exchange { shared, slot, .. } = self;
        match slot {
            Slot::Idle(tx) => finish_tx(&shared, rec, tx, end),
            Slot::Gone => rec.emit(&shared, None, end),
            Slot::Running(handle) => {
                tokio::spawn(async move {
                    match handle.await {
                        Ok((tx, _)) => finish_tx(&shared, rec, tx, StreamEnd::Timeout),
                        Err(_) => rec.emit(&shared, None, StreamEnd::Timeout),
                    }
                });
            }
        }
    }
}

struct TxFacts {
    trace: Option<DecisionTrace>,
    rule_sets: Vec<RuleSetRef>,
    body_names: Vec<String>,
    cookie_names: Vec<String>,
    findings: Vec<Finding>,
    operation_id: Option<String>,
    path: Option<String>,
    query_names: Vec<String>,
    mode: Mode,
    detail: Option<&'static str>,
    backtrack_limited: Vec<String>,
    hard: Option<HardContext>,
    summary: Option<(Action, Reason, u32, Enforcement)>,
    decided_by: Option<&'static str>,
}

fn finish_tx(shared: &Arc<Shared>, rec: Record, tx: Box<dyn Inspect>, end: StreamEnd) {
    let want_detail = rec
        .verdict
        .as_ref()
        .is_none_or(|v| v.action != Action::Allow)
        || !tx.findings().is_empty()
        || rec.test_mode
        || shared.cfg.test_mode.enabled
        || sampled(&rec.request_id, rec.allow_sample_permille);
    let span_records = rec.otel.as_ref().is_some_and(|s| s.is_recording());
    let r = catch_unwind(AssertUnwindSafe(move || {
        let mut facts = TxFacts {
            trace: None,
            rule_sets: Vec::new(),
            body_names: Vec::new(),
            cookie_names: Vec::new(),
            findings: tx.findings().iter().cloned().collect(),
            operation_id: tx.operation_id().map(str::to_owned),
            path: tx.canonical_path().map(str::to_owned),
            query_names: tx.query_names(),
            mode: tx.mode(),
            detail: tx.detail(),
            backtrack_limited: tx.backtrack_limited_rules(),
            hard: tx.hard(),
            summary: None,
            decided_by: None,
        };
        if want_detail {
            facts.trace = tx.decision_trace();
            facts.rule_sets = tx.rule_sets();
            facts.body_names = tx.body_names();
            facts.cookie_names = tx.cookie_names();
            facts.decided_by = facts.trace.as_ref().and_then(|t| t.decided_by);
        } else if span_records {
            facts.decided_by = tx.decision_trace().and_then(|t| t.decided_by);
        }
        let s = tx.finish(end);
        facts.summary = Some((s.action, s.reason, s.score, s.enforcement));
        facts
    }));
    match r {
        Ok(facts) => rec.emit(shared, Some(facts), end),
        Err(_) => {
            shared
                .metrics
                .internal_errors
                .get_or_create(&KindLabels {
                    kind: labels::INTERNAL_PANIC,
                })
                .inc();
            rec.emit(shared, None, end);
        }
    }
}

struct Record {
    adapter: AdapterKind,
    gateway: GatewayKind,
    request_id: RequestId,
    snapshot_ref: Option<SnapshotRef>,
    allow_sample_permille: u16,
    test_mode: bool,
    policy: Option<Arc<CompiledPolicy>>,
    binding: AuditBinding,
    verdict: Option<Verdict>,
    facts: Facts,
    waf_time: Duration,
    body_bytes: u64,
    gateway_decides: bool,
    otel: Option<Box<fastwaf_observe::RequestSpan>>,
    /// About a message of an upgraded connection, not a request: it does not count as one.
    message: bool,
}

fn end_label(end: StreamEnd) -> &'static str {
    match end {
        StreamEnd::Completed => "completed",
        StreamEnd::ClientAborted => "client_aborted",
        StreamEnd::GatewayError => "gateway_error",
        StreamEnd::Timeout => "timeout",
    }
}

/// Allow-event sampling: a keyed hash of the request id with a per-process random key, so a
/// client that chooses its request id cannot choose whether its request is sampled.
fn sampled(id: &RequestId, permille: u16) -> bool {
    use std::hash::BuildHasher;
    static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    if permille == 0 {
        return false;
    }
    let h = KEY
        .get_or_init(std::hash::RandomState::new)
        .hash_one(id.as_str());
    h % 1000 < u64::from(permille)
}

impl Record {
    fn clone_for_message(&self) -> Self {
        Record {
            request_id: self.request_id.clone(),
            snapshot_ref: self.snapshot_ref,
            policy: self.policy.clone(),
            binding: self.binding.clone(),
            verdict: None,
            facts: self.facts.clone(),
            otel: None,
            body_bytes: 0,
            message: true,
            ..*self
        }
    }

    /// The metrics that count requests.
    fn count_request(
        &self,
        metrics: &crate::metrics::Metrics,
        labels: &RequestLabels,
        end: StreamEnd,
        score: u32,
    ) {
        metrics.requests.get_or_create(labels).inc();
        metrics
            .request_duration
            .get_or_create(&AdapterGatewayLabels {
                adapter: self.adapter.as_str(),
                gateway: self.gateway.as_str(),
            })
            .observe(self.waf_time.as_secs_f64());
        metrics
            .streams_total
            .get_or_create(&StreamResultLabels {
                adapter: self.adapter.as_str(),
                result: end_label(end),
            })
            .inc();
        if self.body_bytes > 0 {
            metrics
                .body_bytes
                .get_or_create(&AdapterLabels {
                    adapter: self.adapter.as_str(),
                })
                .inc_by(self.body_bytes);
        }
        if self.policy.is_some() {
            metrics
                .anomaly_score
                .get_or_create(&PolicyLabels {
                    policy: labels.policy.clone(),
                })
                .observe(f64::from(score));
        }
    }

    fn live_event(
        &self,
        tx: Option<&TxFacts>,
        policy_label: &str,
        (action, would_be, status, reason, score): (
            Action,
            Option<Action>,
            Option<u16>,
            Reason,
            u32,
        ),
    ) -> crate::live::LiveEvent {
        let path = match tx.and_then(|t| t.path.as_deref()) {
            Some(p) => AuditRequest::truncate_path(p),
            None => {
                let (raw, _) = fastwaf_engine::normalize::split_path_query(&self.facts.raw_path);
                AuditRequest::truncate_path(
                    &fastwaf_engine::normalize::normalize_path(raw).canonical,
                )
            }
        };
        crate::live::LiveEvent {
            request_id: Some(self.request_id.clone()),
            gateway: self.gateway.as_str(),
            binding: self.binding.reference.clone(),
            policy: self.policy.is_some().then(|| policy_label.to_owned()),
            client_ip: self.facts.client_ip,
            country: self.facts.client_geo.country,
            asn: self.facts.client_geo.asn,
            ja4: self.facts.client_ja4,
            method: self.facts.method.clone(),
            host: self.facts.host.clone(),
            path,
            action: action.as_str(),
            would_be: would_be.map(Action::as_str),
            status,
            reason: reason.as_str().into(),
            score,
            rules: crate::live::rule_ids(
                tx.iter()
                    .flat_map(|t| &t.findings)
                    .filter(|f| f.counted)
                    .filter_map(|f| f.rule.as_deref()),
            ),
            waf_micros: u64::try_from(self.waf_time.as_micros()).unwrap_or(u64::MAX),
            ..crate::live::LiveEvent::now(if self.message { "message" } else { "request" })
        }
    }

    fn emit(mut self, shared: &Shared, tx: Option<TxFacts>, end: StreamEnd) {
        let mut otel = self.otel.take();
        let metrics = &shared.metrics;
        let policy_label = policy_label(self.policy.as_ref());
        let (action, would_be, status, reason, score, threshold) = match &self.verdict {
            Some(v) => (
                v.action,
                v.would_be,
                (v.action == Action::Block).then_some(v.status),
                v.reason,
                v.score,
                v.threshold,
            ),
            None => match tx.as_ref().and_then(|t| t.summary) {
                Some((a, r, s, _)) => (
                    a,
                    None,
                    None,
                    r,
                    s,
                    self.policy
                        .as_ref()
                        .map_or(0, |p| p.ir.signatures.threshold),
                ),
                None => (Action::Allow, None, None, Reason::Allowed, 0, 0),
            },
        };
        let enforcement = tx
            .as_ref()
            .and_then(|t| t.summary.map(|s| s.3))
            .unwrap_or_else(|| match &self.policy {
                Some(p) if p.ir.shadow => Enforcement::Shadow,
                Some(p) if p.ir.mode == Mode::Monitor => Enforcement::Monitor,
                Some(_) if self.facts.observe => Enforcement::Monitor,
                _ => Enforcement::Enforced,
            });
        let request_labels = RequestLabels {
            adapter: self.adapter.as_str(),
            gateway: self.gateway.as_str(),
            policy: policy_label.clone(),
            action: action.as_str(),
            reason: reason.as_str(),
            enforcement: enforcement.as_str(),
        };
        if !self.message {
            self.count_request(metrics, &request_labels, end, score);
        }
        if reason.is_failure_mode() {
            let mode = match self.policy.as_ref().map(|p| p.ir.failure_mode) {
                _ if self.gateway_decides => labels::FAILURE_MODE_GATEWAY,
                Some(FailureMode::FailOpen) => "failOpen",
                _ => "failClosed",
            };
            metrics
                .failure_mode_applied
                .get_or_create(&FailureLabels {
                    policy: policy_label.clone(),
                    failure_mode: mode,
                    reason: reason.as_str(),
                })
                .inc();
        }
        let detail = tx.as_ref().and_then(|t| t.detail);
        let not_delivered = detail == Some(fastwaf_engine::BODY_NOT_DELIVERED);
        if not_delivered {
            metrics
                .body_not_delivered
                .get_or_create(&AdapterLabels {
                    adapter: self.adapter.as_str(),
                })
                .inc();
        }
        if let Some(code) = detail {
            match reason {
                Reason::LimitExceeded | Reason::BodyOversize | Reason::HeaderLimit => {
                    metrics
                        .limit_exceeded
                        .get_or_create(&LimitLabels { limit: code })
                        .inc();
                }
                Reason::ParseError => {
                    let prefix = code.split('.').next().unwrap_or("");
                    let parser = labels::PARSERS
                        .iter()
                        .copied()
                        .find(|p| *p == prefix)
                        .unwrap_or("other");
                    metrics
                        .parse_errors
                        .get_or_create(&ParserLabels {
                            parser,
                            reason: code,
                        })
                        .inc();
                }
                _ => {}
            }
        }
        let hard = tx.as_ref().and_then(|t| t.hard.clone());
        if let Some(HardContext::RateLimit(c)) = &hard {
            metrics
                .rate_limits
                .limited(&policy_label, &c.name, self.binding.reference.as_deref());
        }
        let limited: Vec<String> = tx
            .as_ref()
            .map(|t| t.backtrack_limited.clone())
            .unwrap_or_default();
        for rule in &limited {
            metrics
                .rule_backtrack_limit
                .get_or_create(&RuleIdLabels { rule: rule.clone() })
                .inc();
        }
        let empty = Vec::new();
        let findings = tx.as_ref().map_or(&empty, |t| &t.findings);
        for f in findings {
            if f.excluded_by.is_some() {
                metrics
                    .exclusion_hits
                    .get_or_create(&PolicyLabels {
                        policy: policy_label.clone(),
                    })
                    .inc();
            }
            match f.kind {
                FindingKind::Signature | FindingKind::Detector => {
                    if let Some(rule) = &f.rule {
                        metrics
                            .rule_hits
                            .get_or_create(&RuleLabels {
                                rule: rule.clone(),
                                family: f.family.clone().unwrap_or_default(),
                                counted: if f.counted { "true" } else { "false" },
                            })
                            .inc();
                    }
                }
                FindingKind::Openapi => {
                    if let Some(class) = f.class {
                        metrics
                            .openapi_violations
                            .get_or_create(&PolicyClassLabels {
                                policy: policy_label.clone(),
                                class: class.as_str(),
                            })
                            .inc();
                    }
                }
                FindingKind::Normalization => {}
            }
        }
        if let Some(span) = otel.as_mut() {
            span.record(|| {
                let mut rule_ids: Vec<&str> = Vec::new();
                if action == Action::Block {
                    for f in findings.iter().filter(|f| f.counted) {
                        if let Some(r) = f.rule.as_deref()
                            && !rule_ids.contains(&r)
                        {
                            rule_ids.push(r);
                        }
                    }
                }
                let route = tx
                    .as_ref()
                    .and_then(|t| t.operation_id.as_deref())
                    .and_then(|id| {
                        self.policy
                            .as_ref()
                            .and_then(|p| p.api.as_ref())
                            .and_then(|api| api.operations.iter().find(|o| o.id == id))
                            .map(|o| o.template.as_str())
                    });
                fastwaf_observe::RequestAttributes {
                    request_id: self.request_id.as_str(),
                    adapter: self.adapter.as_str(),
                    gateway: self.gateway.as_str(),
                    method: &self.facts.method,
                    host: &self.facts.host,
                    route,
                    binding: self.binding.reference.as_deref(),
                    policy: self.policy.is_some().then_some(policy_label.as_str()),
                    action: action.as_str(),
                    reason: reason.as_str(),
                    enforcement: enforcement.as_str(),
                    score,
                    status,
                    decided_by: tx.as_ref().and_then(|t| t.decided_by),
                    rule_ids,
                    body_bytes: self.body_bytes,
                    waf_time_us: u64::try_from(self.waf_time.as_micros()).unwrap_or(u64::MAX),
                    stream_end: end_label(end),
                    failure: reason.is_failure_mode(),
                }
            });
        }

        let test_mode = self.test_mode || shared.cfg.test_mode.enabled;
        let audited = action != Action::Allow
            || test_mode
            || sampled(&self.request_id, self.allow_sample_permille);
        if shared.audit.has_exporters() && !self.message {
            shared.audit.observe(&DecisionKey {
                binding: &self.binding,
                policy: if self.policy.is_some() {
                    &policy_label
                } else {
                    ""
                },
                operation_id: tx.as_ref().and_then(|t| t.operation_id.as_deref()),
                action,
                enforcement,
                reason,
                findings,
                waf_time: self.waf_time,
                audited,
            });
        }
        if shared.live.active() {
            shared.live.send(self.live_event(
                tx.as_ref(),
                &policy_label,
                (action, would_be, status, reason, score),
            ));
        }
        if !audited {
            return;
        }
        let _log_context =
            fastwaf_observe::enter_log_context(otel.as_deref(), self.facts.span_parent.as_ref());
        let mut tx = tx;
        let mut findings = tx
            .as_mut()
            .map(|t| std::mem::take(&mut t.findings))
            .unwrap_or_default();
        crate::detail::limit_match_metadata(&mut findings);
        let at = std::time::SystemTime::now();
        let at_unix_ms = at
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let opted = self
            .policy
            .as_ref()
            .filter(|p| p.ir.payload_capture.is_some());
        let (payload, capture_results) = match (&shared.payload, opted) {
            (Some(cap), Some(p)) => {
                let digest = p.digest.to_string();
                match crate::payload::PolicyCapture::of(p, &digest) {
                    Some(opts) => {
                        let (pc, r) = cap.capture(
                            &mut findings,
                            action == Action::Allow,
                            &self.request_id,
                            at_unix_ms,
                            self.facts.client_ip,
                            &opts,
                        );
                        (Some(pc), r)
                    }
                    None => (None, Vec::new()),
                }
            }
            _ => {
                for m in findings.iter_mut().filter_map(|f| f.match_meta.as_mut()) {
                    m.snippet = None;
                }
                (None, Vec::new())
            }
        };
        for r in capture_results {
            metrics.payload_capture(r.as_str());
        }
        let head = self.facts.head.as_deref();
        let path = tx.as_ref().and_then(|t| t.path.clone()).unwrap_or_else(|| {
            let (raw, _) = fastwaf_engine::normalize::split_path_query(&self.facts.raw_path);
            fastwaf_engine::normalize::normalize_path(raw).canonical
        });
        let operation_id = tx.as_ref().and_then(|t| t.operation_id.clone());
        let route = operation_id.as_ref().and_then(|id| {
            self.policy
                .as_ref()
                .and_then(|p| p.api.as_ref())
                .and_then(|api| api.operations.iter().find(|o| o.id == *id))
                .map(|o| o.template.clone())
        });
        let event = AuditEvent {
            schema: fastwaf_core::names::AUDIT_SCHEMA,
            event: fastwaf_core::names::audit::DECISION,
            request_id: self.request_id.clone(),
            gateway_request_id: self.facts.gateway_request_id.clone(),
            trace_id: self.facts.trace_id.clone(),
            adapter: self.adapter,
            gateway: self.gateway,
            binding: self.binding.clone(),
            policy: match (&self.policy, self.snapshot_ref) {
                (Some(p), Some(snapshot)) => Some(AuditPolicy {
                    name: policy_label.clone(),
                    digest: p.digest,
                    origins: p
                        .ir
                        .origins
                        .iter()
                        .map(|o| AuditOrigin {
                            name: o.key.to_string(),
                            generation: o.generation,
                        })
                        .collect(),
                    snapshot,
                }),
                _ => None,
            },
            request: AuditRequest {
                method: self.facts.method.clone(),
                host: self.facts.host.clone(),
                path: AuditRequest::truncate_path(&path),
                route,
                operation_id,
                client_ip: self.facts.client_ip,
                client_ip_source: self.facts.client_ip_source.clone(),
                client_country: self.facts.client_geo.country,
                client_asn: self.facts.client_geo.asn,
                client_ja4: self.facts.client_ja4,
                content_type: self.facts.content_type.clone(),
                body_bytes: self.body_bytes,
                query_names: tx
                    .as_ref()
                    .map(|t| t.query_names.clone())
                    .unwrap_or_default(),
                headers: head.and_then(|h| h.safe_headers(&findings)),
                header_names: head.map(|h| h.header_names().to_vec()).unwrap_or_default(),
                cookie_names: tx
                    .as_mut()
                    .map(|t| std::mem::take(&mut t.cookie_names))
                    .unwrap_or_default(),
                body_names: tx
                    .as_mut()
                    .map(|t| std::mem::take(&mut t.body_names))
                    .unwrap_or_default(),
                sizes: head.map(|h| h.sizes(self.body_bytes)),
            },
            decision: AuditDecision {
                action,
                enforcement,
                would_be,
                status,
                reason,
                score,
                threshold,
                mode: tx
                    .as_ref()
                    .map(|t| t.mode)
                    .or_else(|| self.policy.as_ref().map(|p| p.ir.mode)),
                tags: self
                    .verdict
                    .as_ref()
                    .map(|v| v.tags.clone())
                    .unwrap_or_default(),
            },
            decided_by: tx
                .as_ref()
                .and_then(|t| t.trace.as_ref())
                .and_then(|t| t.decided_by),
            trace: tx
                .as_mut()
                .and_then(|t| t.trace.take())
                .map(|t| t.entries)
                .unwrap_or_default(),
            hard_context: hard,
            findings,
            duration_micros: u64::try_from(self.waf_time.as_micros()).unwrap_or(u64::MAX),
            ftw_marker: if test_mode {
                self.facts.ftw_marker.clone()
            } else {
                None
            },
            notes: self
                .gateway_decides
                .then(AuditNote::gateway_fail_mode)
                .into_iter()
                .chain(not_delivered.then(AuditNote::body_not_delivered))
                .chain(limited.iter().map(|r| AuditNote::backtrack_limit(r)))
                .collect(),
            rule_sets: tx
                .as_mut()
                .map(|t| std::mem::take(&mut t.rule_sets))
                .unwrap_or_default(),
            payload,
            detail_truncated: false,
        };
        let mut event = event;
        crate::detail::cap_event(&mut event);
        shared.audit.emit_at(&event, at);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod detail_tests;
