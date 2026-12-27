//! Hooks that decide on the request head next to the local rate limits (step 3): request guards
//! (IP reputation, adaptive protection) and identity keys for rate limits.

use std::time::Duration;

use crate::decision::Reason;
use crate::decode::{HeadFacts, PluginContext};
use crate::error::CompileError;
use crate::plugin::{Feature, LimitKey};
use crate::request::ResponseHead;

/// A request guard plugin.
pub trait RequestGuard: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Ids of data-only extension objects the guard reads through
    /// [`PluginContext::object`]; advertised to the controller like plugins.
    fn data_ids(&self) -> &'static [&'static str] {
        &[]
    }
    /// Compiles the guard's object.
    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError>;
}

/// What a guard matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardHit {
    /// Stable rule id of the finding (`ip-reputation.scanners`).
    pub rule: String,
    /// Family of the finding.
    pub family: &'static str,
    /// Anomaly score the finding adds; 0 only logs.
    pub score: u32,
    /// Value for `x-fastwaf-tags`.
    pub tag: Option<String>,
}

/// A guard's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardDecision {
    /// Nothing to report.
    Pass,
    /// Record the hits and go on.
    Note(Vec<GuardHit>),
    /// Refuse the request.
    Deny {
        /// What matched.
        hit: GuardHit,
        /// Reason of the decision.
        reason: Reason,
        /// Stable code for the audit log.
        code: &'static str,
        /// `Retry-After`; the status is then 429.
        retry_after: Option<Duration>,
    },
    /// The guard could not decide: the failure mode of the policy applies.
    Fail {
        /// Stable code for the audit log.
        code: &'static str,
    },
    /// Refuse the request with a page that lets a browser prove itself.
    Challenge {
        /// What matched.
        hit: GuardHit,
        /// Reason of the decision.
        reason: Reason,
        /// Stable code for the audit log.
        code: &'static str,
        /// The HTML page.
        page: String,
    },
}

/// The values of one field of a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldValues {
    /// Distinct values from the query and the body, whatever its media type says; at most
    /// [`FieldValues::MAX`].
    pub values: Vec<String>,
    /// False when not all of the body could be read or there are more values.
    pub complete: bool,
}

impl FieldValues {
    /// Most values that are kept.
    pub const MAX: usize = 16;
}

/// A compiled guard.
pub trait CompiledGuard: Send + Sync {
    /// Decides on a request head. Must not block.
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let _ = head;
        GuardDecision::Pass
    }
    /// Like [`CompiledGuard::check`], for a guard that follows the request until its response.
    /// A visit is returned only for a request the guard lets through.
    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        (self.check(head), None)
    }
    /// True when [`CompiledGuard::visit`] may return a visit that needs the response.
    fn visits(&self) -> bool {
        false
    }
    /// True when a static `allow` rule exempts the request from this guard. A guard that is a
    /// limit answers `false` (limits always apply).
    fn honours_allow(&self) -> bool {
        true
    }
    /// True when the guard learns from responses: the gateway is then asked for the response
    /// head of every request of the policy.
    fn wants_outcome(&self) -> bool {
        false
    }
    /// The response head of a request that was forwarded: the backend's status and the time
    /// from the forwarding decision to the response head.
    fn on_outcome(&self, route: &str, status: u16, latency: Duration) {
        let _ = (route, status, latency);
    }
    /// A request this guard let through was refused by a later check and never reached the
    /// backend. Called only when [`CompiledGuard::wants_outcome`] is true.
    fn on_refused(&self, route: &str) {
        let _ = route;
    }
}

/// One request a guard follows. Exactly one of [`GuardVisit::on_response`] and
/// [`GuardVisit::on_refused`] ends it; neither is called when the backend gives no answer.
pub trait GuardVisit: Send + Sync {
    /// True when the visit reads fields of the body.
    fn wants_body(&self) -> bool {
        false
    }
    /// The text fields of a parsed body with their JSON pointers or form names.
    fn on_body(&mut self, fields: &[(&[u8], &[u8])]) -> GuardDecision {
        let _ = fields;
        GuardDecision::Pass
    }
    /// The JSON pointers or form names of the fields the visit reads from the request.
    fn wants_fields(&self) -> Vec<String> {
        Vec::new()
    }
    /// The values of each of these fields, in the same order. Called once, also for a request
    /// without a body, unless something refused the request before.
    fn on_fields(&mut self, fields: &[FieldValues]) -> GuardDecision {
        let _ = fields;
        GuardDecision::Pass
    }
    /// True when the visit wants the body as it is on the wire.
    fn wants_raw(&self) -> bool {
        false
    }
    /// A part of the body, before any content coding is undone.
    fn on_raw(&mut self, chunk: &[u8]) {
        let _ = chunk;
    }
    /// The end of the body, also of a request without one, unless something refused the request
    /// before. `complete` is false when the visit did not get all of it.
    fn on_raw_end(&mut self, complete: bool) -> GuardDecision {
        let _ = complete;
        GuardDecision::Pass
    }
    /// True when the visit wants the uploaded files.
    fn wants_files(&self) -> bool {
        false
    }
    /// The complete files of a request that nothing refused yet. The work bounds its own time.
    fn on_files(
        &mut self,
        files: Vec<bytes::Bytes>,
    ) -> Option<crate::BoxFut<'static, GuardDecision>> {
        let _ = files;
        None
    }
    /// False when the visit does not need the response.
    fn wants_response(&self) -> bool {
        true
    }
    /// True when the visit wants the shape of a JSON body.
    fn wants_shape(&self) -> bool {
        false
    }
    /// The shape of a complete JSON body.
    fn on_shape(&mut self, shape: &crate::shape::Shape) {
        let _ = shape;
    }
    /// The response head of the backend. `documented` tells whether the OpenAPI documents of
    /// the policy describe the request; `None` when it has none.
    fn on_response(&mut self, head: &ResponseHead<'_>, documented: Option<bool>);
    /// A check refused the request; the backend never saw it.
    fn on_refused(&mut self);
}

/// Derives rate-limit keys from who sent the request.
pub trait LimitKeyer: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Compiles the plugin's object.
    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledLimitKeyer>, CompileError>;
}

/// A compiled identity key source.
pub trait CompiledLimitKeyer: Send + Sync {
    /// The key for the limit named `limit`. `None` when this source has no key for that limit,
    /// or when the request carries no verified identity: the limit's own key then counts.
    fn key(&self, limit: &str, head: &HeadFacts<'_>) -> Option<LimitKey>;
}
