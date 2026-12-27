//! Phase API (contract §3.2).
//!
//! The engine implements [`Phases`] per request; adapters drive it. Pipeline order inside the
//! engine (§4.1, FW-R10): headers — 0 parse and normalize, 1 static rules, 2 virtual patches,
//! 3 protocol checks, header limits and local rate limits, 4 route match and parameter
//! validation, 5 signatures on head free-text fields, 5a early blocking; body — 6 limits,
//! decompression, streaming parse and schema validation, 7 body signatures and body-level
//! detectors; end — 8 exclusions, 9 scoring and the decision per mode. A static `allow` skips
//! steps 4–7 but never protocol checks or limits (ADR-21).
//!
//! Adapter rules: headers are always delivered first; [`Step::Done`] ends processing (later
//! messages are answered with `CONTINUE` and ignored). Body presence comes from the gateway
//! ([`RequestHead::end_of_stream`](crate::RequestHead::end_of_stream)), never from
//! `content-length` or `transfer-encoding`: a request whose headers ended the stream is decided
//! after the headers, and a request whose headers did not end the stream gets
//! [`Step::NeedBody`] even without `content-length` (HTTP/2, HTTP/3); the adapter then delivers
//! the body, ending with a chunk (possibly empty) that has `end_of_stream` or `last_delivery`.
//!
//! Response phases follow the request's decision and only when the policy has a response
//! processor. In them [`Step::NeedBody`] asks for the (next part of the) response body,
//! [`Step::Continue`] ends the inspection of the response, and [`Step::Done`] carries a block:
//! the client gets the block response, or, when the response head was already sent, the
//! connection or stream is broken off. After every other step the adapter applies
//! [`Phases::take_response_changes`].

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::binding::BindingResolution;
use crate::decision::{Action, Enforcement, Reason, Verdict};
use crate::finding::Findings;
use crate::ids::{HeaderList, PolicyKey, RequestId};
use crate::plugin::{BoxFut, LimitOutcome};
use crate::request::{BodyChunk, RequestHead, ResponseHead};
use crate::response::ResponseChanges;

/// One per HTTP request (one ext_proc stream, one forward-auth or ext_authz call).
pub trait Phases: Send {
    /// Request headers; always the first call.
    fn on_request_headers(&mut self, head: &RequestHead<'_>) -> Step;
    /// A request body chunk.
    fn on_request_body(&mut self, chunk: BodyChunk<'_>) -> Step;
    /// Request trailers.
    fn on_request_trailers(&mut self, trailers: &HeaderList) -> Step;
    /// Response headers.
    fn on_response_headers(&mut self, head: &ResponseHead<'_>) -> Step;
    /// A response body chunk.
    fn on_response_body(&mut self, chunk: BodyChunk<'_>) -> Step;
    /// Response trailers.
    fn on_response_trailers(&mut self, trailers: &HeaderList) -> Step;
    /// The changes of the last response phase call; the adapter applies them unless the step
    /// was a block.
    fn take_response_changes(&mut self) -> ResponseChanges {
        ResponseChanges::default()
    }
    /// Called by the adapter after awaiting the future in Step::Pending.
    fn resume(&mut self, outcome: PendingOutcome) -> Step;
    /// Always called exactly once, also on client abort or stream error; emits the audit event.
    fn finish(self: Box<Self>, end: StreamEnd) -> TxSummary;
}

/// What the adapter does next.
pub enum Step {
    /// Phase handled; FastWAF needs nothing more in this direction (ext_proc may send mode_override NONE).
    Continue,
    /// Inspection needs the body of this direction.
    NeedBody,
    /// Async work (a network rate limiter). Community never returns it.
    Pending(Pending),
    /// Final verdict for the request.
    Done(Verdict),
}

/// Async work the adapter awaits, then passes to [`Phases::resume`].
pub struct Pending {
    /// The work.
    pub work: BoxFut<'static, PendingOutcome>,
    /// When the adapter stops waiting and resumes with [`PendingOutcome::DeadlineExceeded`].
    pub deadline: Instant,
    /// The gateway was told to wait for this work, so only `deadline` bounds it.
    pub extends: bool,
}

/// Result of [`Pending`] work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingOutcome {
    /// A network rate limiter answered.
    Limit(LimitOutcome),
    /// A guard decided after a wait.
    Guard(crate::guard::GuardDecision),
    /// An external classifier answered.
    Findings(Findings),
    /// The deadline passed before the work finished.
    DeadlineExceeded,
}

/// How the stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamEnd {
    /// Normal end.
    Completed,
    /// The client went away.
    ClientAborted,
    /// The gateway reset or errored.
    GatewayError,
    /// The adapter timed out.
    Timeout,
}

/// What [`Phases::finish`] reports for metrics (`fastwaf_requests_total` labels and timing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSummary {
    /// Request id.
    pub request_id: RequestId,
    /// Most specific contributing policy; `None` = `unmapped` label.
    pub policy: Option<PolicyKey>,
    /// Enforced action.
    pub action: Action,
    /// Enforcement.
    pub enforcement: Enforcement,
    /// Reason.
    pub reason: Reason,
    /// Final anomaly score.
    pub score: u32,
    /// WAF time spent on the request.
    pub duration: Duration,
    /// How the stream ended.
    pub end: StreamEnd,
}

/// Starts transactions. Implemented by the engine.
///
/// The contract signature takes `Arc<Snapshot>`; `Snapshot` is defined downstream
/// (`fastwaf-engine` / `fastwaf-snapshot`), which core may not name (§2.1), so the snapshot type
/// is the trait parameter `S`.
pub trait EngineHandle<S>: Send + Sync + 'static {
    /// `snapshot` is taken once by the adapter (ArcSwap load) and kept for the whole request.
    fn begin(&self, snapshot: Arc<S>, binding: BindingResolution, meta: TxMeta) -> Box<dyn Phases>;
}

/// Per-request metadata from the adapter.
#[derive(Clone, Debug)]
pub struct TxMeta {
    /// Adopted or generated request id.
    pub request_id: RequestId,
    /// Adapter.
    pub adapter: AdapterKind,
    /// Gateway kind.
    pub gateway: GatewayKind,
    /// When the first message arrived.
    pub started: Instant,
}

/// Adapter kind. Metric label: `ext_proc` | `ext_authz` | `forward_auth` | `embedded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    /// Envoy ext_proc.
    ExtProc,
    /// Envoy ext_authz (gRPC).
    ExtAuthz,
    /// HTTP forward-auth (Traefik ForwardAuth, Gateway API `ExternalAuth`).
    ForwardAuth,
    /// In the process of FastWAF's own HTTP proxy.
    Embedded,
}

impl AdapterKind {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            AdapterKind::ExtProc => "ext_proc",
            AdapterKind::ExtAuthz => "ext_authz",
            AdapterKind::ForwardAuth => "forward_auth",
            AdapterKind::Embedded => "embedded",
        }
    }
}

/// Gateway kind. Serialized as in config and the binding table: `envoy-gateway`, `kgateway`,
/// `istio`, `traefik`, `external-auth`, `fastwaf`, `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayKind {
    /// Envoy Gateway.
    EnvoyGateway,
    /// kgateway.
    Kgateway,
    /// Istio.
    Istio,
    /// Traefik.
    Traefik,
    /// Gateway API `ExternalAuth` (HTTP).
    ExternalAuth,
    /// FastWAF's own HTTP proxy.
    Fastwaf,
    /// Not identified.
    Unknown,
}

impl GatewayKind {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            GatewayKind::EnvoyGateway => "envoy-gateway",
            GatewayKind::Kgateway => "kgateway",
            GatewayKind::Istio => "istio",
            GatewayKind::Traefik => "traefik",
            GatewayKind::ExternalAuth => "external-auth",
            GatewayKind::Fastwaf => "fastwaf",
            GatewayKind::Unknown => "unknown",
        }
    }
}

/// Read-only view of a transaction given to plugins. Borrowed from engine state.
#[derive(Clone, Copy, Debug)]
pub struct TxView<'a> {
    /// Request id.
    pub request_id: &'a RequestId,
    /// Raw method.
    pub method: &'a [u8],
    /// Normalized path without the query.
    pub path: &'a [u8],
    /// The path as some servers resolve it instead, when it is ambiguous (path parameters,
    /// encoded slashes). A rule that restricts should match these as well.
    pub other_paths: &'a [String],
    /// Decoded bytes of the request body, for those who see the response; else 0.
    pub body_bytes: u64,
    /// False when servers disagree about the path: a rule that exempts must not apply.
    pub path_resolved: bool,
    /// Authority.
    pub authority: &'a [u8],
    /// Request headers.
    pub headers: &'a HeaderList,
    /// Client IP.
    pub client_ip: Option<IpAddr>,
    /// Country and network of the client IP.
    pub client_geo: crate::ClientGeo,
    /// TLS fingerprint of the client, when the gateway gives it.
    pub client_ja4: Option<crate::Ja4>,
    /// Who sends the request; `None` when the policy does not verify tokens.
    pub caller: Option<&'a crate::Caller>,
    /// Scanner of uploaded files.
    pub file_scanner: Option<&'a std::sync::Arc<dyn crate::FileScanner>>,
    /// Keys that sign browser challenges.
    pub challenge_keys: Option<&'a crate::ChallengeKeys>,
    /// Matched OpenAPI operation id.
    pub operation_id: Option<&'a str>,
}
