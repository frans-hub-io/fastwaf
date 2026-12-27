//! FastWAF data-plane core API.
//!
//! This crate owns the types every other FastWAF crate speaks: ids ([`RequestId`], [`Digest`],
//! [`PolicyKey`]), the request model ([`RequestHead`], [`BodyChunk`], [`HeaderList`]), the phase API
//! ([`Phases`], [`Step`], [`TxView`]), decisions ([`Verdict`], [`Action`], [`Reason`],
//! [`BlockResponse`]), findings, diagnostics, error types, the data-plane plugin traits
//! ([`plugin`]) and the metric and audit names ([`names`]).
//!
//! It performs no I/O and has no async runtime dependency: asynchronous plugin work is expressed
//! with [`BoxFut`] only.
//!
//! Dependency direction (contract §2.1): `core` ← `ir` ← `openapi`, `rules` ← `engine` ←
//! `snapshot` ← `dataplane`. This crate must never depend on any other FastWAF crate, on an
//! async runtime, on Kubernetes or gateway crates, or on any Enterprise code. The few IR types the
//! plugin traits need (`RateLimitIr`, `Mode`, `BlockContentType`, `MediaRange`) are defined here
//! ([`shared`]) and re-exported by `fastwaf-ir`.

pub mod audit;
pub mod binding;
pub mod caller;
pub mod challenge;
pub mod decision;
pub mod decode;
pub mod diag;
pub mod error;
pub mod finding;
pub mod geo;
pub mod guard;
pub mod ids;
pub mod inventory;
pub mod ja4;
pub mod message;
pub mod names;
pub mod path_pattern;
pub mod phase;
pub mod plugin;
pub mod request;
pub mod response;
pub mod scan;
pub mod scripts;
pub mod secrets;
pub mod shape;
pub mod shared;
pub mod usage;

pub use audit::{
    AuditBinding, AuditBindingKind, AuditDecision, AuditEvent, AuditNote, AuditOrigin, AuditPolicy,
    AuditRequest, ClientIpSource, FailureContext, HardContext, ParseContext, PayloadCapture,
    PayloadEnvelope, ProtocolContext, RateLimitContext, RequestSizes, RuleSetRef, SafeHeaders,
    SizeLimitContext, SnapshotRef, StaticContext, StaticMatch, VirtualPatchContext, Withheld,
};
pub use binding::{BindingKey, BindingResolution, RouteKind, UnmappedReason};
pub use caller::{Caller, CallerVerifier, CompiledCallerVerifier};
pub use challenge::ChallengeKeys;
pub use decision::{Action, BlockResponse, BodyFlavor, Enforcement, Reason, Verdict, VerdictError};
pub use decode::{
    BodySession, Decoded, DecodedField, Denial, HeadFacts, PluginContext, PluginObject,
};
pub use diag::{Diagnostic, Severity};
pub use error::{CompileError, ConfigError, ImportError, InspectError, SnapshotError};
pub use finding::{
    FieldRef, Finding, FindingKind, Findings, Location, MatchMeta, MatchOperator, SchemaMeta,
    Snippet, ViolationClass, XssMeta,
};
pub use geo::{ClientGeo, Country, PlaceConditions};
pub use guard::{
    CompiledGuard, CompiledLimitKeyer, FieldValues, GuardDecision, GuardHit, GuardVisit,
    LimitKeyer, RequestGuard,
};
pub use ids::{
    Digest, DigestParseError, HeaderList, HeaderPair, PolicyKey, RequestId, RequestIdSource,
};
pub use ja4::Ja4;
pub use message::{
    CompiledMessageInspector, Message, MessageDirection, MessageInspector, MessageKind,
    MessageSession,
};
pub use phase::{
    AdapterKind, EngineHandle, GatewayKind, Pending, PendingOutcome, Phases, Step, StreamEnd,
    TxMeta, TxSummary, TxView,
};
pub use plugin::{
    AuditLine, BoxFut, CompiledDetector, CompiledLimiter, DecisionExporter, DecisionKey, Detector,
    Feature, IdentityKind, LimitCheck, LimitKey, LimitOutcome, LimiterBackend, PluginId,
    PluginRegistry,
};
pub use request::{BodyChunk, RequestHead, ResponseHead};
pub use response::{
    BodyEdit, CompiledResponseProcessor, MAX_RESPONSE_HOLD, ResponseChanges, ResponseNeeds,
    ResponseOutput, ResponseProcessor, ResponseSession,
};
pub use scan::{FileScanner, ScanOutcome};
pub use secrets::{OfflineSecrets, SecretValues};
pub use shared::{BlockContentType, MediaRange, MediaRangeError, Mode, RateLimitIr, RateLimitKey};
