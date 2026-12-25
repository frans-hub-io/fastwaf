//! FastWAF intermediate representation (contract §4.2, §5.1, §7.2).
//!
//! This crate owns the IR the controller compiles `FastWafPolicy` objects and OpenAPI specs
//! into and the data plane compiles from: [`PolicyIr`], [`ApiModel`] with its [`SchemaNode`]
//! arena, [`RuleSet`], and the installation objects ([`SettingsIr`], [`BindingTableIr`],
//! [`ExtensionIr`]). Every IR value serializes with serde (camelCase fields) to canonical JSON
//! ([`canonical`]); its digest is the sha256 of those bytes (ADR-04). [`validate`] holds the IR
//! self-checks.
//!
//! Pipeline order the IR feeds (§4.1): parse and normalize, static rules, virtual patches,
//! protocol checks and limits, route match and parameters, head signatures, early blocking,
//! body limits and schema validation, body signatures, exclusions, scoring.
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `openapi`, `rules` ← `engine` ← `snapshot`.
//! This crate depends only on `fastwaf-core` among FastWAF crates and must never depend on the
//! importer, rules, engine, snapshot, data-plane or controller crates, on an async runtime, on
//! Kubernetes or gateway crates, or on Enterprise code. It performs no I/O and compiles nothing
//! (no regexes, no tries): the data plane compiles from the IR.
//!
//! The snapshot `Manifest` and object kinds live in `fastwaf-snapshot` (§2.1: "Manifest/objects
//! codec").

pub mod api;
pub mod canonical;
pub mod objects;
pub mod plugins;
pub mod policy;
pub mod rules;
pub mod schema;
pub mod validate;

pub use api::{
    ApiModel, ApiSpec, FastwafExt, Method, OPERATION_EXTENSIONS, Operation, Param, ParamIn,
    RequestBodyIr, SecurityReq, SecuritySchemeIr, ServerBinding, SpecVersion, Style,
    VALUE_EXTENSIONS,
};
pub use canonical::{
    CanonicalError, CanonicalJson, canonicalize_bytes, from_canonical_slice, to_canonical_vec,
};
pub use fastwaf_core::{BlockContentType, MediaRange, Mode, RateLimitIr, RateLimitKey};
pub use objects::{
    BindingTableIr, ClientIpGatewayIr, ClientIpRuleIr, EnvoyRouteIr, ExtensionIr, ForwardHeaderIr,
    ForwardSource, GlueBindingIr, MAX_TRUSTED_HOPS, MAX_TRUSTED_PROXIES, RouteBindingIr,
    RoutePolicyIr, RouteRefIr, RuntimeSettingsIr, SettingsIr, TestModeIr, UnmappedAction,
    UnmappedBindingIr, parse_cidr,
};
pub use policy::{
    AuditIr, BlockResponseIr, BodyIr, BodyMode, CaseVariantKeys, DecompressionIr,
    DecompressionMode, ExclusionIr, ExtensionRef, FailureMode, HeaderMatchIr, HeaderMatchType,
    JsonLimitsIr, Level, LimitsIr, MAX_SCOPE_ENTRIES, MAX_SCOPE_PATH_BYTES, MultipartLimitsIr,
    NormalizationIr, OversizeAction, PatchScopeIr, PatchStage, PathMatchIr, PathMatchType,
    PayloadCaptureIr, PolicyIr, PolicyOrigin, RateLimitOptionsIr, ResponseBodyMode, ResponseIr,
    STATIC_TAG_PATTERN, SignatureIr, StaticAction, StaticMatchIr, StaticRuleIr, TimeoutsIr,
    ViolationAction, ViolationScoresIr, VirtualPatchIr, is_static_tag, valid_scope_method,
};
pub use rules::{AllOfItem, Family, MatchIr, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity};
pub use schema::{
    Additional, ArrayC, Format, JsonLiteral, NumberC, NumericBound, ObjectC, PatternId, Schema,
    SchemaId, SchemaNode, StringC, TypeSet, is_lexical_number,
};
pub use validate::{ApiLimits, MAX_VIRTUAL_PATCHES, max_reference_depth};

#[cfg(test)]
mod tests;
