//! FastWAF inspection engine (contract §4.1, §4.3, §4.5, §4.6; ADR-16, ADR-21, ADR-27).
//!
//! - [`normalize`]: step 0 and step 3: path normalization (single decode, dot segments,
//!   slash merge, strict mode), query and cookie parsing, FW-R20 protocol checks, header limits
//!   and `Content-Type` parsing (FW-R22).
//! - [`json`]: the streaming JSON tokenizer (incremental across body chunks, strict UTF-8,
//!   duplicate keys rejected, bounded).
//! - [`schema`]: the validator compiled from the IR `SchemaNode` arena and driven by tokens,
//!   with violations (JSON pointer + keyword) and the free-text set (FW-R43).
//! - [`api`]: the positive model: route trie per server binding (`matchit`), parameter
//!   decoders, body schemas per media range, security presence.
//! - [`policy`]: [`CompiledPolicy`] and [`compile_policy`].
//! - [`pipeline`]: the per-request [`Transaction`] implementing `fastwaf_core::Phases`.
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `engine` ← `snapshot`. The snapshot crate
//! instantiates its generic `Snapshot<P, B>` with [`CompiledPolicy`].
//!
//! Hot-path guarantees: no panics on input, no recursion on request data, work linear in the
//! input, memory bounded by the policy limits.

pub mod api;
pub mod decimal;
pub mod json;
pub mod normalize;
pub mod pipeline;
pub mod policy;
pub mod schema;

pub use api::{CompiledApi, CompiledOperation, CompiledServer, RouteLookup};
pub use json::{Event, JsonError, JsonErrorKind, JsonLimits, JsonSink, JsonTokenizer, SinkStop};
pub use normalize::{NormalizedPath, PathIssues};
pub use pipeline::{Engine, HeadField, PolicySelection, PolicySource, Transaction};
pub use policy::{
    CompileLimits, CompiledPolicy, CompiledRuleSet, CompiledRules, ExclusionIndex, ObjectStore,
    PhaseNeeds, StaticMatcher, compile_policy,
};
pub use schema::{
    CompiledSchemas, FreeTextSet, ValidatorConfig, ValidatorLimit, ValidatorState, Violation,
};
