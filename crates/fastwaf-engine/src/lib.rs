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
//! - [`statics`]: step 1 static rules (CIDR, method, path, header; ADR-21).
//! - [`decompress`]: streaming `gzip` / `deflate` / `br` request body decoding with output and
//!   ratio limits.
//! - [`multipart`]: the streaming `multipart/form-data` parser with part limits.
//! - [`xml`]: the XML body parser (`quick-xml` events, no entity expansion, bounded) that
//!   extracts element text and attribute values for signatures.
//! - [`ratelimit`]: step 3 local rate limits (GCRA per key, bounded key tables per pod).
//! - [`exclusions`]: step 8 exclusions.
//! - [`policy`]: [`CompiledPolicy`] and [`compile_policy`] (signature rule sets from
//!   `fastwaf-rules`, virtual patches, exclusions, body-level detectors).
//! - [`pipeline`]: the per-request [`Transaction`] implementing `fastwaf_core::Phases`.
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `engine` ← `snapshot`. The snapshot crate
//! instantiates its generic `Snapshot<P, B>` with [`CompiledPolicy`].
//!
//! Hot-path guarantees: no panics on input, no recursion on request data, work linear in the
//! input, memory bounded by the policy limits.

pub mod api;
pub mod decimal;
pub mod decompress;
pub mod exclusions;
mod field;
mod file_formats;
pub mod json;
pub mod multipart;
pub mod normalize;
pub mod pipeline;
pub mod policy;
pub mod ratelimit;
pub mod schema;
pub mod statics;
mod text_runs;
pub mod vendor_cookies;
pub mod xml;

pub use fastwaf_rules::bounded;

pub use api::{CompiledApi, CompiledOperation, CompiledServer, NearLookup, RouteLookup};
pub use json::{Event, JsonError, JsonErrorKind, JsonLimits, JsonSink, JsonTokenizer, SinkStop};
pub use normalize::{NormalizedPath, PathIssues};
pub use pipeline::{
    BODY_NOT_DELIVERED, DEFAULT_WALL_CEILING, DecisionTrace, Engine, HeadField, MessageInspection,
    MessageVerdict, PolicySelection, PolicySource, Transaction,
};
pub use policy::{
    CompileLimits, CompiledPolicy, CompiledRuleSet, CompiledRules, ExclusionIndex, ObjectStore,
    PatchInfo, PhaseNeeds, StaticMatcher, compile_policy, rule_detectors,
};
pub use schema::{
    CompiledSchemas, FreeTextSet, ValidatorConfig, ValidatorLimit, ValidatorState, Violation,
};
