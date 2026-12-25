//! FastWAF OpenAPI importer (contract ADR-15, §4.2, §4.5; FW-R50, FW-R51, FW-R55).
//!
//! Turns a Swagger 2.0, OpenAPI 3.0.x or OpenAPI 3.1.x document (JSON or YAML, optionally
//! gzip-compressed) into one [`fastwaf_ir::ApiSpec`] of the positive model, with
//! [`fastwaf_core::Diagnostic`]s that carry JSON pointers into the source document.
//!
//! Specs are untrusted input. The importer:
//!
//! - checks the document size (after decompression) before parsing, and node count, nesting
//!   depth, YAML alias count and alias expansion while parsing ([`load_document`]); YAML goes
//!   through `serde-saphyr` with its own budgets plus ours, JSON through `serde_json`, both into
//!   a budgeted [`serde_json::Value`] built by a depth-counting visitor;
//! - walks the value with explicit depth counters and a work queue for `$ref` targets, so
//!   neither deep nesting nor long reference chains can overflow the stack, and recursive
//!   schemas become arena references ([`fastwaf_ir::SchemaId`]) instead of infinite expansion;
//! - resolves local `$ref`s only (JSON pointer with `~0`/`~1` escapes and percent-decoding);
//!   remote references are reported as `spec.remoteRef` and replaced by an accept-all schema;
//! - translates ECMA-262 `pattern`s into linear `regex` syntax ([`pattern`]) and drops the ones
//!   that need backtracking (look-around, back-references) with `spec.patternRejected`;
//! - never panics on input and returns budget violations as error diagnostics.
//!
//! [`import`] reads the request side only: parameters, request bodies and security
//! requirements. [`import_responses`] reads the documented responses into a separate model.
//! Callbacks, links, webhooks and examples are ignored.
//!
//! The free-text rule of §4.5 is applied by the engine. The importer supplies what it needs:
//! [`Imported::pattern_info`] (anchoring and character set of every translated pattern,
//! [`analyze_pattern`]) and a local derivation in [`fastwaf_ir::Schema::free_text`]
//! ([`derive_free_text`]), which does not look through `allOf`/`anyOf`/`oneOf`.

mod import;
mod load;
pub mod pattern;
mod pointer;
mod schema;

use fastwaf_core::{Diagnostic, Digest, ImportError};
use fastwaf_ir::plugins::ResponseModelIr;
use fastwaf_ir::{ApiSpec, SpecVersion};
use serde_json::Value;

pub use load::{DocumentFormat, LoadedDocument, check_value_budget, load_document};
pub use pattern::{
    PatternError, PatternInfo, PatternLimits, analyze_pattern, compile_pattern, derive_free_text,
    translate_pattern,
};
pub use pointer::{RefTarget, escape_token, parse_ref};

/// Import budgets (defaults from §4.5, FW-R51).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportLimits {
    /// Document size in bytes after decompression (default 8 MiB; the contract allows up to
    /// 32 MiB by configuration).
    pub max_document_bytes: usize,
    /// Nesting depth of the document (arrays and objects), default 64.
    pub max_depth: usize,
    /// Nodes (scalars, arrays, objects) in the document after YAML alias expansion,
    /// default 2 000 000.
    pub max_nodes: usize,
    /// YAML alias (`*name`) occurrences, default 1 000.
    pub max_yaml_aliases: usize,
    /// Nodes after alias expansion divided by nodes written in the YAML text, default 10.
    pub max_alias_expansion: usize,
    /// Operations per spec, default 10 000.
    pub max_operations: usize,
    /// Schema arena entries per spec, default 100 000.
    pub max_schemas: usize,
    /// Length of a `$ref` chain (a reference to a reference …), default 32.
    pub max_ref_chain: usize,
    /// ECMA-262 pattern length in bytes, before and after translation, default 4 KiB.
    pub max_pattern_bytes: usize,
    /// `regex` compiled program size limit per pattern, default 1 MiB (§4.4 compile limits).
    pub regex_size_limit: usize,
    /// `regex` lazy DFA cache limit per pattern, default 2 MiB (§4.4 compile limits).
    pub regex_dfa_size_limit: usize,
    /// Diagnostics kept per import; the rest are counted in one final warning. Default 1 000.
    pub max_diagnostics: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        ImportLimits {
            max_document_bytes: 8 * 1024 * 1024,
            max_depth: 64,
            max_nodes: 2_000_000,
            max_yaml_aliases: 1_000,
            max_alias_expansion: 10,
            max_operations: 10_000,
            max_schemas: 100_000,
            max_ref_chain: 32,
            max_pattern_bytes: 4 * 1024,
            regex_size_limit: 1024 * 1024,
            regex_dfa_size_limit: 2 * 1024 * 1024,
            max_diagnostics: 1_000,
        }
    }
}

impl ImportLimits {
    /// The pattern limits derived from these import limits.
    pub fn pattern_limits(&self) -> PatternLimits {
        PatternLimits {
            max_bytes: self.max_pattern_bytes,
            size_limit: self.regex_size_limit,
            dfa_size_limit: self.regex_dfa_size_limit,
        }
    }
}

/// Options of one import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    /// Source name from the CRD (`openapi.sources[].name`); diagnostics use
    /// `openapi:<name>` as their source.
    pub name: String,
    /// Budgets.
    pub limits: ImportLimits,
    /// Strict import (policy mode `strict`): lossy diagnostics (`spec.patternRejected`,
    /// `spec.remoteRef`, `spec.refUnresolved`) are errors instead of warnings.
    pub strict: bool,
    /// CRD `basePath` override: replaces every server base path.
    pub base_path: Option<String>,
    /// CRD `matchHosts`: copied into every [`fastwaf_ir::ServerBinding`].
    pub match_hosts: bool,
}

impl ImportOptions {
    /// Default options for a source name.
    pub fn new(name: impl Into<String>) -> Self {
        ImportOptions {
            name: name.into(),
            limits: ImportLimits::default(),
            strict: false,
            base_path: None,
            match_hosts: false,
        }
    }
}

/// Counters of one import (for status messages and benchmarks).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportStats {
    /// Document bytes after decompression (0 for [`import_value`]).
    pub document_bytes: usize,
    /// Document nodes after alias expansion.
    pub document_nodes: usize,
    /// YAML aliases in the text.
    pub yaml_aliases: usize,
    /// Imported operations.
    pub operations: usize,
    /// Schema arena entries.
    pub schemas: usize,
    /// Distinct translated patterns.
    pub patterns: usize,
    /// Patterns dropped with `spec.patternRejected`.
    pub patterns_rejected: usize,
    /// Remote references replaced by an accept-all schema.
    pub remote_refs: usize,
    /// Operations and schemas with `x-fastwaf-skip-signatures: true` (§4.5: reported as a
    /// warning count in the policy status).
    pub skip_signatures: usize,
    /// Diagnostics dropped after [`ImportLimits::max_diagnostics`].
    pub suppressed_diagnostics: usize,
}

/// A successful import: the spec plus warnings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// The imported spec.
    pub spec: ApiSpec,
    /// Analysis of each entry of `spec.patterns`, same order (input of the free-text rule).
    pub pattern_info: Vec<PatternInfo>,
    /// Warnings (an import with an error diagnostic returns [`ImportError`] instead).
    pub diagnostics: Vec<Diagnostic>,
    /// Counters.
    pub stats: ImportStats,
}

/// Imports a spec document: JSON or YAML bytes, optionally gzip-compressed. `source_digest`
/// of the result is the sha256 of `input` as given (the fetched document).
pub fn import(input: &[u8], options: &ImportOptions) -> Result<Imported, ImportError> {
    let source = source_label(&options.name);
    let loaded = load_document(input, &options.limits).map_err(|d| {
        ImportError::from_diagnostic(if d.source.is_none() {
            d.with_source(source.clone())
        } else {
            d
        })
    })?;
    let digest = Digest::sha256(input);
    let mut imported = import::run(&loaded.value, digest, options)?;
    imported.stats.document_bytes = loaded.document_bytes;
    imported.stats.document_nodes = loaded.nodes;
    imported.stats.yaml_aliases = loaded.yaml_aliases;
    Ok(imported)
}

/// Imports an already parsed document. The depth and node budgets are checked first (without
/// recursion); `source_digest` is taken as given.
pub fn import_value(
    value: &Value,
    source_digest: Digest,
    options: &ImportOptions,
) -> Result<Imported, ImportError> {
    let nodes = check_value_budget(value, &options.limits)
        .map_err(|d| ImportError::from_diagnostic(d.with_source(source_label(&options.name))))?;
    let mut imported = import::run(value, source_digest, options)?;
    imported.stats.document_nodes = nodes;
    Ok(imported)
}

/// Imports the documented responses of a document as a model of their own, for response
/// validation. Operation ids are the ones [`import`] gives with the same options.
pub fn import_responses(
    input: &[u8],
    options: &ImportOptions,
) -> Result<(ResponseModelIr, Vec<Diagnostic>), ImportError> {
    let source = source_label(&options.name);
    let loaded = load_document(input, &options.limits).map_err(|d| {
        ImportError::from_diagnostic(if d.source.is_none() {
            d.with_source(source)
        } else {
            d
        })
    })?;
    import::run_responses(&loaded.value, options)
}

/// The spec version of a parsed document: `swagger: "2.0"`, `openapi: 3.0.x` or
/// `openapi: 3.1.x`; anything else is `spec.unsupportedVersion`.
pub fn detect_version(value: &Value) -> Result<SpecVersion, Diagnostic> {
    import::detect_version(value)
}

pub(crate) fn source_label(name: &str) -> String {
    format!("openapi:{name}")
}
