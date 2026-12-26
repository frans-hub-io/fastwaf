//! Diagnostics and the stable diagnostic code catalog (contract §3.4).

use std::fmt;

use serde::Serialize;

/// Diagnostic severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Rejects the input.
    Error,
    /// Reported; the input is accepted.
    Warning,
}

/// A problem found while importing, compiling or checking. Never contains request data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    /// Severity.
    pub severity: Severity,
    /// Stable code from [`codes`], e.g. `spec.remoteRef`.
    pub code: &'static str,
    /// `openapi:orders/0`, `rules:crs`, `policy`.
    pub source: Option<String>,
    /// JSON pointer inside the source, at most [`Diagnostic::MAX_POINTER_BYTES`] bytes.
    pub pointer: Option<String>,
    /// At most [`Diagnostic::MAX_MESSAGE_BYTES`] bytes.
    pub message: String,
}

impl Diagnostic {
    /// Message length limit; longer messages are truncated at a character boundary.
    pub const MAX_MESSAGE_BYTES: usize = 256;
    /// Longer pointers are cut: they repeat keys of the document, and one key may be megabytes.
    pub const MAX_POINTER_BYTES: usize = 512;

    /// A diagnostic with the given severity.
    pub fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Self {
        Diagnostic {
            severity,
            code,
            source: None,
            pointer: None,
            message: truncate(message.into(), Self::MAX_MESSAGE_BYTES),
        }
    }

    /// An error.
    pub fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }

    /// A warning.
    pub fn warning(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, code, message)
    }

    /// Sets the source.
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Sets the JSON pointer.
    pub fn with_pointer(mut self, pointer: impl Into<String>) -> Self {
        self.pointer = Some(truncate(pointer.into(), Self::MAX_POINTER_BYTES));
        self
    }

    /// True for errors.
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.code)?;
        if let Some(source) = &self.source {
            write!(f, " {source}")?;
        }
        if let Some(pointer) = &self.pointer {
            write!(f, " {pointer}")?;
        }
        write!(f, " {}", self.message)
    }
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// Stable diagnostic codes. The first group is the contract's initial list; the `ir.*`,
/// `manifest.*`, `snapshot.*`, `dataplane.*` and `policy.invalid` codes are added by the IR and snapshot self-checks.
pub mod codes {
    /// Spec document too large.
    pub const SPEC_TOO_LARGE: &str = "spec.tooLarge";
    /// Spec nesting too deep.
    pub const SPEC_DEPTH: &str = "spec.depth";
    /// Spec has too many nodes.
    pub const SPEC_NODES: &str = "spec.nodes";
    /// YAML alias budget exceeded.
    pub const SPEC_ALIAS_BUDGET: &str = "spec.aliasBudget";
    /// Too many operations.
    pub const SPEC_OPERATIONS: &str = "spec.operations";
    /// Remote `$ref` (Enterprise only).
    pub const SPEC_REMOTE_REF: &str = "spec.remoteRef";
    /// `$ref` cycle or chain too long.
    pub const SPEC_REF_CYCLE: &str = "spec.refCycle";
    /// Unsupported spec version.
    pub const SPEC_UNSUPPORTED_VERSION: &str = "spec.unsupportedVersion";
    /// Pattern rejected (look-around, back-reference, too long).
    pub const SPEC_PATTERN_REJECTED: &str = "spec.patternRejected";
    /// Unknown `format`.
    pub const SPEC_UNKNOWN_FORMAT: &str = "spec.unknownFormat";
    /// Unknown `x-fastwaf-*` extension.
    pub const SPEC_UNKNOWN_EXTENSION: &str = "spec.unknownExtension";
    /// Invalid `x-fastwaf-*` extension value.
    pub const SPEC_EXTENSION_INVALID: &str = "spec.extensionInvalid";
    /// A spec turns signatures off somewhere with `x-fastwaf-skip-signatures` (the count of
    /// places, shown in the policy status).
    pub const SPEC_SKIP_SIGNATURES: &str = "spec.skipSignatures";
    /// Route conflict in the trie.
    pub const ROUTE_CONFLICT: &str = "route.conflict";
    /// Server variable problem.
    pub const ROUTE_SERVER_VARIABLE: &str = "route.serverVariable";
    /// Regex over the size limit.
    pub const RULE_REGEX_TOO_LARGE: &str = "rule.regexTooLarge";
    /// Backtracking rule not listed in `testoverride`.
    pub const RULE_BACKTRACK_NOT_LISTED: &str = "rule.backtrackNotListed";
    /// Unknown transform.
    pub const RULE_UNKNOWN_TRANSFORM: &str = "rule.unknownTransform";
    /// Unknown target.
    pub const RULE_UNKNOWN_TARGET: &str = "rule.unknownTarget";
    /// Exclusion names an unknown rule.
    pub const POLICY_EXCLUSION_UNKNOWN_RULE: &str = "policy.exclusionUnknownRule";
    /// Virtual patch expired.
    pub const POLICY_PATCH_EXPIRED: &str = "policy.patchExpired";
    /// A CVE rule pack rule is past its `reviewBy` date (it keeps applying).
    pub const POLICY_PACK_REVIEW_DUE: &str = "policy.packReviewDue";
    /// A `virtualPatchOverrides` entry names no referenced pack or pack rule.
    pub const POLICY_PACK_OVERRIDE_UNKNOWN: &str = "policy.packOverrideUnknown";
    /// A `disabledPacks`, `disabledRules` or `virtualPatchDefaults: false` setting names a pack
    /// or pack rule that `enforcedPacks` keeps on (it keeps applying).
    pub const POLICY_PACK_ENFORCED: &str = "policy.packEnforced";
    /// An installed CVE rule pack could not be read in full (a pack object does not
    /// load or compile); its last good version keeps applying.
    pub const POLICY_PACK_DEFAULTS_UNAVAILABLE: &str = "policy.packDefaultsUnavailable";
    /// An inline virtual patch or a referenced pack uses the id of an installed pack rule.
    pub const POLICY_PACK_ID_CONFLICT: &str = "policy.packIdConflict";
    /// Enterprise field without entitlement.
    pub const POLICY_ENTERPRISE_FIELD: &str = "policy.enterpriseField";
    /// A remote spec source could not be fetched; its last good document keeps serving.
    pub const POLICY_SOURCE_STALE: &str = "policy.sourceStale";
    /// A `rateLimits[]` setting this data plane does not apply (`identity` on a key that does
    /// not use it, `distributed` counting without the Enterprise limiter); the limit itself
    /// applies, counted per data-plane pod.
    pub const POLICY_RATE_LIMIT_IGNORED: &str = "policy.rateLimitIgnored";
    /// An Enterprise block of a policy is set and inspects nothing: a setting it needs is
    /// missing from the merged policy (`protocols.grpc` without a descriptor set).
    pub const POLICY_FEATURE_INACTIVE: &str = "policy.featureInactive";
    /// An operation's `x-fastwaf-rate-limit` names a rate limit the policy does not define; the
    /// operation has no limit of its own.
    pub const POLICY_RATE_LIMIT_UNKNOWN: &str = "policy.rateLimitUnknown";

    /// Spec document is not valid JSON or YAML (or not UTF-8, or has duplicate keys).
    pub const SPEC_PARSE: &str = "spec.parse";
    /// Spec structure is invalid (wrong type for a field, malformed template or media range).
    pub const SPEC_INVALID: &str = "spec.invalid";
    /// Local `$ref` that does not resolve inside the document.
    pub const SPEC_REF_UNRESOLVED: &str = "spec.refUnresolved";
    /// Spec feature the importer does not support; it is ignored.
    pub const SPEC_UNSUPPORTED: &str = "spec.unsupported";

    /// Effective policy value outside its allowed range (§6.3 re-validation after merge).
    pub const POLICY_INVALID: &str = "policy.invalid";
    /// A `SchemaId` points outside the schema arena.
    pub const IR_SCHEMA_INDEX: &str = "ir.schemaIndex";
    /// A `PatternId` points outside the pattern table.
    pub const IR_PATTERN_INDEX: &str = "ir.patternIndex";
    /// A structurally invalid IR value (e.g. a malformed lexical number).
    pub const IR_INVALID: &str = "ir.invalid";
    /// Manifest digest does not match its content.
    pub const MANIFEST_DIGEST: &str = "manifest.digest";
    /// Manifest over its limits or with an unsupported format.
    pub const MANIFEST_INVALID: &str = "manifest.invalid";
    /// An `EXTENSION` object names a plugin this data plane does not have.
    pub const DATAPLANE_MISSING_PLUGIN: &str = "dataplane.missingPlugin";
    /// A binding points to a policy that is not compiled in the snapshot.
    pub const SNAPSHOT_UNBOUND_POLICY: &str = "snapshot.unboundPolicy";
    /// A policy references an object (`API_MODEL`, `RULESET`) that is not in the snapshot.
    pub const POLICY_MISSING_OBJECT: &str = "policy.missingObject";

    /// Unknown rule operator (the rule is rejected).
    pub const RULE_UNKNOWN_OPERATOR: &str = "rule.unknownOperator";
    /// Rule detector id not registered in this build (the rule is rejected).
    pub const RULE_UNKNOWN_DETECTOR: &str = "rule.unknownDetector";
    /// Regex does not parse or uses a construct the engine does not support.
    pub const RULE_REGEX_INVALID: &str = "rule.regexInvalid";
    /// A rule field is missing, has the wrong type or an invalid value.
    pub const RULE_INVALID: &str = "rule.invalid";
    /// The compiled rule set exceeds its size limit (the whole set is rejected).
    pub const RULE_SET_TOO_LARGE: &str = "rule.setTooLarge";
    /// Rule document too large.
    pub const RULES_TOO_LARGE: &str = "rules.tooLarge";
    /// Rule document nesting too deep.
    pub const RULES_DEPTH: &str = "rules.depth";
    /// Rule document has too many nodes, aliases or rules.
    pub const RULES_NODES: &str = "rules.nodes";
    /// Rule document does not parse or has the wrong `apiVersion`/`kind`/shape.
    pub const RULES_INVALID: &str = "rules.invalid";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_messages_on_char_boundary() {
        let d = Diagnostic::error(codes::SPEC_DEPTH, "\u{e9}".repeat(200));
        assert!(d.message.len() <= Diagnostic::MAX_MESSAGE_BYTES);
        assert_eq!(d.message.len(), 256);
        let w = Diagnostic::warning(codes::ROUTE_CONFLICT, "x")
            .with_source("openapi:orders/0")
            .with_pointer("/paths/~1a");
        assert_eq!(
            w.to_string(),
            "route.conflict: openapi:orders/0 /paths/~1a x"
        );
        assert!(!w.is_error());
    }
}
