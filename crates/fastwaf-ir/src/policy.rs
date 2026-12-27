//! One effective (merged) policy: `PolicyIr` (object kind `POLICY`, contract §4.2).
//!
//! Field values mirror the `FastWafPolicy` settings after merge (§6.3, §6.4) with quantities in
//! bytes and durations in milliseconds. Enum values use the CRD spellings.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use fastwaf_core::{BlockContentType, Digest, Mode, PolicyKey, RateLimitIr, ViolationClass};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::rules::{Family, RuleIr};

/// One effective policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyIr {
    /// contributing FastWafPolicies, most specific first
    pub origins: Vec<PolicyOrigin>,
    /// Monitor | EnforceKnown | Strict
    pub mode: Mode,
    /// Shadow (only with `monitor`).
    pub shadow: bool,
    /// FailClosed | FailOpen
    pub failure_mode: FailureMode,
    /// status 400–499, optional custom content type and body template
    pub block_response: BlockResponseIr,
    /// Header, argument, JSON and multipart limits.
    pub limits: LimitsIr,
    /// max_body_bytes, mode (BufferedPartial|Streamed), oversize_action, decompression
    pub body: BodyIr,
    /// Normalization settings.
    pub normalization: NormalizationIr,
    /// Static rules.
    pub static_rules: Vec<StaticRuleIr>,
    /// native rules + stage + expires
    pub virtual_patches: Vec<VirtualPatchIr>,
    /// Signature settings.
    pub signatures: SignatureIr,
    /// ApiModel object
    pub api: Option<Digest>,
    /// Violation scores per class.
    pub violation_scores: ViolationScoresIr,
    /// Action per violation class (`openapi.violationActions`); classes not listed are scored
    /// by `violation_scores` and the mode. Omitted from the canonical JSON when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub violation_actions: BTreeMap<ViolationClass, ViolationAction>,
    /// Exclusions.
    pub exclusions: Vec<ExclusionIr>,
    /// Rate limits.
    pub rate_limits: Vec<RateLimitIr>,
    /// message budget (ms), request CPU budget (ms)
    pub timeouts: TimeoutsIr,
    /// allow sample permille, include matched snippet (bool, default false)
    pub audit: AuditIr,
    /// Plugin objects: { plugin: String, digest: Digest }
    pub extensions: Vec<ExtensionRef>,
    /// Encrypted payload capture opted in by the policy (Enterprise `events.payloadCapture`);
    /// omitted from the canonical JSON when off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_capture: Option<PayloadCaptureIr>,
    /// How response bodies reach the response processors of `extensions`; required when one of
    /// them reads bodies. Omitted from the canonical JSON when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseIr>,
    /// Settings of `rate_limits` entries by name; a limit without an entry is local to the pod.
    /// Omitted from the canonical JSON when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rate_limit_options: BTreeMap<String, RateLimitOptionsIr>,
}

/// How a rate limit is counted (`rateLimits[].distributed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitOptionsIr {
    /// Limiter backend plugin id (`valkey`).
    pub backend: String,
}

/// `responseInspection`: delivery and limits of response bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseIr {
    /// Buffered or streamed; there is no default, because the choice decides whether a
    /// response can still be replaced once its body is known.
    pub body_mode: ResponseBodyMode,
    /// Buffered: the longest body that is held back, as sent and after decompression.
    pub max_body_bytes: u64,
    /// Buffered: what happens to a longer body.
    pub oversize_action: OversizeAction,
    /// Media ranges whose bodies are inspected; empty means the built-in list of text types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_types: Vec<String>,
    /// Largest decompressed / compressed ratio.
    pub max_ratio: u32,
}

impl ResponseIr {
    /// Default limits for a delivery mode.
    pub fn new(body_mode: ResponseBodyMode) -> Self {
        ResponseIr {
            body_mode,
            max_body_bytes: 1024 * 1024,
            oversize_action: OversizeAction::Block,
            content_types: Vec::new(),
            max_ratio: 100,
        }
    }
}

/// Delivery of a response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResponseBodyMode {
    /// The head and the body are held back until the whole body is inspected.
    Buffered,
    /// The head is sent on at once and each part after its inspection; a later refusal can
    /// only break the response off.
    Streamed,
}

/// Payload capture settings of an effective policy (contract §15.12.5). The data plane seals
/// only when its own configuration holds the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadCaptureIr {
    /// Most bytes per snippet (32–256).
    pub max_bytes: u16,
    /// Most snippets per event (1–4).
    pub max_snippets: u8,
    /// Installation key id to seal for; `None` = the data plane's active key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Extra never-capture field-name patterns (case-insensitive regular expressions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub never_fields: Vec<String>,
}

impl PolicyIr {
    /// A policy with the built-in defaults of §6.2/§6.3 and no rules, using `rule_set`.
    pub fn with_defaults(rule_set: Digest) -> Self {
        PolicyIr {
            origins: Vec::new(),
            mode: Mode::EnforceKnown,
            shadow: false,
            failure_mode: FailureMode::FailClosed,
            block_response: BlockResponseIr::default(),
            limits: LimitsIr::default(),
            body: BodyIr::default(),
            normalization: NormalizationIr::default(),
            static_rules: Vec::new(),
            virtual_patches: Vec::new(),
            signatures: SignatureIr::with_rule_set(rule_set),
            api: None,
            violation_scores: ViolationScoresIr::default(),
            violation_actions: BTreeMap::new(),
            exclusions: Vec::new(),
            rate_limits: Vec::new(),
            timeouts: TimeoutsIr::default(),
            audit: AuditIr::default(),
            extensions: Vec::new(),
            payload_capture: None,
            response: None,
            rate_limit_options: BTreeMap::new(),
        }
    }
}

/// A contributing `FastWafPolicy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOrigin {
    /// Policy.
    pub key: PolicyKey,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.generation`.
    pub generation: i64,
    /// Attachment level.
    pub level: Level,
}

/// Attachment level (GEP-713 hierarchy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    /// Gateway.
    Gateway,
    /// Gateway listener.
    Listener,
    /// Route.
    Route,
    /// Route rule.
    RouteRule,
}

/// Failure mode (FW-R14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FailureMode {
    /// Block (503) on internal failure.
    FailClosed,
    /// Allow on internal failure.
    FailOpen,
}

/// `blockResponse`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockResponseIr {
    /// Status 400–499.
    pub status: u16,
    /// Custom content type; `None` = problem+json or HTML by `Accept`.
    pub content_type: Option<BlockContentType>,
    /// Body template (≤ 8 KiB) with `{requestId}` and `{status}`; only with `content_type`.
    pub body: Option<String>,
}

impl Default for BlockResponseIr {
    fn default() -> Self {
        BlockResponseIr {
            status: 403,
            content_type: None,
            body: None,
        }
    }
}

/// `limits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitsIr {
    /// Header count.
    pub max_headers: u32,
    /// One header (name + value) in bytes.
    pub max_header_bytes: u64,
    /// All headers in bytes.
    pub max_total_header_bytes: u64,
    /// Query + form arguments.
    pub max_args: u32,
    /// JSON limits.
    pub json: JsonLimitsIr,
    /// Multipart limits.
    pub multipart: MultipartLimitsIr,
}

impl Default for LimitsIr {
    fn default() -> Self {
        LimitsIr {
            max_headers: 100,
            max_header_bytes: 16 * 1024,
            max_total_header_bytes: 64 * 1024,
            max_args: 1000,
            json: JsonLimitsIr::default(),
            multipart: MultipartLimitsIr::default(),
        }
    }
}

/// `limits.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonLimitsIr {
    /// Nesting depth (≤ 256).
    pub max_depth: u32,
    /// Keys per object.
    pub max_keys_per_object: u32,
    /// Array length.
    pub max_array_length: u32,
    /// One string in bytes.
    pub max_string_bytes: u64,
    /// Objects with keys that are equal under case folding (`role` and `Role`). `None` (the
    /// default, omitted from canonical JSON) follows the mode: `reject` in `strict`, `score`
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_variant_keys: Option<CaseVariantKeys>,
}

impl Default for JsonLimitsIr {
    fn default() -> Self {
        JsonLimitsIr {
            max_depth: 32,
            max_keys_per_object: 1000,
            max_array_length: 10_000,
            max_string_bytes: 1024 * 1024,
            case_variant_keys: None,
        }
    }
}

/// What a JSON object with keys equal under case folding gives (`limits.json.caseVariantKeys`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CaseVariantKeys {
    /// Not checked.
    Ignore,
    /// A scored `json.caseVariantKey` finding (warning, 3).
    Score,
    /// A hard `parse_error` (`json.caseVariantKey`).
    Reject,
}

/// `limits.multipart`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultipartLimitsIr {
    /// Parts.
    pub max_parts: u32,
    /// Headers of one part in bytes.
    pub max_part_header_bytes: u64,
    /// Filename in bytes.
    pub max_filename_bytes: u64,
}

impl Default for MultipartLimitsIr {
    fn default() -> Self {
        MultipartLimitsIr {
            max_parts: 100,
            max_part_header_bytes: 4 * 1024,
            max_filename_bytes: 255,
        }
    }
}

/// `bodyLimits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyIr {
    /// 1 KiB – 16 MiB.
    pub max_body_bytes: u64,
    /// Body mode.
    pub mode: BodyMode,
    /// What happens to a body over the limit.
    pub oversize_action: OversizeAction,
    /// Decompression.
    pub decompression: DecompressionIr,
    /// Media ranges (`type/subtype`, `type/*`, `type/*+suffix`) a request body's `Content-Type`
    /// must match when no OpenAPI operation declares the body's types. Empty (the default,
    /// omitted from canonical JSON) means the built-in list: form, multipart, JSON (and
    /// `+json`), XML (and `+xml`), SOAP, gRPC and `text/plain`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_content_types: Vec<String>,
}

impl Default for BodyIr {
    fn default() -> Self {
        BodyIr {
            max_body_bytes: 1024 * 1024,
            mode: BodyMode::BufferedPartial,
            oversize_action: OversizeAction::Block,
            decompression: DecompressionIr::default(),
            allowed_content_types: Vec::new(),
        }
    }
}

/// Body mode (ADR-08).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BodyMode {
    /// ext_proc BUFFERED_PARTIAL (default).
    BufferedPartial,
    /// ext_proc STREAMED.
    Streamed,
}

/// `oversizeAction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OversizeAction {
    /// 413.
    Block,
    /// Allowed uninspected and logged.
    AllowUninspected,
}

/// `bodyLimits.decompression`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecompressionIr {
    /// Mode.
    pub mode: DecompressionMode,
    /// Largest decompressed size.
    pub max_bytes: u64,
    /// Largest decompressed / compressed ratio.
    pub max_ratio: u32,
}

impl Default for DecompressionIr {
    fn default() -> Self {
        DecompressionIr {
            mode: DecompressionMode::Decompress,
            max_bytes: 8 * 1024 * 1024,
            max_ratio: 100,
        }
    }
}

/// Decompression mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DecompressionMode {
    /// Decompress and inspect.
    Decompress,
    /// Block compressed bodies.
    Block,
    /// Pass compressed bodies uninspected.
    PassThrough,
}

/// `normalization`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizationIr {
    /// Strict normalization (§4.6).
    pub strict: bool,
}

/// One static rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticRuleIr {
    /// Name (unique in the policy).
    pub name: String,
    /// Deny, allow or tag.
    pub action: StaticAction,
    /// Required comment.
    pub comment: String,
    /// `tag` only: values for `x-fastwaf-tags` (1 to 8, each [`STATIC_TAG_PATTERN`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Match (all present conditions must hold).
    pub r#match: StaticMatchIr,
}

/// Static rule action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StaticAction {
    /// Block (`static_deny`).
    Deny,
    /// Skip route validation and signatures, never protocol checks or limits (ADR-21).
    Allow,
    /// Inspect as usual; a request that is not blocked is forwarded with the rule's tags in
    /// `x-fastwaf-tags` (decision `tag`, FW-R12).
    Tag,
}

/// The form of a static rule tag: a header-safe token of at most 63 bytes.
pub const STATIC_TAG_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$";

/// True when `tag` has the form of [`STATIC_TAG_PATTERN`].
pub fn is_static_tag(tag: &str) -> bool {
    let b = tag.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Static rule match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticMatchIr {
    /// Source CIDRs.
    #[serde(rename = "sourceCIDRs")]
    pub source_cidrs: Vec<IpNet>,
    /// Methods (uppercase).
    pub methods: Vec<String>,
    /// Path matches.
    pub paths: Vec<PathMatchIr>,
    /// Header matches.
    pub headers: Vec<HeaderMatchIr>,
}

/// Path match (Gateway API `HTTPPathMatch` types).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMatchIr {
    /// Match type.
    pub r#type: PathMatchType,
    /// Value (a linear regex ≤ 1 KiB for `RegularExpression`).
    pub value: String,
}

/// Path match type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathMatchType {
    /// Exact.
    Exact,
    /// Segment prefix.
    PathPrefix,
    /// Linear regex.
    RegularExpression,
}

/// Header match (Gateway API `HTTPHeaderMatch` shape).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderMatchIr {
    /// Match type.
    pub r#type: HeaderMatchType,
    /// Header name (lowercase).
    pub name: String,
    /// Value or linear regex.
    pub value: String,
}

/// Header match type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HeaderMatchType {
    /// Exact.
    Exact,
    /// Linear regex.
    RegularExpression,
}

/// One virtual patch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualPatchIr {
    /// Patch id.
    pub id: String,
    /// Required comment.
    pub comment: String,
    /// Owner.
    pub owner: Option<String>,
    /// Expiry; expired patches drop out with a warning.
    pub expires: Option<DateTime<Utc>>,
    /// Stage.
    pub stage: PatchStage,
    /// The rule (id, family and paranoia filled by the controller).
    pub rule: RuleIr,
    /// Request scope (CVE rule packs): the rule runs only on requests that match it. Absent
    /// means every request; the field is left out of the canonical JSON then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<PatchScopeIr>,
}

/// Most entries in each list of a [`PatchScopeIr`].
pub const MAX_SCOPE_ENTRIES: usize = 16;
/// Longest path value of a [`PatchScopeIr`] in bytes.
pub const MAX_SCOPE_PATH_BYTES: usize = 1024;

/// The request scope of a virtual patch: a pre-filter on the request head that only narrows
/// where the rule runs. Every listed dimension must match; within a list any entry matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchScopeIr {
    /// Methods (uppercase); empty means any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Path matches on the normalized path; empty means any path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathMatchIr>,
}

impl PatchScopeIr {
    /// Shape checks: at least one dimension, 1 to [`MAX_SCOPE_ENTRIES`] entries per listed
    /// dimension, methods of `[A-Z_-]{1,32}` (uppercase), path values of at most
    /// [`MAX_SCOPE_PATH_BYTES`] bytes, `Exact` and `PathPrefix` values starting with `/`.
    /// Returns `(pointer suffix, message)` pairs, empty when the scope is well formed. Regular
    /// expressions are compiled by the rule engine, which reports those that do not compile.
    pub fn check(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        if self.methods.is_empty() && self.paths.is_empty() {
            out.push((String::new(), "scope must list methods or paths"));
        }
        if self.methods.len() > MAX_SCOPE_ENTRIES {
            out.push(("/methods".to_owned(), "at most 16 methods"));
        }
        for (i, m) in self.methods.iter().enumerate() {
            if !valid_scope_method(m) {
                out.push((
                    format!("/methods/{i}"),
                    "method must be an uppercase HTTP method name of [A-Z_-]{1,32}",
                ));
            }
        }
        if self.paths.len() > MAX_SCOPE_ENTRIES {
            out.push(("/paths".to_owned(), "at most 16 paths"));
        }
        for (i, p) in self.paths.iter().enumerate() {
            if p.value.is_empty() || p.value.len() > MAX_SCOPE_PATH_BYTES {
                out.push((
                    format!("/paths/{i}/value"),
                    "path value must be 1-1024 bytes",
                ));
            } else if p.r#type != PathMatchType::RegularExpression && !p.value.starts_with('/') {
                out.push((
                    format!("/paths/{i}/value"),
                    "Exact and PathPrefix values must start with /",
                ));
            }
        }
        out
    }
}

/// True for an uppercase method name of `[A-Z_-]{1,32}`.
pub fn valid_scope_method(m: &str) -> bool {
    (1..=32).contains(&m.len())
        && m.bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
}

/// Virtual patch stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PatchStage {
    /// Log only.
    Count,
    /// Block.
    Block,
}

/// `signatures`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureIr {
    /// `RULESET` object.
    pub rule_set: Digest,
    /// Rules with paranoia ≤ this run (1–4).
    pub detection_pl: u8,
    /// Rules with paranoia ≤ this count toward the threshold (1–4, ≤ detection).
    pub blocking_pl: u8,
    /// Inbound threshold (1–1000).
    pub threshold: u32,
    /// Block after the head phase when the score already reaches the threshold.
    pub early_blocking: bool,
    /// Family switches (absent = on).
    pub families: BTreeMap<Family, bool>,
    /// Disabled rule ids.
    pub disabled_rules: BTreeSet<String>,
    /// Type-aware scanning (FW-R43).
    pub type_aware: bool,
    /// `signatures.enabled` (default true). When false the rule set's rules do not run;
    /// virtual patches still do. Omitted from canonical JSON when true, so digests of
    /// policies that leave signatures on are unchanged.
    #[serde(default = "enabled_default", skip_serializing_if = "is_enabled")]
    pub enabled: bool,
    /// `signatures.inspectVendorCookies` (default false). When false, signature rules do not
    /// see the values of the built-in list of third-party vendor cookies (bot managers,
    /// analytics, consent strings) unless the matched operation declares the cookie. Omitted
    /// from canonical JSON when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inspect_vendor_cookies: bool,
}

fn enabled_default() -> bool {
    true
}

fn is_enabled(v: &bool) -> bool {
    *v
}

impl SignatureIr {
    /// Built-in defaults with the given rule set.
    pub fn with_rule_set(rule_set: Digest) -> Self {
        SignatureIr {
            rule_set,
            detection_pl: 1,
            blocking_pl: 1,
            threshold: 5,
            early_blocking: false,
            families: BTreeMap::new(),
            disabled_rules: BTreeSet::new(),
            type_aware: true,
            enabled: true,
            inspect_vendor_cookies: false,
        }
    }
}

/// `openapi.violationActions` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ViolationAction {
    /// A violation of the class blocks the request on its own (except in `monitor`, where it
    /// is logged as a would-be block), whatever its score and the mode's default for the
    /// class.
    Block,
    /// Logged with score 0: never contributes to a block.
    Log,
    /// Not recorded at all.
    Ignore,
}

impl ViolationAction {
    /// CRD spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ViolationAction::Block => "block",
            ViolationAction::Log => "log",
            ViolationAction::Ignore => "ignore",
        }
    }

    /// Parses the CRD spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "block" => Some(ViolationAction::Block),
            "log" => Some(ViolationAction::Log),
            "ignore" => Some(ViolationAction::Ignore),
            _ => None,
        }
    }
}

/// `openapi.violationScores`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViolationScoresIr {
    /// `undefinedEndpoint`.
    pub undefined_endpoint: u32,
    /// `undefinedParameter`.
    pub undefined_parameter: u32,
    /// `typeMismatch`.
    pub type_mismatch: u32,
    /// `requiredMissing`.
    pub required_missing: u32,
    /// `bodySchema`.
    pub body_schema: u32,
    /// `contentType`.
    pub content_type: u32,
    /// `authMissing`.
    pub auth_missing: u32,
}

impl ViolationScoresIr {
    /// The score of a class.
    pub fn of_mut(&mut self, class: ViolationClass) -> &mut u32 {
        match class {
            ViolationClass::UndefinedEndpoint => &mut self.undefined_endpoint,
            ViolationClass::UndefinedParameter => &mut self.undefined_parameter,
            ViolationClass::TypeMismatch => &mut self.type_mismatch,
            ViolationClass::RequiredMissing => &mut self.required_missing,
            ViolationClass::BodySchema => &mut self.body_schema,
            ViolationClass::ContentType => &mut self.content_type,
            ViolationClass::AuthMissing => &mut self.auth_missing,
        }
    }

    /// Every score with its field name.
    pub fn entries(&self) -> [(&'static str, u32); 7] {
        [
            ("undefinedEndpoint", self.undefined_endpoint),
            ("undefinedParameter", self.undefined_parameter),
            ("typeMismatch", self.type_mismatch),
            ("requiredMissing", self.required_missing),
            ("bodySchema", self.body_schema),
            ("contentType", self.content_type),
            ("authMissing", self.auth_missing),
        ]
    }
}

impl Default for ViolationScoresIr {
    fn default() -> Self {
        ViolationScoresIr {
            undefined_endpoint: 5,
            undefined_parameter: 5,
            type_mismatch: 5,
            required_missing: 5,
            body_schema: 5,
            content_type: 5,
            auth_missing: 5,
        }
    }
}

/// One exclusion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExclusionIr {
    /// Name; `excludedBy` of a finding is `exclusions/<name>`.
    pub name: String,
    /// Required comment (kept with the policy for review; not written to the audit event).
    pub comment: String,
    /// Rule ids.
    pub rule_ids: Vec<String>,
    /// Rule tags.
    pub tags: Vec<String>,
    /// Operation ids.
    pub operations: Vec<String>,
    /// Paths.
    pub paths: Vec<String>,
    /// Fields (JSON pointers / parameter names).
    pub fields: Vec<String>,
}

/// `timeouts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeoutsIr {
    /// ext_proc message timeout written into glue (50–5000 ms); internal budget = 75 %.
    pub message_timeout_ms: u64,
    /// Per-request CPU budget in ms.
    pub request_cpu_budget_ms: u64,
    /// Time the gateway also waits for the scan of uploaded files; 0 without one.
    #[serde(default, skip_serializing_if = "no_wait")]
    pub file_scan_ms: u64,
}

fn no_wait(ms: &u64) -> bool {
    *ms == 0
}

impl Default for TimeoutsIr {
    fn default() -> Self {
        TimeoutsIr {
            message_timeout_ms: 200,
            request_cpu_budget_ms: 50,
            file_scan_ms: 0,
        }
    }
}

/// `audit`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditIr {
    /// Sampled allows per mille (0–1000).
    pub allow_sample_permille: u16,
    /// Log ≤ 32 bytes of the matched text through redaction.
    pub include_matched_snippet: bool,
}

/// A plugin object referenced by a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionRef {
    /// Plugin id.
    pub plugin: String,
    /// `EXTENSION` object.
    pub digest: Digest,
}
