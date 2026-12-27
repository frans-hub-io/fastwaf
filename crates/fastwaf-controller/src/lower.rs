//! Merged settings → `PolicyIr` (contract §4.2, §6.3): built-in defaults, unit conversion and
//! the controller's re-validation after merge (CEL cannot see merged results).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{
    BlockContentType, Diagnostic, Digest, MediaRange, Mode, RateLimitIr, RateLimitKey,
};
use fastwaf_glue::GlueSettings;
use fastwaf_ir::{
    BodyMode, CaseVariantKeys, DecompressionMode, ExclusionIr, FailureMode, Family, HeaderMatchIr,
    HeaderMatchType, MatchIr, OversizeAction, PatchStage, PathMatchIr, PathMatchType,
    PayloadCaptureIr, PolicyIr, PolicyOrigin, RateLimitOptionsIr, RegexEngine, ResponseBodyMode,
    ResponseIr, RuleIr, RuleSeverity, StaticAction, StaticMatchIr, StaticRuleIr, VirtualPatchIr,
};

use fastwaf_ir::plugins::ids;

use crate::crd::{
    BlockContentTypeSpec, BodyModeSpec, CaseVariantKeysSpec, DecompressionModeSpec,
    FailureModeSpec, FallbackKeySpec, ModeSpec, OversizeActionSpec, PatchStageSpec, PolicySettings,
    Quantity, SeveritySpec, StaticActionSpec, StaticMatchSpec, parse_duration_ms,
};
use crate::packs::{ResolvedPack, lower_packs};

/// Name of the embedded CRS rule set in `signatures.ruleSet`.
pub const BUILTIN_RULE_SET: &str = "crs-v4";

/// Compiled size limit of one `payloadCapture.neverFields` pattern, checked on `(?i:<pattern>)`:
/// the data plane compiles each pattern so, under the same limit (`fastwaf-dataplane`
/// `payload::NEVER_FIELD_SIZE_LIMIT`), so a pattern accepted here always compiles there.
const NEVER_FIELD_SIZE_LIMIT: usize = 1 << 16;

/// What [`lower`] needs besides the settings.
#[derive(Clone, Debug)]
pub struct LowerInput<'a> {
    /// Merged settings.
    pub settings: &'a PolicySettings,
    /// Contributing policies, most specific first.
    pub origins: Vec<PolicyOrigin>,
    /// `RULESET` object (built-in CRS plus user rule sets).
    pub rule_set: Digest,
    /// User rule sets with `stage: count`: their rules run as `count` patches.
    pub counted: &'a [CountedRules],
    /// `API_MODEL` object.
    pub api: Option<Digest>,
    /// Now (virtual patch expiry, pack `reviewBy` dates).
    pub now: DateTime<Utc>,
    /// Resolved CVE rule packs of `settings.virtualPatchRefs`.
    pub packs: &'a [ResolvedPack],
    /// CVE rule packs installed with FastWAF (empty when `cvePacks.default` is `off`).
    pub defaults: &'a [ResolvedPack],
    /// `PolicyIr.response` ([`crate::inspection::Built`]).
    pub response: Option<ResponseIr>,
    /// The data planes have the shared store of `rateLimits[].distributed`
    /// (`dataPlane.distributedRateLimits` of the controller configuration).
    pub distributed: bool,
}

/// The rules of a `FastWafRuleSet` of type `signatures` with `stage: count`.
#[derive(Clone, Debug)]
pub struct CountedRules {
    /// Rule set name.
    pub name: String,
    /// The rules.
    pub rules: std::sync::Arc<Vec<RuleIr>>,
}

/// A lowered policy and its warnings.
#[derive(Clone, Debug)]
pub struct Lowered {
    /// The IR.
    pub ir: PolicyIr,
    /// Warnings (expired patches, ...).
    pub warnings: Vec<Diagnostic>,
}

pub(crate) fn bad(pointer: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(codes::POLICY_INVALID, message)
        .with_source("policy")
        .with_pointer(pointer.to_owned())
}

/// Collects errors while settings are converted.
#[derive(Default)]
pub(crate) struct Ctx {
    pub(crate) errors: Vec<Diagnostic>,
}

impl Ctx {
    pub(crate) fn bytes(&mut self, q: &Option<Quantity>, pointer: &str, default: u64) -> u64 {
        match q {
            None => default,
            Some(q) => match q.bytes() {
                Some(v) => v,
                None => {
                    self.errors
                        .push(bad(pointer, "not a whole, non-negative quantity"));
                    default
                }
            },
        }
    }

    pub(crate) fn int<T: TryFrom<i64> + Copy>(
        &mut self,
        v: Option<i64>,
        pointer: &str,
        default: T,
    ) -> T {
        match v {
            None => default,
            Some(i) => match T::try_from(i) {
                Ok(x) => x,
                Err(_) => {
                    self.errors.push(bad(pointer, "out of range"));
                    default
                }
            },
        }
    }

    pub(crate) fn duration(&mut self, v: &Option<String>, pointer: &str, default: u64) -> u64 {
        match v {
            None => default,
            Some(s) => match parse_duration_ms(s) {
                Some(ms) => ms,
                None => {
                    self.errors
                        .push(bad(pointer, "not a duration in whole milliseconds"));
                    default
                }
            },
        }
    }
}

/// Lowers merged settings. Errors are `policy.invalid` diagnostics with a pointer into the
/// merged settings (`/bodyLimits/maxBodyBytes`), plus the IR's own checks.
pub fn lower(input: &LowerInput<'_>) -> Result<Lowered, Vec<Diagnostic>> {
    let s = input.settings;
    let mut cx = Ctx::default();
    let mut warnings = Vec::new();
    let mut ir = PolicyIr::with_defaults(input.rule_set);
    ir.origins = input.origins.clone();
    ir.api = input.api;
    ir.response = input.response.clone();
    ir.mode = match s.mode {
        None | Some(ModeSpec::EnforceKnown) => Mode::EnforceKnown,
        Some(ModeSpec::Monitor) => Mode::Monitor,
        Some(ModeSpec::Strict) => Mode::Strict,
    };
    ir.shadow = s.shadow.unwrap_or(false);
    ir.failure_mode = match s.failure_mode {
        None | Some(FailureModeSpec::FailClosed) => FailureMode::FailClosed,
        Some(FailureModeSpec::FailOpen) => FailureMode::FailOpen,
    };
    if let Some(b) = &s.block_response {
        ir.block_response.status = cx.int(b.status.map(i64::from), "/blockResponse/status", 403u16);
        ir.block_response.content_type = b.content_type.map(|c| match c {
            BlockContentTypeSpec::Json => BlockContentType::Json,
            BlockContentTypeSpec::Html => BlockContentType::Html,
            BlockContentTypeSpec::Text => BlockContentType::Text,
        });
        ir.block_response.body = b.body.clone();
        if let Some(body) = &b.body {
            let stripped = body.replace("{requestId}", "").replace("{status}", "");
            if has_placeholder(&stripped) {
                cx.errors.push(bad(
                    "/blockResponse/body",
                    "only {requestId} and {status} placeholders are allowed",
                ));
            }
        }
    }
    if let Some(b) = &s.body_limits {
        ir.body.max_body_bytes = cx.bytes(
            &b.max_body_bytes,
            "/bodyLimits/maxBodyBytes",
            ir.body.max_body_bytes,
        );
        ir.body.mode = match b.body_mode {
            None | Some(BodyModeSpec::BufferedPartial) => BodyMode::BufferedPartial,
            Some(BodyModeSpec::Streamed) => BodyMode::Streamed,
        };
        ir.body.oversize_action = match b.oversize_action {
            None | Some(OversizeActionSpec::Block) => OversizeAction::Block,
            Some(OversizeActionSpec::AllowUninspected) => {
                if b.oversize_comment.as_deref().is_none_or(str::is_empty) {
                    cx.errors.push(bad(
                        "/bodyLimits/oversizeComment",
                        "allowUninspected requires oversizeComment",
                    ));
                }
                OversizeAction::AllowUninspected
            }
        };
        if let Some(types) = &b.allowed_content_types {
            for (i, t) in types.iter().enumerate() {
                if MediaRange::parse(t).is_err() || t.contains(';') {
                    cx.errors.push(bad(
                        &format!("/bodyLimits/allowedContentTypes/{i}"),
                        "not a media range (type/subtype, type/*, type/*+suffix or */*)",
                    ));
                }
            }
            ir.body.allowed_content_types = types.iter().map(|t| t.to_ascii_lowercase()).collect();
        }
        if let Some(d) = &b.decompression {
            ir.body.decompression.mode = match d.mode {
                None | Some(DecompressionModeSpec::Decompress) => DecompressionMode::Decompress,
                Some(DecompressionModeSpec::Block) => DecompressionMode::Block,
                Some(DecompressionModeSpec::PassThrough) => DecompressionMode::PassThrough,
            };
            ir.body.decompression.max_bytes = cx.bytes(
                &d.max_bytes,
                "/bodyLimits/decompression/maxBytes",
                ir.body.decompression.max_bytes,
            );
            ir.body.decompression.max_ratio = cx.int(
                d.max_ratio,
                "/bodyLimits/decompression/maxRatio",
                ir.body.decompression.max_ratio,
            );
        }
    }
    if let Some(l) = &s.limits {
        let d = ir.limits.clone();
        ir.limits.max_headers = cx.int(l.max_headers, "/limits/maxHeaders", d.max_headers);
        ir.limits.max_header_bytes = cx.bytes(
            &l.max_header_bytes,
            "/limits/maxHeaderBytes",
            d.max_header_bytes,
        );
        ir.limits.max_total_header_bytes = cx.bytes(
            &l.max_total_header_bytes,
            "/limits/maxTotalHeaderBytes",
            d.max_total_header_bytes,
        );
        ir.limits.max_args = cx.int(l.max_args, "/limits/maxArgs", d.max_args);
        if let Some(j) = &l.json {
            ir.limits.json.max_depth =
                cx.int(j.max_depth, "/limits/json/maxDepth", d.json.max_depth);
            ir.limits.json.max_keys_per_object = cx.int(
                j.max_keys_per_object,
                "/limits/json/maxKeysPerObject",
                d.json.max_keys_per_object,
            );
            ir.limits.json.max_array_length = cx.int(
                j.max_array_length,
                "/limits/json/maxArrayLength",
                d.json.max_array_length,
            );
            ir.limits.json.max_string_bytes = cx.bytes(
                &j.max_string_bytes,
                "/limits/json/maxStringBytes",
                d.json.max_string_bytes,
            );
            ir.limits.json.case_variant_keys = j.case_variant_keys.map(|k| match k {
                CaseVariantKeysSpec::Ignore => CaseVariantKeys::Ignore,
                CaseVariantKeysSpec::Score => CaseVariantKeys::Score,
                CaseVariantKeysSpec::Reject => CaseVariantKeys::Reject,
            });
        }
        if let Some(m) = &l.multipart {
            ir.limits.multipart.max_parts = cx.int(
                m.max_parts,
                "/limits/multipart/maxParts",
                d.multipart.max_parts,
            );
            ir.limits.multipart.max_part_header_bytes = cx.bytes(
                &m.max_part_header_bytes,
                "/limits/multipart/maxPartHeaderBytes",
                d.multipart.max_part_header_bytes,
            );
            ir.limits.multipart.max_filename_bytes = cx.bytes(
                &m.max_filename_bytes,
                "/limits/multipart/maxFilenameBytes",
                d.multipart.max_filename_bytes,
            );
        }
    }
    if let Some(n) = &s.normalization {
        ir.normalization.strict = n.strict.unwrap_or(false);
    }
    if let Some(sig) = &s.signatures {
        if let Some(name) = &sig.rule_set
            && name != BUILTIN_RULE_SET
        {
            cx.errors.push(bad(
                "/signatures/ruleSet",
                format!("unknown embedded rule set {name:?}; available: {BUILTIN_RULE_SET}"),
            ));
        }
        let si = &mut ir.signatures;
        si.enabled = sig.enabled.unwrap_or(true);
        si.detection_pl = cx.int(
            sig.detection_paranoia,
            "/signatures/detectionParanoia",
            si.detection_pl,
        );
        si.blocking_pl = cx.int(
            sig.blocking_paranoia,
            "/signatures/blockingParanoia",
            si.blocking_pl,
        );
        si.threshold = cx.int(
            sig.inbound_threshold,
            "/signatures/inboundThreshold",
            si.threshold,
        );
        si.early_blocking = sig.early_blocking.unwrap_or(false);
        si.type_aware = sig.type_aware.unwrap_or(true);
        si.inspect_vendor_cookies = sig.inspect_vendor_cookies.unwrap_or(false);
        let mut families = BTreeMap::new();
        for (k, v) in sig.families.iter().flatten() {
            match parse_family(k) {
                Some(f) => {
                    families.insert(f, *v);
                }
                None => cx.errors.push(bad(
                    "/signatures/families",
                    format!("unknown rule family {k:?}"),
                )),
            }
        }
        si.families = families;
        si.disabled_rules = sig
            .disabled_rules
            .iter()
            .flatten()
            .cloned()
            .collect::<BTreeSet<_>>();
    }
    if let Some(o) = &s.openapi
        && let Some(v) = &o.violation_scores
    {
        let d = ir.violation_scores.clone();
        let vs = &mut ir.violation_scores;
        vs.undefined_endpoint = cx.int(
            v.undefined_endpoint,
            "/openapi/violationScores/undefinedEndpoint",
            d.undefined_endpoint,
        );
        vs.undefined_parameter = cx.int(
            v.undefined_parameter,
            "/openapi/violationScores/undefinedParameter",
            d.undefined_parameter,
        );
        vs.type_mismatch = cx.int(
            v.type_mismatch,
            "/openapi/violationScores/typeMismatch",
            d.type_mismatch,
        );
        vs.required_missing = cx.int(
            v.required_missing,
            "/openapi/violationScores/requiredMissing",
            d.required_missing,
        );
        vs.body_schema = cx.int(
            v.body_schema,
            "/openapi/violationScores/bodySchema",
            d.body_schema,
        );
        vs.content_type = cx.int(
            v.content_type,
            "/openapi/violationScores/contentType",
            d.content_type,
        );
        vs.auth_missing = cx.int(
            v.auth_missing,
            "/openapi/violationScores/authMissing",
            d.auth_missing,
        );
    }
    if let Some(o) = &s.openapi
        && let Some(actions) = &o.violation_actions
    {
        for (k, v) in actions {
            let pointer = format!("/openapi/violationActions/{k}");
            match (
                fastwaf_core::ViolationClass::parse(k),
                fastwaf_ir::ViolationAction::parse(v),
            ) {
                (Some(class), Some(action)) => {
                    ir.violation_actions.insert(class, action);
                }
                (None, _) => cx.errors.push(bad(
                    &pointer,
                    format!(
                        "unknown violation class {k:?} (one of {})",
                        fastwaf_core::ViolationClass::ALL
                            .iter()
                            .map(|c| c.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )),
                (_, None) => cx.errors.push(bad(
                    &pointer,
                    format!("unknown action {v:?} (block, log or ignore)"),
                )),
            }
        }
    }
    for (i, r) in s.static_rules.iter().flatten().enumerate() {
        let p = format!("/staticRules/{i}");
        let mut m = StaticMatchIr::default();
        if r.action != StaticActionSpec::Deny && r.r#match == StaticMatchSpec::default() {
            cx.errors.push(bad(
                &format!("{p}/match"),
                "actions allow and tag require at least one condition",
            ));
        }
        for (j, c) in r.r#match.source_cidrs.iter().enumerate() {
            match c.parse::<ipnet::IpNet>() {
                Ok(net) => m.source_cidrs.push(net),
                Err(_) => match c.parse::<std::net::IpAddr>() {
                    Ok(ip) => m.source_cidrs.push(ipnet::IpNet::from(ip)),
                    Err(_) => cx
                        .errors
                        .push(bad(&format!("{p}/match/sourceCIDRs/{j}"), "not a CIDR")),
                },
            }
        }
        m.methods = r
            .r#match
            .methods
            .iter()
            .map(|x| x.to_ascii_uppercase())
            .collect();
        for (j, pm) in r.r#match.paths.iter().enumerate() {
            let t = match pm.r#type.as_str() {
                "Exact" => PathMatchType::Exact,
                "PathPrefix" => PathMatchType::PathPrefix,
                "RegularExpression" => PathMatchType::RegularExpression,
                _ => {
                    cx.errors.push(bad(
                        &format!("{p}/match/paths/{j}/type"),
                        "unknown path match type",
                    ));
                    continue;
                }
            };
            m.paths.push(PathMatchIr {
                r#type: t,
                value: pm.value.clone(),
            });
        }
        for (j, hm) in r.r#match.headers.iter().enumerate() {
            let t = match hm.r#type.as_str() {
                "Exact" => HeaderMatchType::Exact,
                "RegularExpression" => HeaderMatchType::RegularExpression,
                _ => {
                    cx.errors.push(bad(
                        &format!("{p}/match/headers/{j}/type"),
                        "unknown header match type",
                    ));
                    continue;
                }
            };
            m.headers.push(HeaderMatchIr {
                r#type: t,
                name: hm.name.to_ascii_lowercase(),
                value: hm.value.clone(),
            });
        }
        ir.static_rules.push(StaticRuleIr {
            name: r.name.clone(),
            action: match r.action {
                StaticActionSpec::Deny => StaticAction::Deny,
                StaticActionSpec::Allow => StaticAction::Allow,
                StaticActionSpec::Tag => StaticAction::Tag,
            },
            comment: r.comment.clone(),
            tags: r.tags.clone().unwrap_or_default(),
            r#match: m,
        });
    }
    for (i, vp) in s.virtual_patches.iter().flatten().enumerate() {
        let p = format!("/virtualPatches/{i}");
        let expires = match &vp.expires {
            None => None,
            Some(e) => match DateTime::parse_from_rfc3339(e) {
                Ok(t) => Some(t.with_timezone(&Utc)),
                Err(_) => {
                    cx.errors
                        .push(bad(&format!("{p}/expires"), "not an RFC 3339 time"));
                    None
                }
            },
        };
        if expires.is_some_and(|t| t <= input.now) {
            warnings.push(
                Diagnostic::warning(
                    codes::POLICY_PATCH_EXPIRED,
                    format!("virtual patch {} expired; it no longer applies", vp.id),
                )
                .with_source("policy")
                .with_pointer(p.clone()),
            );
            continue;
        }
        let m: MatchIr = match serde_json::from_value(vp.rule.r#match.clone()) {
            Ok(m) => m,
            Err(_) => {
                cx.errors.push(bad(
                    &format!("{p}/rule/match"),
                    "match must have exactly one known operator",
                ));
                continue;
            }
        };
        ir.virtual_patches.push(VirtualPatchIr {
            id: vp.id.clone(),
            comment: vp.comment.clone(),
            owner: vp.owner.clone(),
            expires,
            stage: match vp.stage {
                None | Some(PatchStageSpec::Block) => PatchStage::Block,
                Some(PatchStageSpec::Count) => PatchStage::Count,
            },
            rule: RuleIr {
                id: vp.id.clone(),
                family: Family::Custom,
                paranoia: 1,
                severity: match vp.rule.severity {
                    None | Some(SeveritySpec::Critical) => RuleSeverity::Critical,
                    Some(SeveritySpec::Error) => RuleSeverity::Error,
                    Some(SeveritySpec::Warning) => RuleSeverity::Warning,
                    Some(SeveritySpec::Notice) => RuleSeverity::Notice,
                },
                targets: vp.rule.targets.clone(),
                transforms: vp.rule.transforms.clone(),
                r#match: m,
                tags: vec!["virtual-patch".to_owned()],
                engine: RegexEngine::Linear,
            },
            scope: None,
        });
    }
    let mut counted = Vec::new();
    for set in input.counted {
        for rule in set.rules.iter().filter(|r| {
            ir.signatures.enabled
                && r.paranoia <= ir.signatures.detection_pl
                && ir.signatures.families.get(&r.family) != Some(&false)
                && !ir.signatures.disabled_rules.contains(&r.id)
        }) {
            counted.push(VirtualPatchIr {
                id: rule.id.clone(),
                comment: format!("rule {} of rule set {} (count)", rule.id, set.name),
                owner: Some(format!("rules:{}", set.name)),
                expires: None,
                stage: PatchStage::Count,
                rule: rule.clone(),
                scope: None,
            });
        }
    }
    ir.virtual_patches.extend(counted);
    lower_packs(
        s,
        input.packs,
        input.defaults,
        input.now,
        &mut ir,
        &mut cx.errors,
        &mut warnings,
    );
    for (i, e) in s.exclusions.iter().flatten().enumerate() {
        let mut tags = e.tags.clone();
        for f in &e.families {
            if parse_family(f).is_none() {
                cx.errors.push(bad(
                    &format!("/exclusions/{i}/families"),
                    format!("unknown rule family {f:?}"),
                ));
            }
            tags.push(format!("family/{f}"));
        }
        if e.rule_ids.is_empty() && tags.is_empty() {
            cx.errors.push(bad(
                &format!("/exclusions/{i}"),
                "at least one of ruleIds, tags or families is required",
            ));
        }
        if e.operations.is_empty() && e.paths.is_empty() && e.fields.is_empty() {
            cx.errors.push(bad(
                &format!("/exclusions/{i}"),
                "at least one of operations, paths or fields is required",
            ));
        }
        ir.exclusions.push(ExclusionIr {
            name: e.name.clone(),
            comment: e.comment.clone(),
            rule_ids: e.rule_ids.clone(),
            tags,
            operations: e.operations.clone(),
            paths: e.paths.clone(),
            fields: e.fields.clone(),
        });
    }
    for (i, r) in s.rate_limits.iter().flatten().enumerate() {
        let p = format!("/rateLimits/{i}");
        let key = match r.key.as_str() {
            "clientIP" => RateLimitKey::ClientIp,
            "route" => RateLimitKey::Route,
            "clientIPAndRoute" => RateLimitKey::ClientIpAndRoute,
            "jwtClaim" | "apiKey" => {
                let named = r.identity.as_ref().filter(|i| {
                    if r.key == "apiKey" {
                        i.api_key.is_some()
                    } else {
                        i.jwt.is_some()
                    }
                });
                let Some(identity) = named else {
                    cx.errors.push(bad(
                        &format!("{p}/identity"),
                        "key jwtClaim requires identity.jwt, and key apiKey requires identity.apiKey",
                    ));
                    continue;
                };
                match identity.fallback_key {
                    None | Some(FallbackKeySpec::ClientIp) => RateLimitKey::ClientIp,
                    Some(FallbackKeySpec::Route) => RateLimitKey::Route,
                    Some(FallbackKeySpec::ClientIpAndRoute) => RateLimitKey::ClientIpAndRoute,
                }
            }
            _ => {
                cx.errors.push(bad(&format!("{p}/key"), "unknown key"));
                continue;
            }
        };
        let requests: u32 = cx.int(Some(r.requests), &format!("{p}/requests"), 1);
        let period_ms = cx.duration(&r.period, &format!("{p}/period"), 1000);
        if period_ms == 0 {
            cx.errors
                .push(bad(&format!("{p}/period"), "period must be at least 1ms"));
        }
        let burst: u32 = cx.int(r.burst, &format!("{p}/burst"), requests);
        let ignored = |field: &str, why: &str| {
            Diagnostic::warning(
                codes::POLICY_RATE_LIMIT_IGNORED,
                format!("rate limit {}: {field} is ignored: {why}", r.name),
            )
            .with_source("policy")
            .with_pointer(format!("{p}/{field}"))
        };
        if r.identity.is_some() && !matches!(r.key.as_str(), "jwtClaim" | "apiKey") {
            warnings.push(ignored(
                "identity",
                "it belongs to the keys jwtClaim and apiKey",
            ));
        }
        if r.distributed == Some(true) {
            if input.distributed {
                ir.rate_limit_options.insert(
                    r.name.clone(),
                    RateLimitOptionsIr {
                        backend: ids::VALKEY.to_owned(),
                    },
                );
            } else {
                warnings.push(ignored(
                    "distributed",
                    "the data plane has no shared store, so each pod counts on its own",
                ));
            }
        }
        ir.rate_limits.push(RateLimitIr {
            name: r.name.clone(),
            key,
            requests,
            period_ms,
            burst,
        });
    }
    if let Some(t) = &s.timeouts {
        ir.timeouts.message_timeout_ms = cx.duration(
            &t.message_timeout,
            "/timeouts/messageTimeout",
            ir.timeouts.message_timeout_ms,
        );
        ir.timeouts.request_cpu_budget_ms = cx.duration(
            &t.request_cpu_budget,
            "/timeouts/requestCpuBudget",
            ir.timeouts.request_cpu_budget_ms,
        );
    }
    if !(50..=5000).contains(&ir.timeouts.message_timeout_ms) {
        cx.errors.push(bad(
            "/timeouts/messageTimeout",
            "messageTimeout must be between 50ms and 5s",
        ));
    }
    if ir.timeouts.request_cpu_budget_ms == 0 {
        cx.errors.push(bad(
            "/timeouts/requestCpuBudget",
            "requestCpuBudget must be at least 1ms",
        ));
    }
    if let Some(a) = &s.audit {
        ir.audit.allow_sample_permille =
            cx.int(a.allow_sample_permille, "/audit/allowSamplePermille", 0u16);
    }
    if let Some(pc) = s
        .payload_capture
        .as_ref()
        .filter(|p| p.enabled == Some(true))
    {
        let max_bytes = cx.int(pc.max_bytes, "/payloadCapture/maxBytes", 128u16);
        if !(32..=256).contains(&max_bytes) {
            cx.errors
                .push(bad("/payloadCapture/maxBytes", "maxBytes must be 32..256"));
        }
        let max_snippets = cx.int(pc.max_snippets, "/payloadCapture/maxSnippets", 2u8);
        if !(1..=4).contains(&max_snippets) {
            cx.errors.push(bad(
                "/payloadCapture/maxSnippets",
                "maxSnippets must be 1..4",
            ));
        }
        let never_fields = pc.never_fields.clone().unwrap_or_default();
        if never_fields.len() > 32 || never_fields.iter().any(|f| f.is_empty() || f.len() > 128) {
            cx.errors.push(bad(
                "/payloadCapture/neverFields",
                "at most 32 patterns of 1 to 128 bytes",
            ));
        }
        for (i, f) in never_fields.iter().enumerate() {
            let at = format!("/payloadCapture/neverFields/{i}");
            if let Err(e) = regex::RegexBuilder::new(f)
                .size_limit(NEVER_FIELD_SIZE_LIMIT)
                .build()
            {
                cx.errors
                    .push(bad(&at, format!("not a regular expression: {e}")));
            } else if let Err(e) = regex::RegexBuilder::new(&format!("(?i:{f})"))
                .size_limit(NEVER_FIELD_SIZE_LIMIT)
                .build()
            {
                cx.errors.push(bad(
                    &at,
                    format!("too large once case-insensitive, as the data plane matches it: {e}"),
                ));
            }
        }
        ir.payload_capture = Some(PayloadCaptureIr {
            max_bytes,
            max_snippets,
            key_id: pc.key_id.clone(),
            never_fields,
        });
    }
    cx.errors
        .extend(ir.validate().into_iter().filter(Diagnostic::is_error));
    if cx.errors.is_empty() {
        Ok(Lowered { ir, warnings })
    } else {
        Err(cx.errors)
    }
}

fn has_placeholder(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'{' {
            let mut j = i + 1;
            if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j < b.len() && b[j] == b'}' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// A rule family by its CRD spelling.
pub fn parse_family(s: &str) -> Option<Family> {
    Family::ALL.into_iter().find(|f| f.as_str() == s)
}

/// Gateway-facing settings of an effective policy (glue input, before the ADR-19 union).
pub fn glue_settings(ir: &PolicyIr) -> GlueSettings {
    let body_targets = ir
        .virtual_patches
        .iter()
        .any(|p| p.rule.targets.iter().any(|t| reads_body(t)));
    let needs = crate::inspection::needs(ir);
    GlueSettings {
        fail_open: ir.failure_mode == FailureMode::FailOpen,
        message_timeout: Duration::from_millis(
            ir.timeouts.message_timeout_ms + ir.timeouts.file_scan_ms,
        ),
        body_mode: ir.body.mode,
        max_body_bytes: ir.body.max_body_bytes,
        request_body: ir.signatures.enabled
            || ir.api.is_some()
            || body_targets
            || needs.request_body,
        response_headers: needs.response_headers,
        response_body: needs.response_body,
        max_response_body_bytes: ir
            .response
            .as_ref()
            .filter(|r| r.body_mode == ResponseBodyMode::Buffered)
            .map_or(0, |r| r.max_body_bytes),
        shadow: ir.shadow,
    }
}

/// True when a rule target reads the request body (`body.*`, `multipart.*`). A target that
/// does not parse counts as reading the body, so an unknown spelling never makes a gateway
/// drop the body.
fn reads_body(target: &str) -> bool {
    match fastwaf_rules::Target::parse(target) {
        Some(t) => !t.negated && t.kind.location() == fastwaf_core::Location::Body,
        None => true,
    }
}

/// The installation's baseline policy (ADR-07): signatures PL1, default limits, no OpenAPI,
/// `failClosed`.
pub fn baseline_policy(rule_set: Digest) -> PolicyIr {
    PolicyIr::with_defaults(rule_set)
}

/// The baseline policy with the installed CVE rule packs (unmapped requests get them too).
pub fn baseline_with_packs(
    rule_set: Digest,
    defaults: &[ResolvedPack],
    now: DateTime<Utc>,
) -> PolicyIr {
    let mut ir = baseline_policy(rule_set);
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    lower_packs(
        &PolicySettings::default(),
        &[],
        defaults,
        now,
        &mut ir,
        &mut errors,
        &mut warnings,
    );
    ir
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{
        BodyLimitsSpec, ExclusionSpec, PatchRuleSpec, SignaturesSpec, TimeoutsSpec,
        VirtualPatchSpec,
    };

    fn input(s: &PolicySettings) -> LowerInput<'_> {
        LowerInput {
            settings: s,
            origins: Vec::new(),
            rule_set: Digest::sha256(b"rules"),
            api: None,
            now: DateTime::parse_from_rfc3339("2026-12-12T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            counted: &[],
            packs: &[],
            defaults: &[],
            response: None,
            distributed: false,
        }
    }

    #[test]
    fn defaults_match_the_builtin_policy() {
        let s = PolicySettings::default();
        let l = lower(&input(&s)).unwrap();
        assert_eq!(l.ir, PolicyIr::with_defaults(Digest::sha256(b"rules")));
    }

    #[test]
    fn payload_capture_lowers_only_when_enabled() {
        let pc = |enabled: bool, never: Vec<String>| PolicySettings {
            payload_capture: Some(crate::crd::PayloadCaptureSpec {
                enabled: Some(enabled),
                max_snippets: Some(3),
                key_id: Some("0123456789abcdef".into()),
                never_fields: Some(never),
                ..Default::default()
            }),
            ..Default::default()
        };
        let off = lower(&input(&pc(false, vec![]))).unwrap();
        assert!(off.ir.payload_capture.is_none());
        let on = lower(&input(&pc(true, vec!["^email$".into()]))).unwrap();
        assert_eq!(
            on.ir.payload_capture,
            Some(fastwaf_ir::PayloadCaptureIr {
                max_bytes: 128,
                max_snippets: 3,
                key_id: Some("0123456789abcdef".into()),
                never_fields: vec!["^email$".into()],
            })
        );
        let bad = lower(&input(&pc(true, vec!["(".into()]))).unwrap_err();
        assert!(
            bad.iter()
                .any(|d| d.message.contains("not a regular expression")),
            "{bad:?}"
        );
        let big = lower(&input(&pc(true, vec!["^ssn$".into(), "k{500}".into()]))).unwrap_err();
        assert!(
            big.iter().any(
                |d| d.pointer.as_deref() == Some("/payloadCapture/neverFields/1")
                    && d.message.contains("case-insensitive")
            ),
            "{big:?}"
        );
    }

    #[test]
    fn violation_actions_lower_by_class() {
        let mut s = PolicySettings {
            openapi: Some(crate::crd::OpenApiSpec {
                violation_actions: Some(std::collections::BTreeMap::from([
                    ("undefinedEndpoint".to_owned(), "block".to_owned()),
                    ("authMissing".to_owned(), "ignore".to_owned()),
                ])),
                ..Default::default()
            }),
            ..Default::default()
        };
        let l = lower(&input(&s)).unwrap();
        assert_eq!(
            l.ir.violation_actions,
            std::collections::BTreeMap::from([
                (
                    fastwaf_core::ViolationClass::UndefinedEndpoint,
                    fastwaf_ir::ViolationAction::Block
                ),
                (
                    fastwaf_core::ViolationClass::AuthMissing,
                    fastwaf_ir::ViolationAction::Ignore
                ),
            ])
        );
        let json = String::from_utf8(fastwaf_ir::to_canonical_vec(&l.ir).unwrap()).unwrap();
        assert!(
            json.contains(
                r#""violationActions":{"authMissing":"ignore","undefinedEndpoint":"block"}"#
            ),
            "{json}"
        );
        let plain = String::from_utf8(
            fastwaf_ir::to_canonical_vec(&PolicyIr::with_defaults(Digest::sha256(b"rules")))
                .unwrap(),
        )
        .unwrap();
        assert!(
            !plain.contains("violationActions"),
            "digests of policies without actions stay the same"
        );
        s.openapi.as_mut().unwrap().violation_actions = Some(std::collections::BTreeMap::from([(
            "unknownClass".to_owned(),
            "block".to_owned(),
        )]));
        let e = lower(&input(&s)).unwrap_err();
        assert!(e[0].message.contains("unknown violation class"), "{e:?}");
    }

    #[test]
    fn only_a_deny_rule_may_have_no_condition() {
        for (action, ok) in [
            (StaticActionSpec::Deny, true),
            (StaticActionSpec::Allow, false),
            (StaticActionSpec::Tag, false),
        ] {
            let s = PolicySettings {
                static_rules: Some(vec![crate::crd::StaticRuleSpec {
                    name: "all".into(),
                    comment: "test".into(),
                    tags: (action == StaticActionSpec::Tag).then(|| vec!["a".into()]),
                    action,
                    ..Default::default()
                }]),
                ..Default::default()
            };
            let r = lower(&input(&s));
            assert_eq!(r.is_ok(), ok, "{action:?}");
            if let Err(e) = r {
                assert_eq!(e[0].pointer.as_deref(), Some("/staticRules/0/match"));
            }
        }
    }

    #[test]
    fn example_lowers() {
        let yaml = include_str!("../tests/data/orders-api.yaml");
        let p: crate::crd::FastWafPolicy = serde_saphyr::from_str(yaml).unwrap();
        let mut d = p.spec.defaults.unwrap();
        d.openapi = None;
        d.virtual_patches.as_mut().unwrap()[0].expires = Some("2027-01-31T00:00:00Z".into());
        let l = lower(&input(&d)).unwrap();
        assert_eq!(l.ir.body.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(l.ir.signatures.detection_pl, 2);
        assert_eq!(l.ir.static_rules.len(), 2);
        assert_eq!(l.ir.virtual_patches.len(), 1);
        assert_eq!(l.ir.rate_limits[0].period_ms, 1000);
        assert_eq!(l.ir.limits.max_header_bytes, 8 * 1024);
        let gs = glue_settings(&l.ir);
        assert_eq!(gs.max_body_bytes, 2 * 1024 * 1024);
        assert!(!gs.fail_open);
    }

    #[test]
    fn rate_limits_lower_with_defaults_and_warnings() {
        use crate::crd::RateLimitSpec;
        let s = PolicySettings {
            rate_limits: Some(vec![
                RateLimitSpec {
                    name: "per-client".into(),
                    key: "clientIP".into(),
                    requests: 10,
                    ..Default::default()
                },
                RateLimitSpec {
                    name: "per-route".into(),
                    key: "route".into(),
                    requests: 600,
                    period: Some("1m".into()),
                    burst: Some(50),
                    identity: Some(sub_claim()),
                    distributed: Some(true),
                },
            ]),
            ..Default::default()
        };
        let l = lower(&input(&s)).unwrap();
        assert_eq!(
            l.ir.rate_limits,
            vec![
                RateLimitIr {
                    name: "per-client".into(),
                    key: RateLimitKey::ClientIp,
                    requests: 10,
                    period_ms: 1000,
                    burst: 10,
                },
                RateLimitIr {
                    name: "per-route".into(),
                    key: RateLimitKey::Route,
                    requests: 600,
                    period_ms: 60_000,
                    burst: 50,
                },
            ]
        );
        let ptrs: Vec<(&str, Option<&str>)> = l
            .warnings
            .iter()
            .map(|w| (w.code, w.pointer.as_deref()))
            .collect();
        assert_eq!(
            ptrs,
            vec![
                (
                    codes::POLICY_RATE_LIMIT_IGNORED,
                    Some("/rateLimits/1/identity")
                ),
                (
                    codes::POLICY_RATE_LIMIT_IGNORED,
                    Some("/rateLimits/1/distributed")
                ),
            ]
        );
        let s = PolicySettings {
            rate_limits: Some(vec![RateLimitSpec {
                name: "per-user".into(),
                key: "jwtClaim".into(),
                requests: 10,
                identity: Some(sub_claim()),
                ..Default::default()
            }]),
            ..Default::default()
        };
        let l = lower(&input(&s)).unwrap();
        assert_eq!(l.ir.rate_limits[0].key, RateLimitKey::ClientIpAndRoute);
    }

    fn sub_claim() -> crate::crd::RateLimitIdentitySpec {
        serde_json::from_value(serde_json::json!({
            "jwt": {"claim": "sub", "jwks": {"inline": "{\"keys\": []}"}},
            "fallbackKey": "clientIPAndRoute"
        }))
        .unwrap()
    }

    #[test]
    fn errors_have_pointers() {
        let s = PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                max_body_bytes: Some(Quantity::Str("64Mi".into())),
                ..Default::default()
            }),
            shadow: Some(true),
            timeouts: Some(TimeoutsSpec {
                request_cpu_budget: Some("0ms".into()),
                ..Default::default()
            }),
            signatures: Some(SignaturesSpec {
                rule_set: Some("other".into()),
                ..Default::default()
            }),
            exclusions: Some(vec![ExclusionSpec {
                name: "x".into(),
                comment: "c".into(),
                ..Default::default()
            }]),
            ..Default::default()
        };
        let errs = lower(&input(&s)).unwrap_err();
        let pointers: Vec<&str> = errs.iter().filter_map(|d| d.pointer.as_deref()).collect();
        for want in [
            "/timeouts/requestCpuBudget",
            "/signatures/ruleSet",
            "/exclusions/0",
            "/shadow",
            "/body/maxBodyBytes",
        ] {
            assert!(pointers.contains(&want), "{want} missing in {pointers:?}");
        }
    }

    #[test]
    fn content_types_and_case_variant_keys_lower() {
        let s = PolicySettings {
            body_limits: Some(crate::crd::BodyLimitsSpec {
                allowed_content_types: Some(vec![
                    "Application/JSON".into(),
                    "application/*+json".into(),
                    "text/*".into(),
                ]),
                ..Default::default()
            }),
            limits: Some(crate::crd::LimitsSpec {
                json: Some(crate::crd::JsonLimitsSpec {
                    case_variant_keys: Some(CaseVariantKeysSpec::Ignore),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let l = lower(&input(&s)).unwrap();
        assert_eq!(
            l.ir.body.allowed_content_types,
            ["application/json", "application/*+json", "text/*"]
        );
        assert_eq!(
            l.ir.limits.json.case_variant_keys,
            Some(CaseVariantKeys::Ignore)
        );
        let none = lower(&input(&PolicySettings::default())).unwrap();
        assert!(none.ir.body.allowed_content_types.is_empty());
        assert_eq!(none.ir.limits.json.case_variant_keys, None);
    }

    #[test]
    fn bad_content_types_have_pointers() {
        let s = PolicySettings {
            body_limits: Some(crate::crd::BodyLimitsSpec {
                allowed_content_types: Some(vec![
                    "text/plain".into(),
                    "json".into(),
                    "text/plain; charset=utf-8".into(),
                    "*/json".into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let errs = lower(&input(&s)).unwrap_err();
        let pointers: Vec<&str> = errs.iter().filter_map(|d| d.pointer.as_deref()).collect();
        assert_eq!(
            pointers,
            [
                "/bodyLimits/allowedContentTypes/1",
                "/bodyLimits/allowedContentTypes/2",
                "/bodyLimits/allowedContentTypes/3"
            ]
        );
    }

    #[test]
    fn expired_patches_drop_with_a_warning() {
        let s = PolicySettings {
            virtual_patches: Some(vec![VirtualPatchSpec {
                id: "vp-1".into(),
                comment: "c".into(),
                expires: Some("2026-01-01T00:00:00Z".into()),
                rule: PatchRuleSpec {
                    targets: vec!["body.names".into()],
                    r#match: serde_json::json!({"contains": "x"}),
                    ..Default::default()
                },
                ..Default::default()
            }]),
            ..Default::default()
        };
        let l = lower(&input(&s)).unwrap();
        assert!(l.ir.virtual_patches.is_empty());
        assert_eq!(l.warnings[0].code, codes::POLICY_PATCH_EXPIRED);
    }

    #[test]
    fn placeholders() {
        assert!(has_placeholder("x {foo} y"));
        assert!(!has_placeholder(r#"{"error":"blocked"}"#));
        assert!(!has_placeholder("{1}"));
    }
}
