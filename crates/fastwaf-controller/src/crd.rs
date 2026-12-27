//! `FastWafPolicy` (`fastwaf.franshub.io/v1beta1`, contract §6).
//!
//! Every settings field is optional so that the GEP-713 merge (§6.4) can tell "not set" from
//! "set to the default"; built-in defaults are applied after the merge ([`crate::lower`]).
//! Schema validation and CEL rules (`x-kubernetes-validations`) follow §6.3 and §14; the
//! controller re-validates the merged result because CEL cannot see across policies.

mod inspection;

pub use inspection::*;

use std::borrow::Cow;
use std::collections::BTreeMap;

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::CustomResource;
use kube::core::CustomResourceExt;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// API group.
pub const GROUP: &str = "fastwaf.franshub.io";
/// API version.
pub const VERSION: &str = "v1beta1";
/// `apiVersion`.
pub const API_VERSION: &str = "fastwaf.franshub.io/v1beta1";
/// Kind.
pub const KIND: &str = "FastWafPolicy";
/// Default controller name (`status.ancestors[].controllerName`).
pub const CONTROLLER_NAME: &str = "fastwaf.franshub.io/controller";

/// `FastWafPolicy` spec.
#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "fastwaf.franshub.io",
    version = "v1beta1",
    kind = "FastWafPolicy",
    plural = "fastwafpolicies",
    shortname = "fwp",
    category = "gateway-api",
    category = "fastwaf",
    namespaced,
    status = "FastWafPolicyStatus",
    label("gateway.networking.k8s.io/policy", "inherited"),
    printcolumn = r#"{"name":"Mode","type":"string","jsonPath":".spec.defaults.mode"}"#,
    printcolumn = r#"{"name":"Accepted","type":"string","jsonPath":".status.ancestors[0].conditions[?(@.type==\"Accepted\")].status"}"#,
    printcolumn = r#"{"name":"Programmed","type":"string","jsonPath":".status.ancestors[0].conditions[?(@.type==\"fastwaf.franshub.io/Programmed\")].status"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.defaults) || has(self.overrides)", "message": "defaults or overrides is required"}
]))]
pub struct FastWafPolicySpec {
    /// Targets: Gateways (or one listener with `sectionName`), HTTPRoutes and GRPCRoutes (or
    /// one named rule with `sectionName`), in the policy's namespace.
    #[schemars(length(min = 1, max = 16))]
    #[schemars(extend("x-kubernetes-validations" = [{
        "rule": "self.all(a, self.exists_one(b, a.kind == b.kind && a.name == b.name && (has(a.sectionName) ? a.sectionName : '') == (has(b.sectionName) ? b.sectionName : '')))",
        "message": "targetRefs must be unique by kind, name and sectionName"
    }]))]
    pub target_refs: Vec<PolicyTargetRef>,
    /// Settings that more specific policies may override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<PolicySettings>,
    /// Settings that win over every more specific policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overrides: Option<PolicySettings>,
}

/// One `targetRefs[]` entry (GEP-713 `LocalPolicyTargetReferenceWithSectionName`).
#[derive(
    Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTargetRef {
    /// `gateway.networking.k8s.io`.
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self == 'gateway.networking.k8s.io'", "message": "group must be gateway.networking.k8s.io"}]))]
    #[schemars(length(max = 253))]
    pub group: String,
    /// `Gateway`, `HTTPRoute` or `GRPCRoute`.
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self in ['Gateway', 'HTTPRoute', 'GRPCRoute']", "message": "kind must be Gateway, HTTPRoute or GRPCRoute"}]))]
    #[schemars(length(min = 1, max = 63))]
    pub kind: String,
    /// Target name.
    #[schemars(length(min = 1, max = 253))]
    #[schemars(regex(
        pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
    ))]
    pub name: String,
    /// Listener name (Gateway) or rule name (route).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 253))]
    #[schemars(regex(
        pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
    ))]
    pub section_name: Option<String>,
}

/// A Kubernetes quantity: an integer or a quantity string (`2Mi`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Quantity {
    /// Plain integer.
    Int(i64),
    /// Quantity string.
    Str(String),
}

impl JsonSchema for Quantity {
    fn schema_name() -> Cow<'static, str> {
        "Quantity".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"x-kubernetes-int-or-string": true})
    }
}

impl Quantity {
    /// Value in bytes, `None` when malformed, negative, fractional or too large.
    pub fn bytes(&self) -> Option<u64> {
        match self {
            Quantity::Int(i) => u64::try_from(*i).ok(),
            Quantity::Str(s) => parse_quantity(s),
        }
    }
}

/// Parses a Kubernetes quantity into a whole number (binary and decimal suffixes, exponents).
pub fn parse_quantity(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '+'))
        .unwrap_or(s.len());
    let (num, suffix) = s.split_at(split);
    let num = num.strip_prefix('+').unwrap_or(num);
    let (int_part, frac_part) = num.split_once('.').unwrap_or((num, ""));
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (mult_num, mult_den): (u128, u128) = match suffix {
        "" => (1, 1),
        "Ki" => (1 << 10, 1),
        "Mi" => (1 << 20, 1),
        "Gi" => (1 << 30, 1),
        "Ti" => (1 << 40, 1),
        "Pi" => (1 << 50, 1),
        "Ei" => (1 << 60, 1),
        "m" => (1, 1000),
        "k" => (1_000, 1),
        "M" => (1_000_000, 1),
        "G" => (1_000_000_000, 1),
        "T" => (1_000_000_000_000, 1),
        "P" => (1_000_000_000_000_000, 1),
        "E" => (1_000_000_000_000_000_000, 1),
        e if e.starts_with(['e', 'E']) => {
            let exp: u32 = e[1..].parse().ok()?;
            if exp > 18 {
                return None;
            }
            (10u128.pow(exp), 1)
        }
        _ => return None,
    };
    if frac_part.len() > 18 || int_part.len() > 20 {
        return None;
    }
    let int: u128 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let frac: u128 = if frac_part.is_empty() {
        0
    } else {
        frac_part.parse().ok()?
    };
    let scale = 10u128.pow(frac_part.len() as u32);
    let numerator = (int * scale + frac).checked_mul(mult_num)?;
    let denominator = scale * mult_den;
    if numerator % denominator != 0 {
        return None;
    }
    u64::try_from(numerator / denominator).ok()
}

/// Parses a Kubernetes/Go duration string (`200ms`, `1m30s`) into milliseconds; sub-millisecond
/// remainders are rejected.
pub fn parse_duration_ms(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_us: u128 = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        let num = &s[start..i];
        if num.is_empty() {
            return None;
        }
        let ustart = i;
        while i < bytes.len() && !(bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        let unit_us: u128 = match &s[ustart..i] {
            "us" | "µs" => 1,
            "ms" => 1_000,
            "s" => 1_000_000,
            "m" => 60_000_000,
            "h" => 3_600_000_000,
            _ => return None,
        };
        let (ip, fp) = num.split_once('.').unwrap_or((num, ""));
        if fp.len() > 9 || ip.len() > 12 || (ip.is_empty() && fp.is_empty()) {
            return None;
        }
        let ipv: u128 = if ip.is_empty() { 0 } else { ip.parse().ok()? };
        let fpv: u128 = if fp.is_empty() { 0 } else { fp.parse().ok()? };
        let scale = 10u128.pow(fp.len() as u32);
        let us = (ipv * scale + fpv) * unit_us;
        if !us.is_multiple_of(scale) {
            return None;
        }
        total_us += us / scale;
    }
    if !total_us.is_multiple_of(1000) {
        return None;
    }
    u64::try_from(total_us / 1000).ok()
}

/// Policy settings, used for both `defaults` and `overrides` (§6.3).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicySettings {
    /// `Monitor` (record what would be blocked), `Shadow` (as `Monitor`, but the client never waits for the inspection), `EnforceKnown` (default) or `Strict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeSpec>,
    /// `FailClosed` (default) or `FailOpen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_mode: Option<FailureModeSpec>,
    /// Block response (status 400–499, ADR-34).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_response: Option<BlockResponseSpec>,
    /// Body limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_limits: Option<BodyLimitsSpec>,
    /// Header, argument, JSON and multipart limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitsSpec>,
    /// Path normalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalization: Option<NormalizationSpec>,
    /// Signature (rule set) settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<SignaturesSpec>,
    /// Positive model from OpenAPI specs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openapi: Option<OpenApiSpec>,
    /// Static allow, deny and tag rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 256))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub static_rules: Option<Vec<StaticRuleSpec>>,
    /// Virtual patches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 256))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["id"]))]
    pub virtual_patches: Option<Vec<VirtualPatchSpec>>,
    /// CVE rule packs (`FastWafRuleSet` objects of type `virtualPatches`) loaded into the
    /// virtual-patch stage: a single hit blocks, before routing, and no signature tuning mutes
    /// them (≤ 16, unique by `name`). Another namespace needs a ReferenceGrant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub virtual_patch_refs: Option<Vec<ObjectRef>>,
    /// Turns off whole packs or single pack rules (the only way to skip a pack rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_patch_overrides: Option<VirtualPatchOverridesSpec>,
    /// Apply the CVE rule packs installed with FastWAF (default `true`). `false` leaves out
    /// every installed pack that `virtualPatchRefs` does not name; a more specific level
    /// replaces the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_patch_defaults: Option<bool>,
    /// Rule exclusions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 512))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub exclusions: Option<Vec<ExclusionSpec>>,
    /// Local rate limits, checked before route matching and signatures (429 with `Retry-After`). Each data-plane pod counts on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub rate_limits: Option<Vec<RateLimitSpec>>,
    /// Timeouts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeouts: Option<TimeoutsSpec>,
    /// Audit sampling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditSpec>,
    /// Response inspection: validation against the OpenAPI documents, data-loss
    /// prevention, error details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_inspection: Option<ResponseInspectionSpec>,
    /// GraphQL, gRPC, WebSocket and AI traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<ProtocolsSpec>,
    /// Actions for client addresses on reputation lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_reputation: Option<IpReputationSpec>,
    /// Rules on the country and the network (autonomous system) of the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoSpec>,
    /// Rules on the TLS fingerprint of the client. Only FastWAF's own gateway knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<TlsFingerprintSpec>,
    /// Limits on failed logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_protection: Option<LoginProtectionSpec>,
    /// Endpoints that take only requests signed by their sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhooks: Option<WebhooksSpec>,
    /// The scripts that pages, such as the checkout, may carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_scripts: Option<PageScriptsSpec>,
    /// Records the endpoints of the API from its traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_discovery: Option<ApiDiscoverySpec>,
    /// Sends uploaded files to the scanner of the installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_scan: Option<FileScanSpec>,
    /// How FastWAF knows who sends a request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_identity: Option<CallerIdentitySpec>,
    /// What a caller may reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_control: Option<AccessControlSpec>,
    /// Refuses requests that another site makes a browser send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<CsrfSpec>,
    /// Headers of responses that tell the browser to protect the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_headers: Option<SecurityHeadersSpec>,
    /// Rules for automated clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_protection: Option<BotProtectionSpec>,
    /// Adaptive layer-7 protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ddos_protection: Option<DdosProtectionSpec>,
    /// Encrypted payload capture (Enterprise `events.payloadCapture`, off by default): for a
    /// blocked or logged request, a short snippet around a finding's match is sealed for the
    /// installation's public key; only the holder of the private key can read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_capture: Option<PayloadCaptureSpec>,
}

/// `payloadCapture` (Enterprise `events.payloadCapture`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.enabled)", "message": "enabled is required"}
]))]
pub struct PayloadCaptureSpec {
    /// Capture on. Required, so that nobody records request data by accident. A Gateway-level `overrides.payloadCapture.enabled:
    /// false` turns it off for every route below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Most bytes per snippet, 32–256 (default 128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 32, max = 256))]
    pub max_bytes: Option<i64>,
    /// Most snippets per event, 1–4 (default 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4))]
    pub max_snippets: Option<i64>,
    /// Key id of an installation key allowed for this namespace (default: the active key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9a-f]{16}$"))]
    pub key_id: Option<String>,
    /// Extra field-name patterns never captured (regular expressions, case-insensitive; on top
    /// of the built-in list). Lists of all levels are joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 32))]
    #[schemars(inner(length(min = 1, max = 128)))]
    pub never_fields: Option<Vec<String>>,
}

/// Policy mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum ModeSpec {
    /// Never blocks.
    Monitor,
    /// Never blocks and never makes the client wait for the inspection.
    Shadow,
    /// Blocks violations on known routes.
    EnforceKnown,
    /// Unknown routes and parameters are violations too.
    Strict,
}

/// Failure mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum FailureModeSpec {
    /// 503 on internal failure.
    FailClosed,
    /// Allow on internal failure.
    FailOpen,
}

/// `blockResponse`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.body) || has(self.contentType)", "message": "body requires contentType"},
    {"rule": "!has(self.body) || !self.body.replace('{requestId}', '').replace('{status}', '').matches('\\\\{[A-Za-z_][A-Za-z0-9_]*\\\\}')", "message": "only {requestId} and {status} placeholders are allowed"}
]))]
pub struct BlockResponseSpec {
    /// HTTP status, 400–499 (default 403).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 400, max = 499))]
    pub status: Option<i32>,
    /// `JSON`, `HTML` or `Text`; omitted = problem+json or an HTML page by `Accept`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<BlockContentTypeSpec>,
    /// Body template (≤ 8 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 8192))]
    pub body: Option<String>,
}

/// Block response content type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum BlockContentTypeSpec {
    /// `application/json`.
    #[serde(rename = "JSON")]
    Json,
    /// `text/html`.
    #[serde(rename = "HTML")]
    Html,
    /// `text/plain`.
    Text,
}

/// `bodyLimits`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.oversizeAction) || self.oversizeAction != 'AllowUninspected' || (has(self.oversizeComment) && self.oversizeComment.size() > 0)", "message": "oversizeAction AllowUninspected requires oversizeComment"},
    {"rule": "!has(self.maxBodyBytes) || (type(self.maxBodyBytes) == int ? (self.maxBodyBytes >= 1024 && self.maxBodyBytes <= 16777216) : (isQuantity(self.maxBodyBytes) && quantity(self.maxBodyBytes).compareTo(quantity('1Ki')) >= 0 && quantity(self.maxBodyBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxBodyBytes must be between 1Ki and 16Mi"},
    {"rule": "!has(self.allowedContentTypes) || self.allowedContentTypes.all(t, t.matches('^([A-Za-z0-9!#$&^_.+-]+/([A-Za-z0-9!#$&^_.+-]+|[*]|[*][+][A-Za-z0-9!#$&^_.+-]+)|[*]/[*])$'))", "message": "allowedContentTypes entries must be type/subtype, type/*, type/*+suffix or */*"}
]))]
pub struct BodyLimitsSpec {
    /// Largest inspected body, 1Ki–16Mi (default 1Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<Quantity>,
    /// `BufferedPartial` (default) or `Streamed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_mode: Option<BodyModeSpec>,
    /// `Block` (413, default) or `AllowUninspected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversize_action: Option<OversizeActionSpec>,
    /// Why uninspected bodies are allowed (required with `AllowUninspected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 1024))]
    pub oversize_comment: Option<String>,
    /// Decompression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompression: Option<DecompressionSpec>,
    /// Media ranges a request body's `Content-Type` must match when no OpenAPI operation
    /// declares the body's types: `type/subtype`, `type/*`, `type/*+suffix` or `*/*`, at most 32.
    /// Replaces the built-in list (form, multipart, JSON, XML, SOAP, gRPC, NDJSON, text/plain) as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 32))]
    #[schemars(inner(length(min = 3, max = 255)))]
    pub allowed_content_types: Option<Vec<String>>,
}

/// Body mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum BodyModeSpec {
    /// Buffered up to the limit.
    BufferedPartial,
    /// Streamed chunks.
    Streamed,
}

/// Oversize action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum OversizeActionSpec {
    /// 413.
    Block,
    /// Allowed uninspected and logged.
    AllowUninspected,
}

/// `bodyLimits.decompression`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxBytes) || (type(self.maxBytes) == int ? self.maxBytes >= 1 : (isQuantity(self.maxBytes) && quantity(self.maxBytes).isGreaterThan(quantity('0'))))", "message": "maxBytes must be a positive integer or quantity"}
]))]
pub struct DecompressionSpec {
    /// `Decompress` (default), `Block` or `PassThrough`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<DecompressionModeSpec>,
    /// Largest decompressed size (default 8Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<Quantity>,
    /// Largest decompression ratio (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000))]
    pub max_ratio: Option<i64>,
}

/// Decompression mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum DecompressionModeSpec {
    /// Decompress and inspect.
    Decompress,
    /// Block compressed bodies.
    Block,
    /// Pass compressed bodies uninspected.
    PassThrough,
}

/// `limits`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxHeaderBytes) || (type(self.maxHeaderBytes) == int ? self.maxHeaderBytes >= 1 : (isQuantity(self.maxHeaderBytes) && quantity(self.maxHeaderBytes).isGreaterThan(quantity('0'))))", "message": "maxHeaderBytes must be a positive integer or quantity"},
    {"rule": "!has(self.maxTotalHeaderBytes) || (type(self.maxTotalHeaderBytes) == int ? self.maxTotalHeaderBytes >= 1 : (isQuantity(self.maxTotalHeaderBytes) && quantity(self.maxTotalHeaderBytes).isGreaterThan(quantity('0'))))", "message": "maxTotalHeaderBytes must be a positive integer or quantity"}
]))]
pub struct LimitsSpec {
    /// Header count (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 10000))]
    pub max_headers: Option<i64>,
    /// One header in bytes (default 16Ki).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_header_bytes: Option<Quantity>,
    /// All headers in bytes (default 64Ki).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_header_bytes: Option<Quantity>,
    /// Query and form arguments (default 1000, at most 100000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000))]
    pub max_args: Option<i64>,
    /// JSON limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<JsonLimitsSpec>,
    /// Multipart limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipart: Option<MultipartLimitsSpec>,
}

/// `limits.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxStringBytes) || (type(self.maxStringBytes) == int ? self.maxStringBytes >= 1 : (isQuantity(self.maxStringBytes) && quantity(self.maxStringBytes).isGreaterThan(quantity('0'))))", "message": "maxStringBytes must be a positive integer or quantity"}
]))]
pub struct JsonLimitsSpec {
    /// Nesting depth, 1–256 (default 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 256))]
    pub max_depth: Option<i64>,
    /// Keys per object (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000))]
    pub max_keys_per_object: Option<i64>,
    /// Array length (default 10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 10000000))]
    pub max_array_length: Option<i64>,
    /// One string in bytes (default 1Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_string_bytes: Option<Quantity>,
    /// Objects with keys that are equal under case folding (`role` and `Role`): `Ignore`,
    /// `Score` or `Block`. Default `Block` in `Strict` mode, `Score` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_variant_keys: Option<CaseVariantKeysSpec>,
}

/// Objects with keys that are equal under case folding (`role` and `Role`): `Ignore`, `Score` or
/// `Block`. Default `Block` in `Strict` mode, `Score` otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum CaseVariantKeysSpec {
    /// Not checked.
    Ignore,
    /// A scored finding.
    Score,
    /// A parse error.
    Block,
}

/// `limits.multipart`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxPartHeaderBytes) || (type(self.maxPartHeaderBytes) == int ? self.maxPartHeaderBytes >= 1 : (isQuantity(self.maxPartHeaderBytes) && quantity(self.maxPartHeaderBytes).isGreaterThan(quantity('0'))))", "message": "maxPartHeaderBytes must be a positive integer or quantity"},
    {"rule": "!has(self.maxFilenameBytes) || (type(self.maxFilenameBytes) == int ? self.maxFilenameBytes >= 1 : (isQuantity(self.maxFilenameBytes) && quantity(self.maxFilenameBytes).isGreaterThan(quantity('0'))))", "message": "maxFilenameBytes must be a positive integer or quantity"}
]))]
pub struct MultipartLimitsSpec {
    /// Parts (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000))]
    pub max_parts: Option<i64>,
    /// Headers of one part in bytes (default 4Ki).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_part_header_bytes: Option<Quantity>,
    /// Filename in bytes (default 255).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_filename_bytes: Option<Quantity>,
}

/// `normalization`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NormalizationSpec {
    /// Strict normalization (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

/// A reference to a FastWAF object (`FastWafApiSpec`, `FastWafRuleSet`). Another namespace
/// needs a ReferenceGrant there.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRef {
    /// Object name.
    #[schemars(length(min = 1, max = 253))]
    #[schemars(regex(
        pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
    ))]
    pub name: String,
    /// Namespace; default the policy's namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub namespace: Option<String>,
}

/// `signatures`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.blockingParanoia) || !has(self.detectionParanoia) || self.blockingParanoia <= self.detectionParanoia", "message": "blockingParanoia must not exceed detectionParanoia"}
]))]
pub struct SignaturesSpec {
    /// Signatures on (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Embedded rule set (default `crs-v4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$"))]
    pub rule_set: Option<String>,
    /// Custom signatures: `FastWafRuleSet` objects of type `signatures`. Another namespace
    /// needs a ReferenceGrant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 8))]
    pub rule_set_refs: Option<Vec<ObjectRef>>,
    /// Detection paranoia level 1–4 (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4))]
    pub detection_paranoia: Option<i64>,
    /// Blocking paranoia level 1–4 (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4))]
    pub blocking_paranoia: Option<i64>,
    /// Inbound anomaly threshold 1–1000 (default 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub inbound_threshold: Option<i64>,
    /// Block after the head phase when the threshold is reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_blocking: Option<bool>,
    /// Type-aware scanning (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_aware: Option<bool>,
    /// Inspect the values of well-known third-party vendor cookies such as Akamai `_abck` or
    /// Mixpanel `mp_*_mixpanel` (default false: their values are not scanned by signatures
    /// unless the operation declares the cookie).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_vendor_cookies: Option<bool>,
    /// Family switches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-kubernetes-validations" = [{
        "rule": "self.all(k, k in ['sqli', 'xss', 'rce', 'lfi', 'rfi', 'protocol', 'scanner', 'php', 'java', 'generic', 'custom'])",
        "message": "unknown rule family"
    }]))]
    pub families: Option<BTreeMap<String, bool>>,
    /// Disabled rule ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 1000))]
    #[schemars(inner(regex(pattern = r"^[0-9A-Za-z_.-]{1,32}$")))]
    pub disabled_rules: Option<Vec<String>>,
}

/// `openapi`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiSpec {
    /// Specs (replace the whole list when merged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub sources: Option<Vec<OpenApiSourceSpec>>,
    /// What a violation of a class does. A class that is not listed scores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("maxProperties" = 7))]
    #[schemars(extend("x-kubernetes-validations" = [
        {"rule": "self.all(k, k in ['undefinedEndpoint', 'undefinedParameter', 'typeMismatch', 'requiredMissing', 'bodySchema', 'contentType', 'authMissing'])", "message": "keys are violation classes: undefinedEndpoint, undefinedParameter, typeMismatch, requiredMissing, bodySchema, contentType, authMissing"}
    ]))]
    pub violations: Option<BTreeMap<String, ViolationSpec>>,
}

/// `openapi.sources[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "[has(self.apiSpecRef), has(self.inline), has(self.file), has(self.url), has(self.git), has(self.oci)].filter(x, x).size() == 1", "message": "exactly one of apiSpecRef, inline, file, url, git, oci is required"}
]))]
pub struct OpenApiSourceSpec {
    /// Source name (unique in the list).
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub name: String,
    /// `FastWafApiSpec` object. Another namespace needs a ReferenceGrant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_spec_ref: Option<ObjectRef>,
    /// Inline document (≤ 256 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 262144))]
    pub inline: Option<String>,
    /// File under the controller's spec root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileSourceSpec>,
    /// URL source (Enterprise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<UrlSourceSpec>,
    /// Git source (Enterprise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitSourceSpec>,
    /// OCI source (Enterprise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci: Option<OciSourceSpec>,
    /// Refresh interval of remote sources (Enterprise; default 5m, at least the controller's
    /// `sources.remote.minRefreshSeconds`, at most 24h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) <= duration('24h')", "message": "refreshInterval must be at most 24h"}]))]
    pub refresh_interval: Option<String>,
    /// Signature verification of remote sources (Enterprise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SourceSignatureSpec>,
    /// Base path override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1024))]
    #[schemars(regex(pattern = r"^/"))]
    pub base_path: Option<String>,
    /// Match `:authority` against the spec's server hosts (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_hosts: Option<bool>,
    /// Expected sha256 of the document (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[a-f0-9]{64}$"))]
    pub sha256: Option<String>,
}

/// A Secret with credentials for a remote source. It lives in the controller namespace, must be
/// listed in the controller's `sources.remote.credentialSecrets` and must name the policy's
/// namespace in its `fastwaf.franshub.io/source-namespaces` annotation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceSecretRef {
    /// Secret name.
    #[schemars(length(min = 1, max = 253))]
    #[schemars(regex(
        pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
    ))]
    pub name: String,
}

/// `openapi.sources[].url` (Enterprise).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!(has(self.secretRef) && has(self.caCertificates))", "message": "caCertificates cannot be combined with secretRef; put the CA certificates into key ca.crt of the Secret"}
]))]
pub struct UrlSourceSpec {
    /// Document URL: `https://` (`http://` only when the controller allows it).
    #[schemars(length(min = 1, max = 2048))]
    #[schemars(regex(pattern = r"^https?://[^\s]+$"))]
    pub url: String,
    /// Credentials: a Secret with `token` (bearer) or `username` and `password` (basic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SourceSecretRef>,
    /// CA certificates (PEM, at most 64 KiB) trusted instead of the public roots. Not with
    /// `secretRef`: then the CA certificates come from key `ca.crt` of the Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 65536))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.contains('-----BEGIN CERTIFICATE-----') && !self.contains('PRIVATE KEY')", "message": "caCertificates must hold PEM certificates only"}]))]
    pub ca_certificates: Option<String>,
}

/// `openapi.sources[].git` (Enterprise).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!self.path.startsWith('/') && !self.path.split('/').exists(s, s == '..')", "message": "path must be relative and must not contain '..'"},
    {"rule": "!(has(self.secretRef) && has(self.caCertificates))", "message": "caCertificates cannot be combined with secretRef; put the CA certificates into key ca.crt of the Secret"}
]))]
pub struct GitSourceSpec {
    /// Repository URL over smart HTTP: `https://` (`http://` only when the controller allows
    /// it).
    #[schemars(length(min = 1, max = 2048))]
    #[schemars(regex(pattern = r"^https?://[^\s]+$"))]
    pub url: String,
    /// Branch, tag or full ref (`refs/heads/main`); default the remote `HEAD`.
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 255))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9._/-]+$"))]
    pub reference: Option<String>,
    /// Commit to pin (40 hex digits). With `ref`, the ref must point at this commit; without
    /// it, the commit is fetched directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[a-f0-9]{40}$"))]
    pub commit: Option<String>,
    /// Path of the document in the repository.
    #[schemars(length(min = 1, max = 1024))]
    pub path: String,
    /// Credentials: a Secret with `username` and `password` (an access token as the password),
    /// or `token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SourceSecretRef>,
    /// CA certificates (PEM, at most 64 KiB) trusted instead of the public roots. Not with
    /// `secretRef`: then the CA certificates come from key `ca.crt` of the Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 65536))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.contains('-----BEGIN CERTIFICATE-----') && !self.contains('PRIVATE KEY')", "message": "caCertificates must hold PEM certificates only"}]))]
    pub ca_certificates: Option<String>,
}

/// `openapi.sources[].oci` (Enterprise).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!(has(self.secretRef) && has(self.caCertificates))", "message": "caCertificates cannot be combined with secretRef; put the CA certificates into key ca.crt of the Secret"}
]))]
pub struct OciSourceSpec {
    /// Artifact reference: `registry/repository:tag`, `registry/repository@sha256:...` or both.
    #[schemars(length(min = 1, max = 1024))]
    #[schemars(regex(
        pattern = r"^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[a-f0-9]{64})?$"
    ))]
    pub reference: String,
    /// Manifest digest to pin (`sha256:...`): the manifest is fetched by this digest and must
    /// hash to it (a tag in `reference` is then informational).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^sha256:[a-f0-9]{64}$"))]
    pub digest: Option<String>,
    /// Layer to read: the one whose `org.opencontainers.image.title` annotation equals this
    /// name; default the only layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 255))]
    pub file: Option<String>,
    /// Plain HTTP to the registry (only when the controller allows `http`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_http: Option<bool>,
    /// Credentials: a Secret with `username` and `password`, or `token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SourceSecretRef>,
    /// CA certificates (PEM, at most 64 KiB) trusted instead of the public roots. Not with
    /// `secretRef`: then the CA certificates come from key `ca.crt` of the Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 65536))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.contains('-----BEGIN CERTIFICATE-----') && !self.contains('PRIVATE KEY')", "message": "caCertificates must hold PEM certificates only"}]))]
    pub ca_certificates: Option<String>,
}

/// `openapi.sources[].signature` (Enterprise): the document must carry a valid signature by
/// this public key, else the source keeps its last verified document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceSignatureSpec {
    /// Public key (PEM, ECDSA P-256 or Ed25519, at most 8 KiB).
    #[schemars(length(min = 1, max = 8192))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.contains('-----BEGIN PUBLIC KEY-----') && !self.contains('PRIVATE KEY')", "message": "publicKey must hold a PEM public key"}]))]
    pub public_key: String,
    /// `url` sources: URL of the detached signature (default `<url>.sig`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048))]
    #[schemars(regex(pattern = r"^https?://[^\s]+$"))]
    pub url: Option<String>,
    /// `git` sources: path of the detached signature in the repository (default
    /// `<path>.sig`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1024))]
    pub path: Option<String>,
}

/// `openapi.sources[].file`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileSourceSpec {
    /// Relative path under the spec root, no `..`. The first segment is the policy's namespace
    /// (`<namespace>/<file>`) or a directory shared with every namespace by the controller
    /// configuration (`sources.fileSourcesSharedDirs`).
    #[schemars(length(min = 1, max = 1024))]
    #[schemars(extend("x-kubernetes-validations" = [{
        "rule": "!self.startsWith('/') && !self.split('/').exists(s, s == '..')",
        "message": "path must be relative and must not contain '..'"
    }]))]
    pub path: String,
}

/// `openapi.violations.<class>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.score) || !has(self.action) || self.action == 'Score'", "message": "score is only used with action Score"}
]))]
pub struct ViolationSpec {
    /// `Score` (default), `Block` (a violation blocks on its own), `Log` (recorded with score 0)
    /// or `Ignore` (not recorded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ViolationActionSpec>,
    /// Score of a violation (default per class).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 1000))]
    pub score: Option<i64>,
}

/// Action of a violation class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum ViolationActionSpec {
    /// Add the score.
    Score,
    /// Block.
    Block,
    /// Record with score 0.
    Log,
    /// Nothing.
    Ignore,
}

/// `staticRules[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "self.action == 'Tag' ? has(self.tags) : !has(self.tags)", "message": "action Tag requires tags, and tags require action Tag"},
    {"rule": "self.action == 'Block' || (has(self.match) && ((has(self.match.sourceCIDRs) && size(self.match.sourceCIDRs) > 0) || (has(self.match.methods) && size(self.match.methods) > 0) || (has(self.match.paths) && size(self.match.paths) > 0) || (has(self.match.headers) && size(self.match.headers) > 0)))", "message": "actions Allow and Tag require at least one condition in match"}
]))]
pub struct StaticRuleSpec {
    /// Name (merge key).
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub name: String,
    /// `Block`, `Allow` or `Tag`.
    pub action: StaticActionSpec,
    /// Why the rule exists.
    #[schemars(length(min = 1, max = 1024))]
    pub comment: String,
    /// `Tag` only: values added to `X-Fastwaf-Tags` towards the backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8))]
    #[schemars(inner(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$")))]
    pub tags: Option<Vec<String>>,
    /// Conditions; all must hold. Only a `Block` rule may have none: it refuses every request.
    #[serde(default, rename = "match")]
    pub r#match: StaticMatchSpec,
}

/// Static rule action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum StaticActionSpec {
    /// Block.
    #[default]
    Block,
    /// Skip route validation and signatures.
    Allow,
    /// Inspect as usual and tag the request for the backend.
    Tag,
}

/// `staticRules[].match`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StaticMatchSpec {
    /// Source CIDRs.
    #[serde(default, rename = "sourceCIDRs", skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 256))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(c, isCIDR(c))", "message": "sourceCIDRs must be CIDRs"}]))]
    #[schemars(inner(length(max = 64)))]
    pub source_cidrs: Vec<String>,
    /// HTTP methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    #[schemars(inner(regex(pattern = r"^[A-Z]{1,16}$")))]
    pub methods: Vec<String>,
    /// Path matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub paths: Vec<PathMatchSpec>,
    /// Header matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    pub headers: Vec<HeaderMatchSpec>,
}

/// Path match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PathMatchSpec {
    /// `Exact`, `PathPrefix` or `RegularExpression`.
    #[serde(default = "default_path_type")]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self in ['Exact', 'PathPrefix', 'RegularExpression']", "message": "type must be Exact, PathPrefix or RegularExpression"}]))]
    pub r#type: String,
    /// Value (linear regex ≤ 1 KiB for `RegularExpression`).
    #[schemars(length(min = 1, max = 1024))]
    pub value: String,
}

fn default_path_type() -> String {
    "PathPrefix".into()
}

/// Header match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HeaderMatchSpec {
    /// `Exact` or `RegularExpression`.
    #[serde(default = "default_header_type")]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self in ['Exact', 'RegularExpression']", "message": "type must be Exact or RegularExpression"}]))]
    pub r#type: String,
    /// Header name.
    #[schemars(length(min = 1, max = 256))]
    pub name: String,
    /// Value.
    #[schemars(length(max = 1024))]
    pub value: String,
}

fn default_header_type() -> String {
    "Exact".into()
}

/// `virtualPatches[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VirtualPatchSpec {
    /// Patch id (merge key).
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[0-9A-Za-z_.-]{1,63}$"))]
    pub id: String,
    /// Why the patch exists.
    #[schemars(length(min = 1, max = 1024))]
    pub comment: String,
    /// Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 253))]
    pub owner: Option<String>,
    /// Expiry (RFC 3339); expired patches drop out with a warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("format" = "date-time"))]
    pub expires: Option<String>,
    /// `Block` (default) or `Log`: a match is recorded and never changes the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<PatchActionSpec>,
    /// The rule.
    pub rule: PatchRuleSpec,
}

/// What a match of a CVE rule or of a rule set does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum PatchActionSpec {
    /// Record only.
    Log,
    /// Block.
    #[default]
    Block,
}

/// Virtual patch rule (native rule format subset, §4.4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PatchRuleSpec {
    /// Targets (`body.names`, `query.values`, ...).
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 128)))]
    pub targets: Vec<String>,
    /// Transforms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    #[schemars(inner(length(min = 1, max = 64)))]
    pub transforms: Vec<String>,
    /// Operator: exactly one key (`rx`, `pm`, `contains`, `beginsWith`, `endsWith`, `eq`,
    /// `detect`, `ipMatch`, `lengthGt`).
    #[serde(rename = "match")]
    #[schemars(schema_with = "patch_match_schema")]
    pub r#match: serde_json::Value,
    /// `critical` (default), `error`, `warning` or `notice`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<SeveritySpec>,
}

fn patch_match_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "properties": {
            "rx": {"type": "string", "maxLength": 4096},
            "pm": {"type": "array", "maxItems": 1024, "items": {"type": "string", "maxLength": 256}},
            "contains": {"type": "string", "maxLength": 1024},
            "beginsWith": {"type": "string", "maxLength": 1024},
            "endsWith": {"type": "string", "maxLength": 1024},
            "eq": {"type": "string", "maxLength": 1024},
            "detect": {"type": "string", "maxLength": 64},
            "ipMatch": {"type": "array", "maxItems": 256, "items": {"type": "string", "maxLength": 64}},
            "lengthGt": {"type": "integer", "minimum": 0, "maximum": 2_147_483_647},
            "prefilter": {"type": "array", "maxItems": 64, "items": {"type": "string", "maxLength": 256}}
        },
        "x-kubernetes-validations": [{
            "rule": "[has(self.rx), has(self.pm), has(self.contains), has(self.beginsWith), has(self.endsWith), has(self.eq), has(self.detect), has(self.ipMatch), has(self.lengthGt)].filter(x, x).size() == 1",
            "message": "exactly one operator is required"
        }]
    })
}

/// `virtualPatchOverrides`. Each list is replaced as a whole by a more specific level (GEP-713:
/// Gateway `overrides` win). A pack in `enforcedPacks` applies in full whatever the other
/// lists and `virtualPatchDefaults` say.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VirtualPatchOverridesSpec {
    /// Pack ids whose rules do not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    #[schemars(inner(regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$")))]
    pub disabled_packs: Option<Vec<String>>,
    /// Pack rule ids that do not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 1000))]
    #[schemars(inner(regex(pattern = r"^[0-9A-Za-z_.-]{1,32}$")))]
    pub disabled_rules: Option<Vec<String>>,
    /// Pack ids that apply in full, referenced or installed: `disabledPacks`, `disabledRules`
    /// and `virtualPatchDefaults: false` do not turn them off. Set it in Gateway `overrides`
    /// to keep packs on for every route of the Gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    #[schemars(inner(regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$")))]
    pub enforced_packs: Option<Vec<String>>,
}

/// Rule severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum SeveritySpec {
    /// Score 5.
    Critical,
    /// Score 4.
    Error,
    /// Score 3.
    Warning,
    /// Score 2.
    Notice,
}

/// `exclusions[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "size(self.operations) + size(self.paths) + size(self.fields) > 0", "message": "at least one of operations, paths or fields is required"},
    {"rule": "size(self.ruleIds) + size(self.tags) + size(self.families) > 0", "message": "at least one of ruleIds, tags or families is required"}
]))]
pub struct ExclusionSpec {
    /// Name (merge key). The audit event names the exclusion that acted: `excludedBy` is `exclusions/<name>`.
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub name: String,
    /// Why the exclusion exists.
    #[schemars(length(min = 1, max = 1024))]
    pub comment: String,
    /// Rule ids.
    #[serde(default)]
    #[schemars(length(max = 1000))]
    #[schemars(inner(length(min = 1, max = 64)))]
    pub rule_ids: Vec<String>,
    /// Rule tags.
    #[serde(default)]
    #[schemars(length(max = 64))]
    #[schemars(inner(length(min = 1, max = 128)))]
    pub tags: Vec<String>,
    /// Rule families (`sqli`, `xss`, ...).
    #[serde(default)]
    #[schemars(length(max = 16))]
    #[schemars(inner(length(min = 1, max = 32)))]
    pub families: Vec<String>,
    /// Operation ids.
    #[serde(default)]
    #[schemars(length(max = 256))]
    #[schemars(inner(length(min = 1, max = 256)))]
    pub operations: Vec<String>,
    /// Path patterns: `/orders` is that path, `{name}` stands for one segment, and `/*` at the end for the path and everything below it.
    #[serde(default)]
    #[schemars(length(max = 256))]
    #[schemars(inner(
        length(min = 1, max = 1024),
        regex(pattern = r"^(/(\{[^/?#*{}]+\}|[^/?#*{}]*))*(/\*)?$")
    ))]
    pub paths: Vec<String>,
    /// Fields: `/body/<json-pointer>` (a `*` segment matches any array index, as in `/body/*/error/message`), `/query/<name>`, `/headers/<name>`, `/cookies/<name>`, `/path`.
    #[serde(default)]
    #[schemars(length(max = 256))]
    #[schemars(inner(length(min = 1, max = 1024)))]
    pub fields: Vec<String>,
}

/// `rateLimits[].key`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum RateLimitKeySpec {
    /// The resolved client address.
    #[default]
    #[serde(rename = "ClientIP")]
    ClientIp,
    /// The route.
    Route,
    /// Both.
    #[serde(rename = "ClientIPAndRoute")]
    ClientIpAndRoute,
    /// A claim of the verified token.
    #[serde(rename = "JWTClaim")]
    JwtClaim,
    /// An API key.
    #[serde(rename = "APIKey")]
    ApiKey,
}

/// `rateLimits[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "self.key == 'JWTClaim' || !has(self.identity) || !has(self.identity.claim)", "message": "identity.claim requires key JWTClaim"},
    {"rule": "(self.key == 'APIKey') == (has(self.identity) && has(self.identity.apiKey))", "message": "key APIKey requires identity.apiKey, and identity.apiKey requires key APIKey"}
]))]
pub struct RateLimitSpec {
    /// Name (merge key).
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub name: String,
    /// `ClientIP` (the resolved client address), `Route` (the binding: route rule or glue object), `ClientIPAndRoute`, `JWTClaim` (a claim of the token of `callerIdentity`) or `APIKey` (with `identity.apiKey`).
    pub key: RateLimitKeySpec,
    /// Requests per period per key, in each data-plane pod.
    #[schemars(range(min = 1, max = 1000000000))]
    pub requests: i64,
    /// Period (duration, default 1s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1ms')", "message": "period must be at least 1ms"}]))]
    pub period: Option<String>,
    /// Requests a key may send at once (default = requests); the bucket refills at requests per period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000000))]
    pub burst: Option<i64>,
    /// Count over all data-plane pods in the shared store of the installation (Enterprise
    /// `ratelimit.distributed`). While the store does not answer, each pod counts on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distributed: Option<bool>,
    /// Where the identity of the keys `JWTClaim` and `APIKey` comes from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<RateLimitIdentitySpec>,
}

/// `timeouts`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimeoutsSpec {
    /// ext_proc message timeout, 50ms–5s (default 200ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('50ms') && duration(self) <= duration('5s')", "message": "messageTimeout must be between 50ms and 5s"}]))]
    pub message_timeout: Option<String>,
    /// Per-request CPU budget, at least 1ms (default 50ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1ms')", "message": "requestCpuBudget must be at least 1ms"}]))]
    pub request_cpu_budget: Option<String>,
}

/// `audit`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditSpec {
    /// Sampled allows per mille, 0–1000 (default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 1000))]
    pub allow_sample_permille: Option<i64>,
}

/// `FastWafPolicy` status (§6.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FastWafPolicyStatus {
    /// Per-ancestor conditions (≤ 16).
    #[serde(default)]
    #[schemars(length(max = 16))]
    pub ancestors: Vec<PolicyAncestorStatus>,
    /// Imported OpenAPI sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    pub openapi: Vec<OpenApiStatus>,
    /// CVE rule packs that apply, with their versions: the policy's own `virtualPatchRefs` and
    /// the packs installed with FastWAF (unless `virtualPatchDefaults: false`), minus
    /// `virtualPatchOverrides.disabledPacks`; packs in `virtualPatchOverrides.enforcedPacks`
    /// always apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16))]
    pub virtual_patch_packs: Vec<VirtualPatchPackStatus>,
    /// Warnings (≤ 10 entries, ≤ 256 bytes each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 10))]
    #[schemars(inner(length(max = 256)))]
    pub warnings: Vec<String>,
}

/// One `status.virtualPatchPacks[]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VirtualPatchPackStatus {
    /// Pack id.
    pub pack: String,
    /// `Explicit` (named in `virtualPatchRefs`) or `Default` (installed with FastWAF).
    #[serde(default)]
    #[schemars(with = "String")]
    pub source: PackSourceStatus,
    /// Pack version.
    pub version: String,
    /// Protected product.
    pub product: String,
    /// Digest of the pack document.
    pub digest: String,
    /// Rules that apply.
    pub rules: i64,
    /// Rules turned off by `virtualPatchOverrides.disabledRules`.
    pub disabled_rules: i64,
    /// Rules past their `reviewBy` date (they keep applying).
    pub review_due: i64,
}

/// Where a pack in `status.virtualPatchPacks` comes from. The status of 0.4 has the names in lower
/// case and stays in the objects until the controller writes it again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum PackSourceStatus {
    /// Installed with FastWAF and applied to every policy.
    #[serde(alias = "default")]
    Default,
    /// Named in the policy's `virtualPatchRefs`.
    #[default]
    #[serde(other)]
    Explicit,
}

impl PackSourceStatus {
    /// `Explicit` or `Default`.
    pub fn as_str(self) -> &'static str {
        match self {
            PackSourceStatus::Explicit => "Explicit",
            PackSourceStatus::Default => "Default",
        }
    }
}

/// One `status.ancestors[]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAncestorStatus {
    /// The ancestor (Gateway, or the route itself when it has no accepted parent).
    pub ancestor_ref: ParentReference,
    /// `fastwaf.franshub.io/controller`.
    pub controller_name: String,
    /// Conditions.
    #[serde(default)]
    #[schemars(length(max = 8))]
    pub conditions: Vec<Condition>,
}

/// Gateway API `ParentReference`.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct ParentReference {
    /// Group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Name.
    pub name: String,
    /// Section name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

/// `metav1.Condition`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    /// Type.
    pub r#type: String,
    /// `True`, `False` or `Unknown`.
    pub status: String,
    /// Reason.
    pub reason: String,
    /// Message.
    #[serde(default)]
    pub message: String,
    /// Generation the condition was computed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Last status change (RFC 3339).
    pub last_transition_time: String,
}

/// One `status.openapi[]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiStatus {
    /// Source name.
    pub name: String,
    /// Digest of the fetched document.
    pub digest: String,
    /// Spec version (`2.0`, `3.0.3`, `3.1.0`).
    pub version: String,
    /// Imported operations.
    pub operations: i64,
    /// Import warnings.
    pub warnings: i64,
    /// Remote sources: last successful fetch or revalidation (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    /// Remote sources: revision of the origin (commit, manifest digest or `ETag`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Remote sources: the key that verified the signature (`ecdsa-p256 sha256:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<String>,
    /// Remote sources: when the next fetch is due (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_refresh_at: Option<String>,
    /// Remote sources: the last fetch error while the last good document keeps serving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 512))]
    pub last_error: Option<String>,
}

/// The CustomResourceDefinitions with their file names (`fastwaf crd`, `deploy/crds`).
pub fn crds() -> Vec<(&'static str, CustomResourceDefinition)> {
    let mut crds = vec![
        ("fastwafpolicies.yaml", FastWafPolicy::crd()),
        (
            "fastwafapispecs.yaml",
            crate::apispec::FastWafApiSpec::crd(),
        ),
        (
            "fastwafrulesets.yaml",
            crate::ruleset::FastWafRuleSet::crd(),
        ),
        (
            "fastwafinstallations.yaml",
            crate::installation::FastWafInstallation::crd(),
        ),
    ];
    for (_, crd) in &mut crds {
        let mut value = serde_json::to_value(&*crd).unwrap_or_default();
        list_types(&mut value, "");
        if let Some(versions) = value
            .pointer_mut("/spec/versions")
            .and_then(|v| v.as_array_mut())
        {
            versions.push(retired_version());
        }
        if let Ok(marked) = serde_json::from_value(value) {
            *crd = marked;
        }
    }
    crds
}

/// The version of 0.4 and earlier. The API server keeps a version as long as objects may be stored
/// in it, so it stays readable; writes are refused, because their old fields would be dropped.
fn retired_version() -> serde_json::Value {
    serde_json::json!({
        "name": "v1alpha1",
        "served": true,
        "storage": false,
        "deprecated": true,
        "deprecationWarning": format!("{GROUP}/v1alpha1 can only be read; use {API_VERSION}"),
        "schema": {"openAPIV3Schema": {
            "type": "object",
            "required": ["spec"],
            "properties": {"spec": {
                "type": "object",
                "x-kubernetes-preserve-unknown-fields": true,
                "x-kubernetes-validations": [{
                    "rule": "false",
                    "message": "v1alpha1 is no longer accepted; convert the manifest with: fastwaf migrate v1beta1",
                }],
            }},
            "x-kubernetes-preserve-unknown-fields": true,
        }},
        "subresources": {"status": {}},
    })
}

/// Says how server-side apply merges the lists that do not say it themselves: lists of names,
/// numbers and addresses are sets, conditions are keyed by their type.
fn list_types(node: &mut serde_json::Value, name: &str) {
    /// The order counts, or the list is too long to compare its entries on every write.
    const ATOMIC: [&str; 4] = ["transforms", "addresses", "rules", "targets"];
    let Some(map) = node.as_object_mut() else {
        if let Some(list) = node.as_array_mut() {
            list.iter_mut().for_each(|v| list_types(v, name));
        }
        return;
    };
    if map.get("type").and_then(|t| t.as_str()) == Some("array")
        && !map.contains_key("x-kubernetes-list-type")
    {
        let scalar = map
            .get("items")
            .and_then(|i| i.get("type"))
            .and_then(|t| t.as_str())
            .is_some_and(|t| matches!(t, "string" | "integer"));
        if name == "conditions" {
            map.insert("x-kubernetes-list-type".into(), "map".into());
            map.insert(
                "x-kubernetes-list-map-keys".into(),
                serde_json::json!(["type"]),
            );
        } else if scalar && !ATOMIC.contains(&name) {
            map.insert("x-kubernetes-list-type".into(), "set".into());
        }
    }
    for (key, value) in map.iter_mut() {
        match key.as_str() {
            "properties" => {
                for (field, schema) in value.as_object_mut().into_iter().flatten() {
                    // Texts in a status may repeat.
                    if field != "warnings" && field != "features" {
                        list_types(schema, field);
                    }
                }
            }
            "additionalProperties" => list_types(value, name),
            _ => list_types(value, ""),
        }
    }
}

/// One CustomResourceDefinition as YAML.
pub fn crd_yaml(crd: &CustomResourceDefinition) -> String {
    let value = serde_json::to_value(crd).unwrap_or_default();
    let body = serde_saphyr::to_string(&value).unwrap_or_default();
    format!("---\n{body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_written_by_0_4_can_be_read() {
        let pack = |source: &str| {
            serde_json::from_value::<PackSourceStatus>(serde_json::json!(source)).unwrap()
        };
        assert_eq!(pack("default"), PackSourceStatus::Default);
        assert_eq!(pack("explicit"), PackSourceStatus::Explicit);
        assert_eq!(pack("Default").as_str(), "Default");
    }

    #[test]
    fn quantities() {
        assert_eq!(parse_quantity("2Mi"), Some(2 * 1024 * 1024));
        assert_eq!(parse_quantity("1Ki"), Some(1024));
        assert_eq!(parse_quantity("1500"), Some(1500));
        assert_eq!(parse_quantity("1.5Ki"), Some(1536));
        assert_eq!(parse_quantity("1k"), Some(1000));
        assert_eq!(parse_quantity("1e3"), Some(1000));
        assert_eq!(parse_quantity("1500m"), None);
        assert_eq!(parse_quantity("2000m"), Some(2));
        assert_eq!(parse_quantity("-1"), None);
        assert_eq!(parse_quantity("Mi"), None);
        assert_eq!(parse_quantity("1Xi"), None);
        assert_eq!(parse_quantity("99999999999Ei"), None);
        assert_eq!(Quantity::Int(5).bytes(), Some(5));
        assert_eq!(Quantity::Int(-5).bytes(), None);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("200ms"), Some(200));
        assert_eq!(parse_duration_ms("1s"), Some(1000));
        assert_eq!(parse_duration_ms("1m30s"), Some(90_000));
        assert_eq!(parse_duration_ms("1.5s"), Some(1500));
        assert_eq!(parse_duration_ms("1h"), Some(3_600_000));
        assert_eq!(parse_duration_ms("500us"), None);
        assert_eq!(parse_duration_ms("1000us"), Some(1));
        assert_eq!(parse_duration_ms("s"), None);
        assert_eq!(parse_duration_ms("10"), None);
        assert_eq!(parse_duration_ms(""), None);
    }

    #[test]
    fn spec_example_parses() {
        let yaml = include_str!("../tests/data/orders-api.yaml");
        let p: FastWafPolicy = serde_saphyr::from_str(yaml).unwrap();
        assert_eq!(p.spec.target_refs.len(), 2);
        let d = p.spec.defaults.unwrap();
        assert_eq!(d.mode, Some(ModeSpec::EnforceKnown));
        assert_eq!(
            d.body_limits.unwrap().max_body_bytes.unwrap().bytes(),
            Some(2 * 1024 * 1024)
        );
    }
}
