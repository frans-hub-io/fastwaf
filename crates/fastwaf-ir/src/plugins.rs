//! Configuration objects of the data-plane plugins ([`crate::ExtensionIr::config`]).
//!
//! The controller lowers the CRD fields to these types. A data plane refuses a policy that names
//! a plugin it does not have. A field a plugin does not know makes its object invalid, so a newer restriction
//! is never ignored silently by an older data plane.

use std::collections::BTreeMap;

use fastwaf_core::MediaRange;
use serde::{Deserialize, Serialize};

use crate::schema::{SchemaId, SchemaNode};

/// Plugin ids.
pub mod ids {
    /// [`super::ResponseValidationIr`].
    pub const RESPONSE_VALIDATION: &str = "response-validation";
    /// [`super::DlpIr`].
    pub const RESPONSE_DLP: &str = "response-dlp";
    /// Limiter backend of `rateLimitOptions`; has no object.
    pub const VALKEY: &str = "valkey";
    /// [`super::RateLimitIdentityIr`].
    pub const RATE_LIMIT_IDENTITY: &str = "rate-limit-identity";
    /// [`super::GraphQlIr`].
    pub const GRAPHQL: &str = "graphql";
    /// [`super::GrpcIr`].
    pub const GRPC: &str = "grpc";
    /// [`super::WebSocketIr`].
    pub const WEBSOCKET: &str = "websocket";
    /// [`super::IpReputationIr`].
    pub const IP_REPUTATION: &str = "ip-reputation";
    /// [`super::IpSetIr`], attached to the policy next to [`IP_REPUTATION`].
    pub const IP_REPUTATION_SET: &str = "ip-reputation-set";
    /// [`super::GeoIr`].
    pub const GEO: &str = "geo";
    /// [`super::TlsFingerprintIr`].
    pub const TLS_FINGERPRINT: &str = "tls-fingerprint";
    /// [`super::LoginProtectionIr`].
    pub const LOGIN_PROTECTION: &str = "login-protection";
    /// [`super::ApiDiscoveryIr`].
    pub const API_DISCOVERY: &str = "api-discovery";
    /// [`super::TokenIr`].
    pub const CALLER: &str = "caller";
    /// [`super::AccessControlIr`].
    pub const ACCESS_CONTROL: &str = "access-control";
    /// [`super::LlmBudgetIr`]: refuses callers without budget.
    pub const LLM_BUDGET: &str = "llm-budget";
    /// [`super::LlmBudgetIr`]: reads the usage from answers.
    pub const LLM_USAGE: &str = "llm-usage";
    /// [`super::CsrfIr`].
    pub const CSRF: &str = "csrf";
    /// [`super::SecurityHeadersIr`].
    pub const SECURITY_HEADERS: &str = "security-headers";
    /// [`super::FileScanIr`].
    pub const FILE_SCAN: &str = "file-scan";
    /// [`super::WebhooksIr`].
    pub const WEBHOOKS: &str = "webhooks";
    /// [`super::PageScriptsIr`].
    pub const PAGE_SCRIPTS: &str = "page-scripts";
    /// [`super::BotProtectionIr`].
    pub const BOT_PROTECTION: &str = "bot-protection";
    /// [`super::AdaptiveIr`].
    pub const ADAPTIVE: &str = "adaptive-protection";
    /// [`super::AiTrafficIr`].
    pub const AI_TRAFFIC: &str = "ai-traffic";
}

/// What happens when a check of a plugin fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckAction {
    /// Record a finding.
    #[default]
    Log,
    /// Refuse the request, response or message.
    Block,
}

/// `responseInspection.validation`: responses against the OpenAPI model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseValidationIr {
    /// One model per API source of the policy.
    pub models: Vec<ResponseModelIr>,
    /// A status the operation does not document.
    #[serde(default)]
    pub undocumented_status: CheckAction,
    /// A media type the documented response does not list.
    #[serde(default)]
    pub content_type: CheckAction,
    /// A JSON body that breaks its schema.
    #[serde(default)]
    pub body: CheckAction,
}

/// The documented responses of one API source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseModelIr {
    /// Schema arena, as in [`crate::ApiSpec`].
    pub schemas: Vec<SchemaNode>,
    /// Translated patterns, as in [`crate::ApiSpec`].
    pub patterns: Vec<String>,
    /// Documented responses by operation id.
    pub operations: BTreeMap<String, Vec<ResponseEntryIr>>,
}

/// One documented response of an operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseEntryIr {
    /// `200`, `2XX` or `default`.
    pub status: String,
    /// Schema per media range; empty: the response documents no body.
    pub content: Vec<(MediaRange, SchemaId)>,
}

impl ResponseModelIr {
    /// Whether every schema id is inside the arena.
    pub fn is_consistent(&self) -> bool {
        self.operations
            .values()
            .flatten()
            .flat_map(|r| &r.content)
            .all(|(_, id)| (id.0 as usize) < self.schemas.len())
    }
}

/// `responseInspection.dlp`: data that must not leave.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DlpIr {
    /// Data patterns, in order; the first that matches a place wins.
    #[serde(default)]
    pub rules: Vec<DlpRuleIr>,
    /// Error details of the application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaks: Option<LeaksIr>,
}

/// One data pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DlpRuleIr {
    /// Unique name; findings carry `dlp.<name>`.
    pub name: String,
    /// What to look for.
    pub detect: DlpDetectIr,
    /// What to do.
    #[serde(default)]
    pub action: DlpActionIr,
}

/// What a data pattern looks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DlpDetectIr {
    /// Payment card numbers: 13 to 19 digits, single spaces or dashes allowed, a known issuer
    /// prefix and a valid check digit.
    CardNumber,
    /// Private keys and access keys of cloud, source-hosting and API providers.
    Secrets,
    /// Signed JSON web tokens. Sign-in endpoints return them on purpose.
    SignedTokens,
    /// A regular expression in linear syntax. It must not match the empty string, and no match
    /// is longer than `maxLength` bytes.
    #[serde(rename_all = "camelCase")]
    Pattern {
        /// The expression.
        regex: String,
        /// Longest match in bytes (1–4096).
        max_length: u32,
    },
}

/// What happens to a match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DlpActionIr {
    /// Record a finding.
    #[default]
    Log,
    /// Overwrite the letters and digits of the match with `*`, except its last ones.
    #[serde(rename_all = "camelCase")]
    Mask {
        /// Characters left readable at the end (at most 4).
        keep_last: u8,
    },
    /// Refuse the response.
    Block,
}

/// `responseInspection.dlp.leaks`: stack traces and database errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaksIr {
    /// Look for stack traces.
    pub stack_traces: bool,
    /// Look for database error messages.
    pub database_errors: bool,
    /// Look at every response, not only at those with an error status (400 and above).
    #[serde(default)]
    pub any_status: bool,
    /// What to do.
    #[serde(default)]
    pub action: LeakActionIr,
}

/// What happens to a response with error details.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LeakActionIr {
    /// Record a finding.
    #[default]
    Log,
    /// Replace the body by a generic one and keep the status. When a part of the body was
    /// already sent the response is broken off.
    Replace,
    /// Refuse the response.
    Block,
}

/// `rateLimits[].key` of kinds `jwtClaim` and `apiKey`, by limit name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitIdentityIr {
    /// Key source per rate limit. A request without a verified identity counts under the
    /// limit's own key.
    pub limits: BTreeMap<String, IdentityKeyIr>,
}

/// Where a rate-limit identity comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum IdentityKeyIr {
    /// A claim of a JWT whose signature, expiry and issuer were verified.
    JwtClaim(JwtClaimIr),
    /// An API key; only its hash is used.
    ApiKey(ApiKeyIr),
}

/// A JWT claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtClaimIr {
    /// Header with the token, with or without a `Bearer` prefix.
    pub header: String,
    /// Claim name (a string or an integer).
    pub claim: String,
    /// Accepted `iss`; empty accepts any.
    #[serde(default)]
    pub issuers: Vec<String>,
    /// Accepted `aud`; empty accepts any.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Public keys: the `keys` of a JSON Web Key Set.
    pub keys: Vec<serde_json::Value>,
}

/// An API key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ApiKeyIr {
    /// In this header.
    Header(String),
    /// In this query parameter.
    Query(String),
}

/// `protocols.graphql`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphQlIr {
    /// Normalized paths of the endpoints. A body there must be JSON or `application/graphql`;
    /// others (`multipart/form-data` uploads) are refused. Requests with an
    /// `application/graphql` body are inspected on every path.
    pub paths: Vec<String>,
    /// The schema in SDL. Without it FastWAF does not know which fields are lists: only their
    /// `first`, `last` and `limit` arguments multiply costs, and unknown fields are not
    /// reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Deepest field nesting, fragments expanded.
    pub max_depth: u32,
    /// Highest total cost.
    pub max_cost: u64,
    /// Most aliased fields, fragments expanded.
    pub max_aliases: u32,
    /// Most operations in one batch.
    pub max_batch: u32,
    /// Most tokens in one document.
    pub max_tokens: u32,
    /// Items assumed for a list field without a `first`, `last` or `limit` argument.
    pub default_list_size: u32,
    /// Cost of single fields as `Type.field`, or `field` without a schema; 1 when absent.
    #[serde(default)]
    pub field_costs: BTreeMap<String, u32>,
    /// Whether `__schema` and `__type` may be asked for.
    pub introspection: bool,
    /// Whether a request may name a stored query by its hash without its text.
    pub persisted_queries: bool,
    /// A selected field the schema does not have.
    #[serde(default)]
    pub unknown_field: CheckAction,
}

impl GraphQlIr {
    /// Default limits for these endpoints.
    pub fn new(paths: Vec<String>) -> Self {
        GraphQlIr {
            paths,
            schema: None,
            max_depth: 15,
            max_cost: 10_000,
            max_aliases: 30,
            max_batch: 10,
            max_tokens: 10_000,
            default_list_size: 10,
            field_costs: BTreeMap::new(),
            introspection: false,
            persisted_queries: false,
            unknown_field: CheckAction::Log,
        }
    }
}

/// `protocols.grpc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrpcIr {
    /// A serialized `google.protobuf.FileDescriptorSet` with its imports, in base64.
    pub descriptor_set: String,
    /// Deepest message nesting.
    pub max_depth: u32,
    /// Longest message, as sent and decompressed.
    pub max_message_bytes: u32,
    /// Most messages in one request; 0 is no limit.
    pub max_messages: u32,
    /// Most fields and elements in one message.
    pub max_fields: u32,
    /// A method the descriptors do not have. Its messages are scanned as raw bytes.
    #[serde(default)]
    pub unknown_method: CheckAction,
    /// A field number the message type does not have.
    #[serde(default)]
    pub unknown_field: CheckAction,
}

impl GrpcIr {
    /// Default limits for a descriptor set.
    pub fn new(descriptor_set: String) -> Self {
        GrpcIr {
            descriptor_set,
            max_depth: 32,
            max_message_bytes: 4 * 1024 * 1024,
            max_messages: 0,
            max_fields: 100_000,
            unknown_method: CheckAction::Log,
            unknown_field: CheckAction::Log,
        }
    }
}

/// `protocols.websocket`: messages of WebSocket connections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebSocketIr {
    /// Longest message, decompressed.
    pub max_message_bytes: u32,
    /// Most messages per second from the client, with a burst of the same size; 0 is no limit.
    pub max_messages_per_second: u32,
    /// Whether binary messages may be sent.
    pub binary: bool,
    /// Whether messages of the backend are inspected too.
    pub to_client: bool,
    /// Whether every text message of the client must be JSON.
    pub require_json: bool,
}

impl Default for WebSocketIr {
    fn default() -> Self {
        WebSocketIr {
            max_message_bytes: 1024 * 1024,
            max_messages_per_second: 0,
            binary: true,
            to_client: false,
            require_json: false,
        }
    }
}

/// `ipReputation`: actions per category; the addresses are in [`IpSetIr`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpReputationIr {
    /// Action per category; categories not listed are ignored.
    pub categories: BTreeMap<String, ReputationActionIr>,
}

/// What happens to a request from an address of a category.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ReputationActionIr {
    /// Record a finding.
    Log,
    /// Record a finding and tag the forwarded request.
    Tag(String),
    /// Add to the anomaly score.
    Score(u32),
    /// Refuse the request.
    Block,
}

/// A compiled address set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpSetIr {
    /// Address ranges per category.
    pub categories: BTreeMap<String, IpRangesIr>,
}

/// Address ranges, packed: big-endian `first, last` pairs (both included), sorted and not
/// overlapping, in standard base64 with padding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpRangesIr {
    /// IPv4: 8 bytes per range.
    #[serde(default)]
    pub v4: String,
    /// IPv6: 32 bytes per range.
    #[serde(default)]
    pub v6: String,
}

/// `geo`: rules on the country and network of the client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeoIr {
    /// Rules; every one that matches acts.
    pub rules: Vec<GeoRuleIr>,
}

/// One rule. It matches when every list that is not empty agrees; without any it never does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeoRuleIr {
    /// Name.
    pub name: String,
    /// The client is in one of these countries; `ZZ` is an unknown one.
    #[serde(default)]
    pub countries: Vec<String>,
    /// The client is in none of these countries.
    #[serde(default)]
    pub not_countries: Vec<String>,
    /// The client is in one of these autonomous systems; 0 is an unknown one.
    #[serde(default)]
    pub asns: Vec<u32>,
    /// The client is in none of these autonomous systems.
    #[serde(default)]
    pub not_asns: Vec<u32>,
    /// What happens.
    pub action: ReputationActionIr,
}

/// `tls-fingerprint`: rules on the TLS fingerprint of the client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsFingerprintIr {
    /// Rules; every one that matches acts.
    pub rules: Vec<TlsFingerprintRuleIr>,
}

/// One rule. An entry is a JA4 fingerprint, the beginning of one before `*`, or `none`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsFingerprintRuleIr {
    /// Name.
    pub name: String,
    /// The client has one of these fingerprints.
    #[serde(default)]
    pub ja4: Vec<String>,
    /// The client has none of these fingerprints.
    #[serde(default)]
    pub not_ja4: Vec<String>,
    /// What happens.
    pub action: ReputationActionIr,
}

/// `login-protection`: limits on failed logins.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginProtectionIr {
    /// Where clients log in.
    pub endpoints: Vec<LoginEndpointIr>,
    /// Failures of one client at an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_client: Option<LoginLimitIr>,
    /// Failures for one account at an endpoint, by whichever clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_account: Option<LoginLimitIr>,
    /// All failures at an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_endpoint: Option<LoginLimitIr>,
}

/// One login endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginEndpointIr {
    /// Name.
    pub name: String,
    /// The whole normalised path.
    pub path: String,
    /// Methods.
    pub methods: Vec<String>,
    /// JSON pointer or form name of the account in the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_field: Option<String>,
    /// Statuses of a failed login.
    pub failure_statuses: Vec<u16>,
    /// `Location` of a failed login; `*` at the end stands for any rest.
    #[serde(default)]
    pub failure_locations: Vec<String>,
}

/// Failures allowed in a period and what happens over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginLimitIr {
    /// Failures.
    pub failures: u32,
    /// Period in milliseconds.
    pub period_ms: u64,
    /// What happens to further attempts.
    pub action: ReputationActionIr,
}

/// `caller`: how the token of the caller is verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenIr {
    /// Header with the token, with or without a `Bearer` prefix.
    pub header: String,
    /// Accepted `iss`; empty accepts any.
    #[serde(default)]
    pub issuers: Vec<String>,
    /// Accepted `aud`; empty accepts any.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Public keys: the `keys` of a JSON Web Key Set.
    pub keys: Vec<serde_json::Value>,
}

/// `access-control`: what a caller may reach.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessControlIr {
    /// Every rule for the path and method of a request applies.
    pub rules: Vec<AccessRuleIr>,
    /// Limit of different objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enumeration: Option<EnumerationIr>,
}

/// `accessControl.rules[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessRuleIr {
    /// Name.
    pub name: String,
    /// Path template: `{name}` stands for one segment, `/*` at the end for the path itself and
    /// all below it.
    pub path: String,
    /// Methods; empty means every method but `OPTIONS`.
    pub methods: Vec<String>,
    /// All of these must hold.
    pub require: Vec<ClaimConditionIr>,
    /// The rule does not apply to a caller for whom one of these holds.
    pub unless: Vec<ClaimConditionIr>,
    /// Refuse the request; otherwise only record it.
    pub block: bool,
}

/// A condition on a claim of the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimConditionIr {
    /// Name of the claim, or a JSON pointer.
    pub claim: String,
    /// What it is compared with.
    pub is: ClaimTestIr,
}

/// What a claim is compared with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ClaimTestIr {
    /// It has one of these values.
    AnyOf(Vec<String>),
    /// It has the value of this segment of the path.
    Path(String),
    /// It has the value of this header.
    Header {
        /// Header name.
        name: String,
        /// A request without the header passes.
        optional: bool,
    },
    /// It has every value of this field of the query and the body.
    Field {
        /// JSON pointer or form name.
        name: String,
        /// A request without the field passes.
        optional: bool,
    },
}

/// `accessControl.enumeration`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnumerationIr {
    /// Path templates; an object is what their `{name}` segments hold.
    pub paths: Vec<String>,
    /// Different objects one caller may ask for in the period.
    pub objects: u32,
    /// Period in milliseconds.
    pub period_ms: u64,
    /// What happens to a request for one more.
    pub action: ReputationActionIr,
}

/// `csrf`: requests from other sites.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CsrfIr {
    /// Origins that may send requests, lowercase; the host may start with `*.`.
    pub trusted_origins: Vec<String>,
    /// Whole paths, or beginnings before `*`, that are not checked.
    pub exempt_paths: Vec<String>,
    /// Refuse the request; otherwise only record it.
    pub block: bool,
}

/// `security-headers`: headers of responses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityHeadersIr {
    /// Headers to add, lowercase.
    pub set: std::collections::BTreeMap<String, String>,
    /// Headers to remove, lowercase.
    pub remove: Vec<String>,
    /// Also replace what the backend sent.
    pub replace: bool,
}

/// `file-scan`: uploaded files through the scanner of the installation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileScanIr {
    /// Refuse the request when something is found; otherwise only record it.
    pub block: bool,
}

/// `page-scripts`: the scripts that pages may carry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageScriptsIr {
    /// Paths of the pages; one that ends with `*` is a prefix.
    pub pages: Vec<String>,
    /// Scripts that may be there.
    pub scripts: Vec<PageScriptIr>,
    /// A script of another host needs the `integrity` attribute.
    pub require_integrity: bool,
    /// Refuse a page with another script; otherwise only record it.
    pub block: bool,
}

/// One script of [`PageScriptsIr`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageScriptIr {
    /// Name.
    pub name: String,
    /// Its address (`https://host/path`), or a path on the host of the page; one that ends with
    /// `*` is a prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Base64 of the SHA-256 of an inline script, any of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sha256: Vec<String>,
}

/// `webhooks`: endpoints that take only signed requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhooksIr {
    /// Endpoints; a request must satisfy each one that has its path.
    pub endpoints: Vec<WebhookIr>,
}

/// One endpoint of a sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebhookIr {
    /// Name.
    pub name: String,
    /// Normalized paths; one that ends with `*` is a prefix.
    pub paths: Vec<String>,
    /// How the sender signs.
    pub signature: WebhookSignatureIr,
    /// Secret with the shared secrets, mounted in the data plane.
    pub secret: String,
    /// Its keys; each may have signed.
    pub keys: Vec<String>,
    /// How far the signed time may be off, and how long a delivery is remembered.
    pub tolerance_ms: u64,
    /// Refuse the request; otherwise only record it.
    pub block: bool,
}

/// How a sender signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum WebhookSignatureIr {
    /// `Stripe-Signature`.
    Stripe,
    /// Standard Webhooks, also with the header names of Svix.
    Standard,
    /// One signature in a header of its own.
    #[serde(rename_all = "camelCase")]
    Header {
        /// The header.
        header: String,
        /// Text before the signature.
        prefix: String,
        /// How the signature is written.
        encoding: SignatureEncodingIr,
        /// Hash function of the HMAC.
        hash: SignatureHashIr,
        /// Header with the time in seconds since 1970.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_header: Option<String>,
        /// What is signed before the body; `{timestamp}` stands for the time.
        before: String,
    },
}

/// How a signature is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureEncodingIr {
    /// Hexadecimal.
    Hex,
    /// Base64.
    Base64,
}

/// Hash function of a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureHashIr {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// `api-discovery`: records the endpoints of an API.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiDiscoveryIr {}

/// `bot-protection`: rules for automated clients.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BotProtectionIr {
    /// Rules; the first that matches acts.
    pub rules: Vec<BotRuleIr>,
    /// Zero bits a solved challenge starts with.
    pub difficulty: u32,
    /// How long a solved challenge counts.
    pub valid_seconds: u64,
}

/// One rule. It matches when every list that is not empty has a match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BotRuleIr {
    /// Name.
    pub name: String,
    /// Whole paths, or beginnings before `*`.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Methods.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Parts of the `User-Agent`, in any case.
    #[serde(default)]
    pub user_agents: Vec<String>,
    /// Autonomous systems of the client.
    #[serde(default)]
    pub asns: Vec<u32>,
    /// What the request shows.
    #[serde(default)]
    pub signs: Vec<BotSign>,
    /// What happens.
    pub action: BotActionIr,
}

/// A sign of an automated client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BotSign {
    /// No `User-Agent`.
    NoUserAgent,
    /// The `User-Agent` of an HTTP library or an automation tool.
    Tool,
    /// The `User-Agent` of a crawler.
    Crawler,
    /// The `User-Agent` of a browser without the headers browsers send.
    FakeBrowser,
}

/// What a rule for automated clients does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum BotActionIr {
    /// Let it pass without looking at later rules.
    Allow,
    /// Record a finding.
    Log,
    /// Record a finding and tag the forwarded request.
    Tag(String),
    /// Add to the anomaly score.
    Score(u32),
    /// Answer a page in which a browser proves itself.
    Challenge,
    /// Refuse the request.
    Block,
}

/// `ddosProtection`: adaptive protection per route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdaptiveIr {
    /// `false` only records what would have been shed.
    pub enforce: bool,
    /// A route is judged only above this many requests per second.
    pub min_requests_per_second: u32,
    /// Rate over the baseline, in percent, that counts as an attack (`300` is three times).
    pub rate_percent: u32,
    /// Latency over the baseline, in percent, that counts as distress.
    pub latency_percent: u32,
    /// Seconds of normal traffic before a baseline is used.
    pub learning_seconds: u32,
    /// `Retry-After` of a shed request.
    pub retry_after_seconds: u32,
}

impl Default for AdaptiveIr {
    fn default() -> Self {
        AdaptiveIr {
            enforce: false,
            min_requests_per_second: 50,
            rate_percent: 300,
            latency_percent: 300,
            learning_seconds: 600,
            retry_after_seconds: 10,
        }
    }
}

/// `protocols.ai`: Model Context Protocol servers and LLM APIs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiTrafficIr {
    /// MCP endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpIr>,
    /// LLM endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmIr>,
    /// Prompt-injection signals in tool arguments and prompts.
    #[serde(default)]
    pub prompt_injection: PromptInjectionIr,
}

/// Token budgets of LLM endpoints (`llm-budget`, `llm-usage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmBudgetIr {
    /// Normalized paths.
    pub paths: Vec<String>,
    /// Budgets; each counts on its own.
    pub budgets: Vec<BudgetIr>,
}

/// One budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BudgetIr {
    /// Name.
    pub name: String,
    /// Whose use counts together.
    pub key: BudgetKeyIr,
    /// Tokens in a period.
    pub tokens: u64,
    /// Length of the period; periods count from 1970-01-01 UTC.
    pub period_ms: u64,
    /// Refuse when the budget is used up, or only record.
    pub block: bool,
    /// Count over all pods.
    #[serde(default)]
    pub shared: bool,
}

/// Whose use counts together. A request without the claim or header counts for its client
/// address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum BudgetKeyIr {
    /// A claim of the verified token.
    Claim(String),
    /// A header, such as an API key.
    Header(String),
    /// The client address.
    ClientIp,
}

/// MCP endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpIr {
    /// Normalized paths.
    pub paths: Vec<String>,
    /// Allowed methods; an entry that ends with `*` is a prefix. Empty allows every method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Tools `tools/call` may name; same form.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Longest request body.
    pub max_body_bytes: u32,
    /// Most messages in a batch.
    pub max_batch: u32,
    /// Longest `arguments` of a tool call.
    pub max_argument_bytes: u32,
    /// Oldest protocol version a request may use; empty for any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub min_version: String,
    /// Who may call which tools.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_rules: Vec<ToolRuleIr>,
}

/// A caller of these tools needs these claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolRuleIr {
    /// Name.
    pub name: String,
    /// Tools; an entry that ends with `*` is a prefix.
    pub tools: Vec<String>,
    /// Conditions with [`ClaimTestIr::AnyOf`]; all must hold.
    pub require: Vec<ClaimConditionIr>,
}

impl McpIr {
    /// Default limits for these endpoints.
    pub fn new(paths: Vec<String>) -> Self {
        McpIr {
            paths,
            methods: Vec::new(),
            tools: Vec::new(),
            max_body_bytes: 1024 * 1024,
            max_batch: 20,
            max_argument_bytes: 256 * 1024,
            min_version: String::new(),
            tool_rules: Vec::new(),
        }
    }
}

/// LLM endpoints with a JSON body in the common chat, messages or completion form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LlmIr {
    /// Normalized paths.
    pub paths: Vec<String>,
    /// Allowed models; an entry that ends with `*` is a prefix. Empty allows every model.
    #[serde(default)]
    pub models: Vec<String>,
    /// Longest request body.
    pub max_body_bytes: u32,
    /// Most messages in one request.
    pub max_messages: u32,
    /// Most characters of prompt text.
    pub max_prompt_chars: u32,
    /// Most output tokens a request may ask for; 0 is no limit.
    pub max_output_tokens: u32,
}

impl LlmIr {
    /// Default limits for these endpoints.
    pub fn new(paths: Vec<String>) -> Self {
        LlmIr {
            paths,
            models: Vec::new(),
            max_body_bytes: 4 * 1024 * 1024,
            max_messages: 1000,
            max_prompt_chars: 1_000_000,
            max_output_tokens: 0,
        }
    }
}

/// What a prompt-injection signal does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum PromptInjectionIr {
    /// Not looked for.
    Off,
    /// Counted: a finding without a score.
    #[default]
    Count,
    /// A finding with this score.
    Score(u32),
}
