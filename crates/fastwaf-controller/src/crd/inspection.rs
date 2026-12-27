//! Fields of the inspection plugins: `responseInspection`, `rateLimits[].identity`,
//! `protocols`, `ipReputation`, `geo` and `ddosProtection`. [`crate::inspection`] turns the merged
//! settings into plugin objects.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ObjectRef, OversizeActionSpec, Quantity, UrlSourceSpec};

/// What a failed check does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum CheckActionSpec {
    /// Record a finding.
    Log,
    /// Refuse the request, response or message.
    Block,
}

/// `responseInspection`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.bodyMode)", "message": "bodyMode is required: buffered or streamed"},
    {"rule": "!has(self.maxBodyBytes) || (type(self.maxBodyBytes) == int ? (self.maxBodyBytes >= 1024 && self.maxBodyBytes <= 16777216) : (isQuantity(self.maxBodyBytes) && quantity(self.maxBodyBytes).compareTo(quantity('1Ki')) >= 0 && quantity(self.maxBodyBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxBodyBytes must be between 1Ki and 16Mi"},
    {"rule": "!has(self.contentTypes) || self.contentTypes.all(t, t.matches('^([A-Za-z0-9!#$&^_.+-]+/([A-Za-z0-9!#$&^_.+-]+|[*]|[*][+][A-Za-z0-9!#$&^_.+-]+)|[*]/[*])$'))", "message": "contentTypes entries must be type/subtype, type/*, type/*+suffix or */*"}
]))]
pub struct ResponseInspectionSpec {
    /// Required. `buffered`: the response is held back until its whole body is inspected, so it
    /// can still be replaced. `streamed`: every part is sent on after its inspection; once the
    /// first part is sent, a refusal can only break the response off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_mode: Option<ResponseBodyModeSpec>,
    /// `buffered`: the longest body that is held back, as sent and after decompression,
    /// 1Ki–16Mi (default 1Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<Quantity>,
    /// `buffered`: a longer body is refused (`block`, default) or sent on without inspection
    /// (`allowUninspected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversize_action: Option<OversizeActionSpec>,
    /// Media ranges whose bodies are inspected; replaces the built-in list of text types (text,
    /// JSON, XML, JavaScript, NDJSON, form, GraphQL) as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 3, max = 255)))]
    pub content_types: Option<Vec<String>>,
    /// Largest ratio of decompressed to compressed size (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000))]
    pub max_ratio: Option<i64>,
    /// Check responses against the policy's OpenAPI documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ResponseValidationSpec>,
    /// Data that must not leave, and error details of the application .
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlp: Option<DlpSpec>,
}

/// Delivery of response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ResponseBodyModeSpec {
    /// Held back until inspected.
    Buffered,
    /// Sent on part by part.
    Streamed,
}

/// `responseInspection.validation`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResponseValidationSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// A status the operation does not document: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undocumented_status: Option<CheckActionSpec>,
    /// A media type the documented response does not list: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<CheckActionSpec>,
    /// A JSON body that does not match its schema: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<CheckActionSpec>,
}

/// `responseInspection.dlp`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DlpSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Data patterns, in order; where several match the same place, the first one acts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 64))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "dlp rules must be unique by name"}]))]
    pub rules: Option<Vec<DlpRuleSpec>>,
    /// Stack traces and database errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaks: Option<LeaksSpec>,
}

/// `responseInspection.dlp.rules[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.detect) != has(self.pattern)", "message": "exactly one of detect, pattern is required"},
    {"rule": "!has(self.keepLast) || (has(self.action) && self.action == 'mask')", "message": "keepLast is only used with action mask"}
]))]
pub struct DlpRuleSpec {
    /// Name (merge key); findings carry `dlp.<name>`.
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub name: String,
    /// Built-in detector: `cardNumber`, `secrets` (private keys and access keys of common
    /// providers) or `signedTokens` (JSON web tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect: Option<DlpDetectSpec>,
    /// Your own pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<DlpPatternSpec>,
    /// `log` (default), `mask` (overwrite the match with `*`) or `block` (refuse the response).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<DlpActionSpec>,
    /// `mask`: characters left readable at the end, 0–4 (default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 4))]
    pub keep_last: Option<i64>,
}

/// Built-in data detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum DlpDetectSpec {
    /// Payment card numbers with a valid check digit.
    CardNumber,
    /// Private keys and access keys.
    Secrets,
    /// Signed JSON web tokens.
    SignedTokens,
}

/// `responseInspection.dlp.rules[].pattern`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DlpPatternSpec {
    /// Regular expression in linear syntax; it must not match the empty string.
    #[schemars(length(min = 1, max = 1024))]
    pub regex: String,
    /// Longest match in bytes, 1–4096 (default 256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4096))]
    pub max_length: Option<i64>,
}

/// What a data match does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum DlpActionSpec {
    /// Record a finding.
    Log,
    /// Overwrite the match.
    Mask,
    /// Refuse the response.
    Block,
}

/// `responseInspection.dlp.leaks`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LeaksSpec {
    /// Look for stack traces (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_traces: Option<bool>,
    /// Look for database error messages (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_errors: Option<bool>,
    /// Look at every response, not only at those with a status of 400 and above (default
    /// false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any_status: Option<bool>,
    /// `log` (default), `replace` (a generic body, the status stays) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<LeakActionSpec>,
}

/// What a response with error details does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum LeakActionSpec {
    /// Record a finding.
    Log,
    /// Replace the body.
    Replace,
    /// Refuse the response.
    Block,
}

/// `rateLimits[].identity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.jwt) != has(self.apiKey)", "message": "exactly one of jwt, apiKey is required"}
]))]
pub struct RateLimitIdentitySpec {
    /// Key `jwtClaim`: a claim of a verified token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtClaimSpec>,
    /// Key `apiKey`: where the key is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ApiKeySpec>,
    /// What counts a request without a verified identity: `clientIP` (default), `route` or
    /// `clientIPAndRoute`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_key: Option<FallbackKeySpec>,
}

/// Key of requests without an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum FallbackKeySpec {
    /// The resolved client address.
    #[serde(rename = "clientIP")]
    ClientIp,
    /// The route.
    #[serde(rename = "route")]
    Route,
    /// Both.
    #[serde(rename = "clientIPAndRoute")]
    ClientIpAndRoute,
}

/// `rateLimits[].identity.jwt`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct JwtClaimSpec {
    /// Claim that identifies the caller, a string or an integer (default `sub`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub claim: Option<String>,
    /// Header with the token, with or without `Bearer` (default `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub header: Option<String>,
    /// Accepted `iss` values (default any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16))]
    #[schemars(inner(length(min = 1, max = 512)))]
    pub issuers: Option<Vec<String>>,
    /// Accepted `aud` values (default any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16))]
    #[schemars(inner(length(min = 1, max = 512)))]
    pub audiences: Option<Vec<String>>,
    /// Public keys that verify the token.
    pub jwks: JwksSpec,
}

/// A JSON Web Key Set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.inline) != has(self.url)", "message": "exactly one of inline, url is required"},
    {"rule": "!has(self.refreshInterval) || has(self.url)", "message": "refreshInterval is only used with url"}
]))]
pub struct JwksSpec {
    /// The key set as JSON (`{"keys": [...]}`), public keys only, at most 32 keys and 16 KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16384))]
    pub inline: Option<String>,
    /// Address of the key set. The controller fetches it with the settings of remote
    /// specification sources and keeps the last good set when a fetch fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<UrlSourceSpec>,
    /// How often the address is read (default 5m, at least the controller's
    /// `sources.remote.minRefreshSeconds`, at most 24h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) <= duration('24h')", "message": "refreshInterval must be at most 24h"}]))]
    pub refresh_interval: Option<String>,
}

/// `rateLimits[].identity.apiKey`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.header) != has(self.query)", "message": "exactly one of header, query is required"}
]))]
pub struct ApiKeySpec {
    /// Header that carries the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub header: Option<String>,
    /// Query parameter that carries the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub query: Option<String>,
}

/// `protocols`: inspection of protocols inside HTTP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolsSpec {
    /// GraphQL endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<GraphQlSpec>,
    /// gRPC, gRPC-Web and Connect messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcSpec>,
    /// Messages of WebSocket connections. Only FastWAF's own
    /// gateway passes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket: Option<WebSocketSpec>,
    /// Model Context Protocol servers and LLM APIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiTrafficSpec>,
}

/// `protocols.graphql`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GraphQlSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Paths of the endpoints (default `/graphql`); `/*` at the end covers everything below.
    /// Bodies with the type `application/graphql`
    /// are inspected on every path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 1024), regex(pattern = r"^/")))]
    pub paths: Option<Vec<String>>,
    /// `FastWafApiSpec` of type `graphqlSchema`. Without it unknown fields are not reported and
    /// list sizes come only from `first`, `last` and `limit` arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_ref: Option<ObjectRef>,
    /// Deepest field nesting with fragments expanded (default 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub max_depth: Option<i64>,
    /// Highest total cost (default 10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000000))]
    pub max_cost: Option<i64>,
    /// Most aliased fields with fragments expanded (default 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 100000))]
    pub max_aliases: Option<i64>,
    /// Most operations in one batch (default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub max_batch: Option<i64>,
    /// Most tokens in one document (default 10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000))]
    pub max_tokens: Option<i64>,
    /// Items assumed for a list field without a `first`, `last` or `limit` argument (default
    /// 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000))]
    pub default_list_size: Option<i64>,
    /// Cost of single fields as `Type.field`, or `field` without a schema (default 1 each).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("maxProperties" = 256))]
    pub field_costs: Option<BTreeMap<String, i64>>,
    /// Allow `__schema` and `__type` (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection: Option<bool>,
    /// Allow requests that name a stored query by its hash without its text (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted_queries: Option<bool>,
    /// A field the schema does not have: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_field: Option<CheckActionSpec>,
}

/// `protocols.grpc`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxMessageBytes) || (type(self.maxMessageBytes) == int ? (self.maxMessageBytes >= 1 && self.maxMessageBytes <= 16777216) : (isQuantity(self.maxMessageBytes) && quantity(self.maxMessageBytes).isGreaterThan(quantity('0')) && quantity(self.maxMessageBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxMessageBytes must be between 1 and 16Mi"}
]))]
pub struct GrpcSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `FastWafApiSpec` of type `protobufDescriptorSet`. Required in the merged policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_set_ref: Option<ObjectRef>,
    /// Deepest message nesting (default 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100))]
    pub max_depth: Option<i64>,
    /// Longest message, as sent and decompressed (default 4Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<Quantity>,
    /// Most messages in one request; 0 is no limit (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 1000000000))]
    pub max_messages: Option<i64>,
    /// Most fields and elements in one message (default 100000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 10000000))]
    pub max_fields: Option<i64>,
    /// A method the descriptors do not have: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_method: Option<CheckActionSpec>,
    /// A field number the message type does not have: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_field: Option<CheckActionSpec>,
}

/// `protocols.websocket`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxMessageBytes) || (type(self.maxMessageBytes) == int ? (self.maxMessageBytes >= 1 && self.maxMessageBytes <= 16777216) : (isQuantity(self.maxMessageBytes) && quantity(self.maxMessageBytes).isGreaterThan(quantity('0')) && quantity(self.maxMessageBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxMessageBytes must be between 1 and 16Mi"}
]))]
pub struct WebSocketSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Longest message, decompressed (default 1Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<Quantity>,
    /// Most messages per second from one client connection; 0 is no limit (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 1000000))]
    pub max_messages_per_second: Option<i64>,
    /// Allow binary messages from the client (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<bool>,
    /// Inspect messages of the backend too (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_client: Option<bool>,
    /// Refuse text messages of the client that are not JSON (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_json: Option<bool>,
}

/// `protocols.ai`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiTrafficSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Model Context Protocol servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpSpec>,
    /// LLM APIs with a JSON body in the common chat, messages or completion form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmSpec>,
    /// Signals of prompt injection in tool arguments and prompts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_injection: Option<PromptInjectionSpec>,
}

/// `protocols.ai.mcp`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxBodyBytes) || (type(self.maxBodyBytes) == int ? (self.maxBodyBytes >= 1 && self.maxBodyBytes <= 16777216) : (isQuantity(self.maxBodyBytes) && quantity(self.maxBodyBytes).isGreaterThan(quantity('0')) && quantity(self.maxBodyBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxBodyBytes must be between 1 and 16Mi"},
    {"rule": "!has(self.maxArgumentBytes) || (type(self.maxArgumentBytes) == int ? (self.maxArgumentBytes >= 1 && self.maxArgumentBytes <= 16777216) : (isQuantity(self.maxArgumentBytes) && quantity(self.maxArgumentBytes).isGreaterThan(quantity('0')) && quantity(self.maxArgumentBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxArgumentBytes must be between 1 and 16Mi"}
]))]
pub struct McpSpec {
    /// Paths of the endpoints (default `/mcp`); `/*` at the end covers everything below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 1024), regex(pattern = r"^/")))]
    pub paths: Option<Vec<String>>,
    /// Allowed methods; an entry that ends with `*` is a prefix (default every method).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    #[schemars(inner(length(min = 1, max = 256)))]
    pub methods: Option<Vec<String>>,
    /// Tools a `tools/call` may name; same form (default every tool).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    #[schemars(inner(length(min = 1, max = 256)))]
    pub tools: Option<Vec<String>>,
    /// Longest request body (default 1Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<Quantity>,
    /// Most messages in a batch (default 20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub max_batch: Option<i64>,
    /// Longest `arguments` of a tool call (default 256Ki).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_argument_bytes: Option<Quantity>,
    /// Oldest protocol version, such as `2026-07-28`; a request with an older one or without
    /// `MCP-Protocol-Version` is refused (default any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))]
    pub min_protocol_version: Option<String>,
    /// Tools that need claims of the caller. Every rule for a tool applies. Requires
    /// `callerIdentity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 64))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "toolRules must be unique by name"}]))]
    pub tool_rules: Option<Vec<ToolRuleSpec>>,
}

/// `protocols.ai.mcp.toolRules[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ToolRuleSpec {
    /// Name, unique in the policy.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// Tools, in any letter case; an entry that ends with `*` is a prefix.
    #[schemars(length(min = 1, max = 64), inner(length(min = 1, max = 256)))]
    pub tools: Vec<String>,
    /// Conditions on the token; all must hold.
    #[schemars(length(min = 1, max = 8))]
    pub require: Vec<ClaimValuesSpec>,
}

/// `protocols.ai.llm`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.maxBodyBytes) || (type(self.maxBodyBytes) == int ? (self.maxBodyBytes >= 1 && self.maxBodyBytes <= 16777216) : (isQuantity(self.maxBodyBytes) && quantity(self.maxBodyBytes).isGreaterThan(quantity('0')) && quantity(self.maxBodyBytes).compareTo(quantity('16Mi')) <= 0))", "message": "maxBodyBytes must be between 1 and 16Mi"}
]))]
pub struct LlmSpec {
    /// Paths of the endpoints (default `/v1/chat/completions`, `/v1/messages`,
    /// `/v1/completions`); `/*` at the end covers everything below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 1024), regex(pattern = r"^/")))]
    pub paths: Option<Vec<String>>,
    /// Allowed models; an entry that ends with `*` is a prefix (default every model).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    #[schemars(inner(length(min = 1, max = 256)))]
    pub models: Option<Vec<String>>,
    /// Longest request body (default 4Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<Quantity>,
    /// Most messages in one request (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000))]
    pub max_messages: Option<i64>,
    /// Most characters of prompt text (default 1000000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100000000))]
    pub max_prompt_chars: Option<i64>,
    /// Most output tokens a request may ask for; 0 is no limit (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 1000000000))]
    pub max_output_tokens: Option<i64>,
    /// How many tokens a caller may use in a period. The usage is read from the answers, so the
    /// request that uses up a budget is still answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "tokenBudgets must be unique by name"}]))]
    pub token_budgets: Option<Vec<TokenBudgetSpec>>,
}

/// `protocols.ai.llm.tokenBudgets[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.key == 'claim') == has(self.claim)", "message": "key claim requires claim, and claim requires key claim"},
    {"rule": "(self.key == 'header') == has(self.header)", "message": "key header requires header, and header requires key header"}
]))]
pub struct TokenBudgetSpec {
    /// Name, unique in the policy; the audit log shows `llm-budget.<name>`.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// Whose tokens count together: `claim` (of the token of `callerIdentity`), `header` or
    /// `clientIP`. A request without the claim or header counts for its client address.
    pub key: BudgetKeySpec,
    /// The claim, such as `sub`, or a JSON pointer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub claim: Option<String>,
    /// The header with the API key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 256),
        regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
    )]
    pub header: Option<String>,
    /// Tokens of prompts and answers together in one `period`.
    #[schemars(range(min = 1, max = 1000000000000_i64))]
    pub tokens: i64,
    /// Length of the period (default `24h`). Periods count from 1970-01-01 UTC, so `1h` begins
    /// at full hours and `24h` at midnight UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 32), regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1m') && duration(self) <= duration('744h')", "message": "period must be between 1m and 744h"}]))]
    pub period: Option<String>,
    /// `block` (default, 429) or `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
    /// Counts over all pods (Enterprise, `ratelimit.distributed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distributed: Option<bool>,
}

/// `protocols.ai.llm.tokenBudgets[].key`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum BudgetKeySpec {
    /// A claim of the verified token.
    #[serde(rename = "claim")]
    Claim,
    /// A request header.
    #[serde(rename = "header")]
    Header,
    /// The client address.
    #[default]
    #[serde(rename = "clientIP")]
    ClientIp,
}

/// `protocols.ai.promptInjection`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(has(self.action) && self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct PromptInjectionSpec {
    /// `ignore`, `count` (default: a finding without a score) or `score`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<PromptInjectionActionSpec>,
    /// Score of a finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// What a prompt-injection signal does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum PromptInjectionActionSpec {
    /// Not looked for.
    Ignore,
    /// A finding without a score.
    Count,
    /// A finding with a score.
    Score,
}

/// `ipReputation`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IpReputationSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Address lists: `FastWafRuleSet` objects of type `ipReputation`, or the rule set the rule
    /// feed installs. Another namespace needs a ReferenceGrant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8))]
    pub rule_set_refs: Option<Vec<ObjectRef>>,
    /// Action per category; categories without an entry are ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("minProperties" = 1, "maxProperties" = 64))]
    pub categories: Option<BTreeMap<String, ReputationActionSpec>>,
}

/// `ipReputation.categories.<name>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct ReputationActionSpec {
    /// `log`, `tag` (tell the backend), `score` (add to the anomaly score) or `block`.
    pub action: ReputationActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// What happens to a request from a listed address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ReputationActionKind {
    /// Record a finding.
    #[default]
    Log,
    /// Record a finding and tag the request.
    Tag,
    /// Add to the anomaly score.
    Score,
    /// Refuse the request.
    Block,
}

/// `geo`: rules on the country and network of the client. The data plane looks both up in the
/// databases that `geo` of the Helm chart mounts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GeoSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Rules; every one that matches acts, and one with `block` refuses the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "geo rules must be unique by name"}]))]
    pub rules: Option<Vec<GeoRuleSpec>>,
}

/// `geo.rules[]`. A rule matches when all its conditions do.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.countries) || has(self.notCountries) || has(self.asns) || has(self.notAsns)", "message": "a rule needs countries, notCountries, asns or notAsns"},
    {"rule": "!(has(self.countries) && has(self.notCountries)) && !(has(self.asns) && has(self.notAsns))", "message": "use either a list or its not form"},
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct GeoRuleSpec {
    /// Name, unique in the policy; the audit log shows `geo.<name>`.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$")
    )]
    pub name: String,
    /// The client is in one of these countries: two-letter ISO 3166-1 codes, `ZZ` for an
    /// address without a known country.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 250), inner(regex(pattern = r"^[A-Z]{2}$")))]
    pub countries: Option<Vec<String>>,
    /// The client is in none of these countries. An address without a known country matches,
    /// unless `ZZ` is listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 250), inner(regex(pattern = r"^[A-Z]{2}$")))]
    pub not_countries: Option<Vec<String>>,
    /// The client is in one of these autonomous systems; 0 is an unknown one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 500),
        inner(range(min = 0, max = 4_294_967_295_i64))
    )]
    pub asns: Option<Vec<i64>>,
    /// The client is in none of these autonomous systems. An address without a known one
    /// matches, unless 0 is listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 500),
        inner(range(min = 0, max = 4_294_967_295_i64))
    )]
    pub not_asns: Option<Vec<i64>>,
    /// `log`, `tag` (tell the backend), `score` (add to the anomaly score) or `block`.
    pub action: ReputationActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// `tlsFingerprint`: rules on the JA4 fingerprint of the TLS client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TlsFingerprintSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Rules; every one that matches acts, and one with `block` refuses the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "tlsFingerprint rules must be unique by name"}]))]
    pub rules: Option<Vec<TlsFingerprintRuleSpec>>,
}

/// `tlsFingerprint.rules[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.ja4) != has(self.notJa4)", "message": "a rule needs either ja4 or notJa4"},
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct TlsFingerprintRuleSpec {
    /// Name, unique in the policy; the audit log shows `tls-fingerprint.<name>`.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$")
    )]
    pub name: String,
    /// The client has one of these JA4 fingerprints. An entry may be the beginning of a
    /// fingerprint before `*`; `none` is a client without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 500),
        inner(regex(
            pattern = r"^(none|[a-zA-Z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}|[a-zA-Z0-9_]{1,35}\*)$"
        ))
    )]
    pub ja4: Option<Vec<String>>,
    /// The client has none of these fingerprints. A client without one matches, unless `none`
    /// is listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 500),
        inner(regex(
            pattern = r"^(none|[a-zA-Z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}|[a-zA-Z0-9_]{1,35}\*)$"
        ))
    )]
    pub not_ja4: Option<Vec<String>>,
    /// `log`, `tag` (tell the backend), `score` (add to the anomaly score) or `block`.
    pub action: ReputationActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// `loginProtection`: limits on failed logins. Each data-plane pod counts on its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginProtectionSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Where clients log in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "login endpoints must be unique by name"}]))]
    pub endpoints: Option<Vec<LoginEndpointSpec>>,
    /// Failures of one client address (IPv6: one /64) at an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_client: Option<LoginLimitSpec>,
    /// Failures for one account at an endpoint, from any address. Needs `accountField`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_account: Option<LoginLimitSpec>,
    /// All failures at an endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_endpoint: Option<LoginLimitSpec>,
}

/// `loginProtection.endpoints[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginEndpointSpec {
    /// Name, unique in the policy.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// The whole path that takes the credentials, without the query.
    #[schemars(length(min = 1, max = 1024), regex(pattern = r"^/[^?#*]*$"))]
    pub path: String,
    /// Methods (default `POST`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 4), inner(regex(pattern = r"^[A-Z]{1,16}$")))]
    pub methods: Option<Vec<String>>,
    /// Where the body has the account: a JSON pointer, or `/` and the name of a form field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 2, max = 256), regex(pattern = r"^/.+$"))]
    pub account_field: Option<String>,
    /// Statuses that say the login failed (default 401 and 403).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16), inner(range(min = 200, max = 599)))]
    pub failure_statuses: Option<Vec<i64>>,
    /// Values of the `Location` header that say the login failed, for an application that
    /// redirects; `*` at the end stands for any rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8), inner(length(min = 1, max = 512)))]
    pub failure_locations: Option<Vec<String>>,
}

/// A limit of `loginProtection`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct LoginLimitSpec {
    /// Failed logins allowed in `period`.
    #[schemars(range(min = 1, max = 1_000_000))]
    pub failures: i64,
    /// Period (duration, default 10m, at most 24h). The count drains evenly over it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1s') && duration(self) <= duration('24h')", "message": "period must be between 1s and 24h"}]))]
    pub period: Option<String>,
    /// What happens to further attempts: `log`, `tag` (tell the backend), `score` (add to the
    /// anomaly score) or `block` (429 with `Retry-After`).
    pub action: ReputationActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// `pageScripts`: the scripts that pages may carry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PageScriptsSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Paths of the pages; one that ends with `*` is a prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 1024), regex(pattern = r"^/[^?#*]*\*?$")))]
    pub pages: Option<Vec<String>>,
    /// Scripts that may be there. Every other one is a finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 128))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "scripts must be unique by name"}]))]
    pub scripts: Option<Vec<PageScriptSpec>>,
    /// Scripts of other hosts need the `integrity` attribute, with which the browser refuses a
    /// changed script (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_integrity: Option<bool>,
    /// What happens to a page with another script: `log` (default) or `block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
}

/// `pageScripts.scripts[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.url) != has(self.sha256)", "message": "exactly one of url, sha256 is required"}
]))]
pub struct PageScriptSpec {
    /// Name, unique in the policy.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// Address of the script, or a path on the host of the page; one that ends with `*` is a
    /// prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 1024),
        regex(pattern = r"^(https://[^/*#@\s]+)?/[^*#\s]*\*?$")
    )]
    pub url: Option<String>,
    /// SHA-256 of an inline script in base64, as in a content security policy; any of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 44, max = 44), regex(pattern = r"^[A-Za-z0-9+/]{43}=$")))]
    pub sha256: Option<Vec<String>>,
    /// Why the page needs it, for whoever reviews the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 500))]
    pub reason: Option<String>,
}

/// `webhooks`: endpoints that take only requests signed by their sender, in time and once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhooksSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Endpoints. A request must satisfy each one that has its path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "webhook endpoints must be unique by name"}]))]
    pub endpoints: Option<Vec<WebhookSpec>>,
}

/// `webhooks.endpoints[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.sender == 'custom') == has(self.custom)", "message": "sender custom requires custom, and custom requires sender custom"}
]))]
pub struct WebhookSpec {
    /// Name, unique in the policy.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// Paths; one that ends with `*` is a prefix. Requests of every method need a signature.
    #[schemars(length(min = 1, max = 16))]
    #[schemars(inner(length(min = 1, max = 1024), regex(pattern = r"^/[^?#*]*\*?$")))]
    pub paths: Vec<String>,
    /// Who sends, which tells how the signature looks.
    pub sender: WebhookSenderSpec,
    /// `custom`: how the signature looks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<WebhookSignatureSpec>,
    /// The shared secret.
    pub secret: WebhookSecretSpec,
    /// How far the signed time may be off, and how long a delivery is remembered so that it
    /// passes only once (duration, default 5m, 1s to 24h). Each data-plane pod remembers its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1s') && duration(self) <= duration('24h')", "message": "tolerance must be between 1s and 24h"}]))]
    pub tolerance: Option<String>,
    /// What happens to other requests: `block` (default) or `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
}

/// `webhooks.endpoints[].sender`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum WebhookSenderSpec {
    /// GitHub (`X-Hub-Signature-256`).
    Github,
    /// Shopify (`X-Shopify-Hmac-Sha256`).
    Shopify,
    /// Slack (`X-Slack-Signature`).
    Slack,
    /// Standard Webhooks, as many services and Svix send them (`webhook-signature`).
    #[default]
    Standard,
    /// Stripe (`Stripe-Signature`).
    Stripe,
    /// Another sender that signs with HMAC.
    Custom,
}

/// `webhooks.endpoints[].secret`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSecretSpec {
    /// A Secret that the chart value `webhooks.secrets` mounts.
    #[schemars(
        length(min = 1, max = 253),
        regex(pattern = r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
    )]
    pub name: String,
    /// Keys of the Secret; each may have signed. Name the new and the old one to change a
    /// secret.
    #[schemars(length(min = 1, max = 4))]
    #[schemars(inner(
        length(min = 1, max = 253),
        regex(pattern = r"^[A-Za-z0-9_-][A-Za-z0-9._-]*$")
    ))]
    pub keys: Vec<String>,
}

/// `webhooks.endpoints[].custom`: an HMAC of the body, or of a text and the body, in a header.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.timestampHeader) == (has(self.signed) && self.signed.contains('{timestamp}'))", "message": "timestampHeader and {timestamp} in signed need each other"}
]))]
pub struct WebhookSignatureSpec {
    /// Header with the signature.
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub header: String,
    /// Text before the signature in the header, such as `sha256=`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    pub prefix: Option<String>,
    /// How the signature is written (default `hex`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<SignatureEncodingSpec>,
    /// Hash function (default `SHA256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<SignatureHashSpec>,
    /// Header with the time in seconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub timestamp_header: Option<String>,
    /// What is signed (default `{body}`), such as `{timestamp}.{body}`. The body comes last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 6, max = 256))]
    #[schemars(regex(pattern = r"^[^{}]*(\{timestamp\}[^{}]*)?\{body\}$"))]
    pub signed: Option<String>,
}

/// `webhooks.endpoints[].custom.encoding`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum SignatureEncodingSpec {
    /// Hexadecimal.
    #[default]
    Hex,
    /// Base64.
    Base64,
}

/// `webhooks.endpoints[].custom.hash`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(inline)]
pub enum SignatureHashSpec {
    /// SHA-256.
    #[default]
    SHA256,
    /// SHA-512.
    SHA512,
}

/// `apiDiscovery`: every pod keeps the endpoints it sees in memory, with the names and types of
/// parameters and body members but without values; `fastwaf apis` reads them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiDiscoverySpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// `callerIdentity`: the token that says who sends a request. FastWAF verifies its signature,
/// validity, issuer and audience.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerIdentitySpec {
    /// A JSON Web Token.
    pub jwt: CallerTokenSpec,
}

/// `callerIdentity.jwt`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerTokenSpec {
    /// Header with the token, with or without `Bearer` (default `authorization`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub header: Option<String>,
    /// Accepted `iss` values (default any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16))]
    #[schemars(inner(length(min = 1, max = 512)))]
    pub issuers: Option<Vec<String>>,
    /// Accepted `aud` values (default any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16))]
    #[schemars(inner(length(min = 1, max = 512)))]
    pub audiences: Option<Vec<String>>,
    /// Public keys that verify the token.
    pub jwks: JwksSpec,
}

/// `accessControl`: conditions on the token of the caller, and a limit on how many different
/// objects one caller asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessControlSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Rules; every rule for the path and method of a request applies. They need
    /// `callerIdentity`, and a request without a valid token is answered with 401.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 64))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "accessControl rules must be unique by name"}]))]
    pub rules: Option<Vec<AccessRuleSpec>>,
    /// Limit of different objects for one caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enumeration: Option<EnumerationSpec>,
}

/// `accessControl.rules[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessRuleSpec {
    /// Name, unique in the policy; the audit log shows `access-control.<name>`.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9-]{0,62}$")
    )]
    pub name: String,
    /// Path without the query. `{name}` stands for one segment; `/*` at the end stands for the
    /// path itself and everything below it.
    #[schemars(length(min = 1, max = 512), regex(pattern = r"^/[^?#]*$"))]
    pub path: String,
    /// Methods (default all but `OPTIONS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8), inner(regex(pattern = r"^[A-Z]{1,16}$")))]
    pub methods: Option<Vec<String>>,
    /// Conditions on the token; all must hold.
    #[schemars(length(min = 1, max = 8))]
    pub require: Vec<ClaimConditionSpec>,
    /// Callers the rule does not restrict, such as administrators: one of these holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8))]
    pub unless: Option<Vec<ClaimValuesSpec>>,
    /// `block` (default) or `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
}

/// `accessControl.rules[].require[]`: a claim and what it must be equal to. A claim with a list
/// needs one item that is equal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "[has(self.values), has(self.path), has(self.field), has(self.header)].filter(x, x).size() == 1", "message": "exactly one of values, path, field, header is required"},
    {"rule": "!has(self.optional) || has(self.field) || has(self.header)", "message": "optional is only used with field and header"}
]))]
pub struct ClaimConditionSpec {
    /// Name of the claim, or a JSON pointer such as `/realm_access/roles`.
    #[schemars(length(min = 1, max = 256))]
    pub claim: String,
    /// The claim has one of these values. `scope` and `scp` are read as lists with spaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32), inner(length(min = 1, max = 256)))]
    pub values: Option<Vec<String>>,
    /// Name of a `{name}` segment of the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub path: Option<String>,
    /// A field of the query or the body: a JSON pointer, or `/` and a form name. When it is
    /// there several times, each value must be equal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 2, max = 256), regex(pattern = r"^/.+$"))]
    pub field: Option<String>,
    /// Name of a header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"))]
    pub header: Option<String>,
    /// A request without the field or header passes (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
}

/// `accessControl.rules[].unless[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClaimValuesSpec {
    /// Name of the claim, or a JSON pointer such as `/realm_access/roles`.
    #[schemars(length(min = 1, max = 256))]
    pub claim: String,
    /// The claim has one of these values. `scope` and `scp` are read as lists with spaces.
    #[schemars(length(min = 1, max = 32), inner(length(min = 1, max = 256)))]
    pub values: Vec<String>,
}

/// `accessControl.enumeration`: a caller is the subject of a valid token, else the client
/// address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct EnumerationSpec {
    /// Paths of objects, such as `/invoices/{id}`.
    #[schemars(length(min = 1, max = 32))]
    #[schemars(inner(length(min = 1, max = 512), regex(pattern = r"^/[^?#]*\{[^?#]*$")))]
    pub paths: Vec<String>,
    /// Different objects one caller may ask for in `period`.
    #[schemars(range(min = 1, max = 1000))]
    pub objects: i64,
    /// Period (duration, default 10m, at most 24h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1s') && duration(self) <= duration('24h')", "message": "period must be between 1s and 24h"}]))]
    pub period: Option<String>,
    /// What happens to a request for one more: `log`, `tag` (tell the backend), `score` (add to
    /// the anomaly score) or `block` (429 with `Retry-After`).
    pub action: ReputationActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// `csrf`: a request that changes something (any method but `GET`, `HEAD` and `OPTIONS`) must
/// come from the site itself or from a trusted origin. The browser says where it comes from;
/// clients that are no browsers are not affected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsrfSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Other origins that may send such requests, as `https://app.example.com`. A host that
    /// starts with `*.` stands for all its subdomains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(max = 64),
        inner(
            length(max = 300),
            regex(pattern = r"^https?://(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$")
        )
    )]
    pub trusted_origins: Option<Vec<String>>,
    /// Whole paths, or beginnings of paths before `*`, that other sites may post to, such as
    /// the return address of a payment or login service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(max = 32),
        inner(length(max = 1024), regex(pattern = r"^/[^?#*]*\*?$"))
    )]
    pub exempt_paths: Option<Vec<String>>,
    /// `block` (default) or `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
}

/// `securityHeaders`: a field that is set adds its header to responses that lack it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityHeadersSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `Strict-Transport-Security`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_transport_security: Option<HstsSpec>,
    /// `Content-Security-Policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 4096), regex(pattern = r"^[ -~]+$"))]
    pub content_security_policy: Option<String>,
    /// `Content-Security-Policy-Report-Only`: the browser reports but does not block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 4096), regex(pattern = r"^[ -~]+$"))]
    pub content_security_policy_report_only: Option<String>,
    /// `X-Content-Type-Options: nosniff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_sniff: Option<bool>,
    /// `X-Frame-Options`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_options: Option<FrameOptions>,
    /// `Referrer-Policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(
        pattern = r"^(no-referrer|no-referrer-when-downgrade|origin|origin-when-cross-origin|same-origin|strict-origin|strict-origin-when-cross-origin|unsafe-url)$"
    ))]
    pub referrer_policy: Option<String>,
    /// `Permissions-Policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 4096), regex(pattern = r"^[ -~]+$"))]
    pub permissions_policy: Option<String>,
    /// Headers of the backend to remove, such as `Server` and `X-Powered-By`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(max = 32),
        inner(length(max = 128), regex(pattern = r"^[A-Za-z0-9-]+$"))
    )]
    pub remove: Option<Vec<String>>,
    /// Also replace the headers above when the backend sends its own (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<bool>,
}

/// `securityHeaders.strictTransportSecurity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [{"rule": "!has(self.preload) || !self.preload || (has(self.includeSubDomains) && self.includeSubDomains && self.maxAgeSeconds >= 31536000)", "message": "preload needs includeSubDomains and maxAgeSeconds of at least 31536000"}]))]
pub struct HstsSpec {
    /// How long the browser uses only HTTPS for the host; 0 makes it forget.
    #[schemars(range(min = 0, max = 63_072_000))]
    pub max_age_seconds: i64,
    /// Also for all subdomains (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_sub_domains: Option<bool>,
    /// Agree to be in the lists that browsers ship with (default false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preload: Option<bool>,
}

/// `X-Frame-Options`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum FrameOptions {
    /// No page may show it in a frame.
    Deny,
    /// Only pages of the same origin.
    SameOrigin,
}

/// `fileScan`: uploaded files go to the antivirus scanner that the installation is configured
/// with (`fileScan` in the Helm values) before the request is forwarded. When it gives no
/// answer, the failure mode of the policy applies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileScanSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// When something is found: `block` (default) or `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<BlockOrLog>,
}

/// Action of a check that finds or does not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum BlockOrLog {
    /// Refuse the request.
    #[default]
    Block,
    /// Record a finding.
    Log,
}

/// `botProtection`: rules for automated clients. The first rule that matches a request acts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BotProtectionSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Settings of the action `challenge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<BotChallengeSpec>,
    /// Rules in order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "self.all(a, self.exists_one(b, a.name == b.name))", "message": "botProtection rules must be unique by name"}]))]
    pub rules: Option<Vec<BotRuleSpec>>,
}

/// `botProtection.challenge`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BotChallengeSpec {
    /// Work for the browser, in bits (default 17); each one more doubles it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 8, max = 22))]
    pub difficulty: Option<i64>,
    /// How long a client that solved it is not asked again (duration, default 1h, at most 168h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1m') && duration(self) <= duration('168h')", "message": "validity must be between 1m and 168h"}]))]
    pub validity: Option<String>,
}

/// `botProtection.rules[]`. A rule matches when all its conditions do; without any it matches
/// every request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(self.action == 'tag') == has(self.tag)", "message": "action tag requires tag, and tag requires action tag"},
    {"rule": "(self.action == 'score') == has(self.score)", "message": "action score requires score, and score requires action score"}
]))]
pub struct BotRuleSpec {
    /// Name, unique in the policy; the audit log shows `bot-protection.<name>`.
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9][a-z0-9.-]{0,62}$")
    )]
    pub name: String,
    /// Whole paths, or beginnings of paths before `*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 32),
        inner(length(max = 1024), regex(pattern = r"^/[^?#*]*\*?$"))
    )]
    pub paths: Option<Vec<String>>,
    /// Methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8), inner(regex(pattern = r"^[A-Z]{1,16}$")))]
    pub methods: Option<Vec<String>>,
    /// The `User-Agent` contains one of these texts, in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 64), inner(length(min = 1, max = 128)))]
    pub user_agents: Option<Vec<String>>,
    /// The client is in one of these autonomous systems. Needs the network database of `geo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 64),
        inner(range(min = 1, max = 4_294_967_295_i64))
    )]
    pub asns: Option<Vec<i64>>,
    /// The request shows one of these signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 4))]
    pub signs: Option<Vec<BotSignSpec>>,
    /// `allow` (skip the rules after it), `log`, `tag` (tell the backend), `score` (add to the
    /// anomaly score), `challenge` (a page in which a browser proves itself) or `block`.
    pub action: BotActionKind,
    /// `tag`: value added to `X-Fastwaf-Tags`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,62}$"))]
    pub tag: Option<String>,
    /// `score`: points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000))]
    pub score: Option<i64>,
}

/// A sign of an automated client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum BotSignSpec {
    /// No `User-Agent`.
    NoUserAgent,
    /// The `User-Agent` of an HTTP library or an automation tool.
    Tool,
    /// The `User-Agent` of a crawler.
    Crawler,
    /// The `User-Agent` of a browser without the headers browsers send.
    FakeBrowser,
}

/// Action of a rule for automated clients.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(inline)]
pub enum BotActionKind {
    /// Skip the rules after it.
    Allow,
    /// Record a finding.
    #[default]
    Log,
    /// Tag the forwarded request.
    Tag,
    /// Add to the anomaly score.
    Score,
    /// Answer a page in which a browser proves itself.
    Challenge,
    /// Refuse the request.
    Block,
}

/// `ddosProtection`: protection of a route against a rate far
/// above its learned baseline while the backend shows distress. Each data-plane pod learns on
/// its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DdosProtectionSpec {
    /// Default true; `false` turns off what a less specific policy turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `monitor` (default: only record what would be shed) or `enforce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<DdosModeSpec>,
    /// A route is judged only above this many requests per second (default 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 1000000000))]
    pub min_requests_per_second: Option<i64>,
    /// Rate in percent of the baseline that counts as an attack (default 300: three times).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 101, max = 100000))]
    pub rate_percent: Option<i64>,
    /// Response time in percent of the baseline that counts as distress (default 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 101, max = 100000))]
    pub latency_percent: Option<i64>,
    /// Seconds of normal traffic before the baseline is used (default 600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 10, max = 86400))]
    pub learning_seconds: Option<i64>,
    /// `Retry-After` of a shed request in seconds (default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 3600))]
    pub retry_after_seconds: Option<i64>,
}

/// Mode of `ddosProtection`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum DdosModeSpec {
    /// Only findings.
    Monitor,
    /// Shed traffic.
    Enforce,
}
