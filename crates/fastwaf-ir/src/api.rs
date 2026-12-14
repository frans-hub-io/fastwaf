//! The positive model: `ApiModel` (object kind `API_MODEL`, contract §4.2, FW-R50).
//!
//! Version mapping (final): 2.0 `basePath` + `host` + `schemes` → [`ServerBinding`]; 2.0
//! `formData`/`body` parameters → [`RequestBodyIr`]; 3.0 `nullable: true` → add `null` to
//! `types`; 3.0 boolean `exclusiveMinimum` → exclusive flag on `minimum`; 3.1 numeric
//! `exclusiveMinimum`; 3.1 `type` arrays; `$ref` local only, cycles allowed through the arena
//! but depth-limited at validation time.

use fastwaf_core::{Digest, MediaRange, Mode};
use serde::{Deserialize, Serialize};

use crate::schema::{SchemaId, SchemaNode};

/// Several specs per policy (FW-R50).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiModel {
    /// Specs in source order (the first spec wins route conflicts).
    pub specs: Vec<ApiSpec>,
}

/// One imported spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiSpec {
    /// source name from the CRD
    pub name: String,
    /// digest of the fetched document
    pub source_digest: Digest,
    /// Source spec version.
    pub version: SpecVersion,
    /// Server bindings (host set + base path).
    pub servers: Vec<ServerBinding>,
    /// Operations.
    pub operations: Vec<Operation>,
    /// arena; SchemaId(u32) indexes it
    pub schemas: Vec<SchemaNode>,
    /// translated, linear `regex` syntax; PatternId(u32)
    pub patterns: Vec<String>,
    /// Security schemes referenced by [`SecurityReq::scheme`].
    pub security_schemes: Vec<SecuritySchemeIr>,
}

/// Source spec version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpecVersion {
    /// Swagger 2.0.
    Swagger20,
    /// OpenAPI 3.0.x.
    Oas30,
    /// OpenAPI 3.1.x.
    Oas31,
}

/// variables expanded (enum) or `{var}` segment
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerBinding {
    /// Hosts (lowercase); only used when `match_hosts`.
    pub hosts: Vec<String>,
    /// Base path, `/` for none.
    pub base_path: String,
    /// Match the `:authority` against `hosts` (CRD `matchHosts`, default false).
    pub match_hosts: bool,
}

/// HTTP method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    /// GET.
    Get,
    /// HEAD.
    Head,
    /// POST.
    Post,
    /// PUT.
    Put,
    /// DELETE.
    Delete,
    /// CONNECT.
    Connect,
    /// OPTIONS.
    Options,
    /// TRACE.
    Trace,
    /// PATCH.
    Patch,
}

impl Method {
    /// Every method.
    pub const ALL: [Method; 9] = [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Connect,
        Method::Options,
        Method::Trace,
        Method::Patch,
    ];

    /// Uppercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            Method::Connect => "CONNECT",
            Method::Options => "OPTIONS",
            Method::Trace => "TRACE",
            Method::Patch => "PATCH",
        }
    }

    /// Parses a method, case-sensitively uppercase as on the wire.
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str().as_bytes() == raw)
    }
}

/// One operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    /// operationId or "&lt;METHOD&gt; &lt;template&gt;"
    pub id: String,
    /// Method.
    pub method: Method,
    /// matchit syntax "/orders/{id}"
    pub template: String,
    /// Parameters (path, query, header, cookie).
    pub params: Vec<Param>,
    /// Request body.
    pub body: Option<RequestBodyIr>,
    /// OR of ANDs, presence only (FW-R53)
    pub security: Vec<Vec<SecurityReq>>,
    /// `x-fastwaf-*` extensions.
    pub ext: FastwafExt,
}

/// One parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Param {
    /// Name.
    pub name: String,
    /// Location.
    pub location: ParamIn,
    /// Required.
    pub required: bool,
    /// Serialization style.
    pub style: Style,
    /// `explode`.
    pub explode: bool,
    /// Value schema.
    pub schema: SchemaId,
    /// `allowEmptyValue`.
    pub allow_empty: bool,
    /// `allowReserved`.
    pub allow_reserved: bool,
}

/// Parameter location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ParamIn {
    /// Path segment.
    Path,
    /// Query string.
    Query,
    /// Header.
    Header,
    /// Cookie.
    Cookie,
}

/// Parameter style (OpenAPI 3; 2.0 `collectionFormat` is mapped onto it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Style {
    /// `matrix`.
    Matrix,
    /// `label`.
    Label,
    /// `form`.
    Form,
    /// `simple`.
    Simple,
    /// `spaceDelimited`.
    SpaceDelimited,
    /// `pipeDelimited`.
    PipeDelimited,
    /// `deepObject`.
    DeepObject,
}

/// required + Vec<(MediaRange, SchemaId)>
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestBodyIr {
    /// Body required.
    pub required: bool,
    /// Schema per media range, in spec order.
    pub content: Vec<(MediaRange, SchemaId)>,
}

/// One required security scheme (presence only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReq {
    /// Name of an entry in `ApiSpec::security_schemes`.
    pub scheme: String,
}

/// A security scheme reduced to what a presence check needs: where the credential is and
/// under which key (`apiKey` → its `in`/`name`; `http`, `oauth2`, `openIdConnect` → header
/// `authorization`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecuritySchemeIr {
    /// Scheme name in the spec.
    pub name: String,
    /// Header, query or cookie.
    pub location: ParamIn,
    /// Header / query / cookie name (headers lowercase).
    pub key: String,
}

/// Every `x-fastwaf-*` extension FastWAF reads; each may appear on Path Item and Operation
/// objects (FW-R55). The published JSON Schema `docs/reference/openapi-extensions.schema.json`
/// lists the same names.
pub const OPERATION_EXTENSIONS: [&str; 5] = [
    "x-fastwaf-mode",
    "x-fastwaf-max-body",
    "x-fastwaf-rate-limit",
    "x-fastwaf-skip-signatures",
    "x-fastwaf-sensitive",
];

/// The extensions of [`OPERATION_EXTENSIONS`] that may also appear on Parameter and Schema
/// objects ([`crate::Schema::skip_signatures`], [`crate::Schema::sensitive`]).
pub const VALUE_EXTENSIONS: [&str; 2] = ["x-fastwaf-skip-signatures", "x-fastwaf-sensitive"];

/// x-fastwaf-mode, max-body, skip-signatures, rate-limit, sensitive
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastwafExt {
    /// `x-fastwaf-mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// `x-fastwaf-max-body` in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body: Option<u64>,
    /// `x-fastwaf-skip-signatures`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_signatures: bool,
    /// `x-fastwaf-rate-limit`: name of a policy rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<String>,
    /// `x-fastwaf-sensitive`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}
