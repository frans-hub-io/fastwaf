//! Optional features of an HTTP rule and of an HTTP listener. All are absent by default.

use std::collections::HashSet;
use std::fmt;

use fastwaf_core::Digest;
use fastwaf_snapshot::{Manifest, ObjectKind};
use serde::{Deserialize, Serialize};

use super::{
    HttpTargetIr, is_header_value, is_lower_token, is_reserved_header, is_route_path, is_token,
};
use crate::ir::{Problems, codes};

/// Largest number of mirrors of a rule.
pub const MAX_MIRRORS: usize = 16;
/// Largest number of token issuers of a rule.
pub const MAX_JWT_ISSUERS: usize = 16;
/// Largest list of any other kind in these settings (as in the Gateway API).
pub const MAX_FEATURE_LIST: usize = 64;
/// Largest `webSocket.maxMessageBytes`.
pub const MAX_WEBSOCKET_BYTES: u32 = 16 * 1024 * 1024;
/// Largest `clockSkewSeconds`.
pub const MAX_CLOCK_SKEW_SECONDS: u32 = 300;
/// Largest `cache.maxBytes` of a listener: 1 GiB.
pub const MAX_CACHE_BYTES: u64 = 1024 * 1024 * 1024;
/// Longest time a response may stay in the cache: 30 days.
pub const MAX_CACHE_TTL_SECONDS: u32 = 2_592_000;
/// Largest `authentication.external.timeoutMs`.
pub const MAX_EXTERNAL_TIMEOUT_MS: u32 = 60_000;
/// Longest lifetime of an affinity cookie: 400 days, the most browsers keep.
pub const MAX_AFFINITY_SECONDS: u32 = 34_560_000;
/// Longest session of a login: 30 days.
pub const MAX_SESSION_SECONDS: u32 = 2_592_000;
/// Shortest key for the cookies of a login.
pub const MIN_COOKIE_KEY_BYTES: usize = 32;
/// Most keys for the cookies of a login.
pub const MAX_COOKIE_KEYS: usize = 8;
/// Largest `http3.maxConnections`.
pub const MAX_HTTP3_CONNECTIONS: u32 = 100_000;

/// Optional features of a rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleFeaturesIr {
    /// The `CORS` filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<CorsIr>,
    /// The `RequestMirror` filters. One whose reference cannot be used is left out by the
    /// controller, which reports it in `ResolvedRefs`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<MirrorIr>,
    /// Checks WebSocket messages; without it the connection is passed on as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_socket: Option<WebSocketIr>,
    /// Compresses responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<CompressionIr>,
    /// Keeps responses in the cache of the listener; no effect on a listener without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheRuleIr>,
    /// Who may use the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<AuthenticationIr>,
    /// Keeps the requests of a client on one endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_affinity: Option<SessionAffinityIr>,
}

/// `HTTPCORSFilter` of the Gateway API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorsIr {
    /// `scheme://host[:port]`, `*.` in the host is any subdomain; or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_origins: Vec<String>,
    /// Whether credentials are allowed.
    #[serde(default)]
    pub allow_credentials: bool,
    /// Methods, or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_methods: Vec<String>,
    /// Request headers, or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_headers: Vec<String>,
    /// Response headers, or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_headers: Vec<String>,
    /// Seconds a browser may keep the answer to a preflight; the Gateway API default is 5.
    pub max_age: u32,
}

/// `HTTPRequestMirrorFilter` of the Gateway API: `numerator` of `denominator` requests are
/// copied. `percent` has the denominator 100; neither `percent` nor `fraction` is 1 of 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorIr {
    /// Where the copies go.
    pub target: HttpTargetIr,
    /// Requests copied.
    pub numerator: u32,
    /// Out of so many.
    pub denominator: u32,
}

/// Limits of WebSocket messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebSocketIr {
    /// Largest frame.
    pub max_frame_bytes: u32,
    /// Largest message, all its frames together.
    pub max_message_bytes: u32,
}

impl Default for WebSocketIr {
    fn default() -> Self {
        WebSocketIr {
            max_frame_bytes: 1024 * 1024,
            max_message_bytes: 1024 * 1024,
        }
    }
}

/// A content coding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ContentCodingIr {
    /// `br`.
    Brotli,
    /// `gzip`.
    Gzip,
}

/// Compression of responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompressionIr {
    /// Codings, the preferred one first.
    pub encodings: Vec<ContentCodingIr>,
    /// Media types, `text/*` for all of a kind; empty takes the proxy's list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// Smaller responses are sent as they are.
    pub min_bytes: u32,
    /// Also compresses responses that are private or set a cookie.
    #[serde(default)]
    pub sensitive: bool,
}

/// Caching of responses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheRuleIr {
    /// Request headers that are part of the key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_headers: Vec<String>,
    /// Request headers that do not change the response, so they need not bypass the cache.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_headers: Vec<String>,
}

/// How a rule authenticates requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum AuthenticationIr {
    /// Tokens the client brings.
    Jwt(JwtIr),
    /// Login of a browser at an OpenID provider.
    Oidc(Box<OidcIr>),
    /// User name and password.
    Basic(BasicIr),
    /// A service in the cluster decides.
    External(Box<ExternalIr>),
}

/// Basic authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasicIr {
    /// Digest of the [`BasicUsersIr`], a secret object.
    pub users: Digest,
    /// Shown by browsers.
    pub realm: String,
    /// Lowercase name of the header with the user for the backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_header: Option<String>,
    /// Whether the backend gets the password.
    #[serde(default)]
    pub forward_credentials: bool,
}

/// The users of a rule; `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasicUsersIr {
    /// 32 hex digits, random, so the digest is not a stable fingerprint of the secrets.
    pub salt: String,
    /// `user:hash` lines as `htpasswd` writes them.
    pub file: String,
}

impl fmt::Debug for BasicUsersIr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicUsersIr").finish_non_exhaustive()
    }
}

/// A service that answers 2xx for the requests that may pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalIr {
    /// The service.
    pub target: HttpTargetIr,
    /// Path of the question, with a query if it has one.
    pub path: String,
    /// More request headers for the service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<String>,
    /// Headers of the answer for the backend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers: Vec<String>,
    /// Where a browser goes after a 401: a path or a URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<String>,
    /// Parameter of `sign_in` with the address to come back to.
    pub return_parameter: String,
    /// For the whole answer.
    pub timeout_ms: u32,
}

/// Affinity by a cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionAffinityIr {
    /// Name of the cookie.
    pub cookie_name: String,
    /// Key of the values, the same for all proxies. Clients must not learn it.
    pub key: Digest,
    /// Lifetime of the cookie; absent ends it with the browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<u32>,
    /// `SameSite` of the cookie.
    #[serde(default)]
    pub same_site: SameSiteIr,
}

/// `SameSite` of a cookie.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SameSiteIr {
    /// With top-level navigation only.
    #[default]
    Lax,
    /// Never from other sites.
    Strict,
    /// Always.
    None,
}

/// A signature algorithm of JOSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(missing_docs)]
pub enum JwtAlgorithmIr {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    /// Ed25519.
    EdDSA,
}

/// A claim the backend gets in a header. The header of the client is always removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimHeaderIr {
    /// Claim name.
    pub claim: String,
    /// Lowercase header name.
    pub header: String,
}

/// Verification of JSON Web Tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtIr {
    /// Issuers, each with its own keys.
    pub issuers: Vec<JwtIssuerIr>,
    /// Where the token is looked for, in this order.
    pub sources: Vec<TokenSourceIr>,
    /// Lets requests without a token pass; a bad token is refused all the same.
    #[serde(default)]
    pub optional: bool,
    /// Claims for the backend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_headers: Vec<ClaimHeaderIr>,
    /// Whether the backend gets the token.
    #[serde(default)]
    pub forward_token: bool,
}

/// One issuer of tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtIssuerIr {
    /// `iss`.
    pub issuer: String,
    /// `aud` has one of these.
    pub audiences: Vec<String>,
    /// Accepted algorithms.
    pub algorithms: Vec<JwtAlgorithmIr>,
    /// Keys.
    pub keys: JwtKeysIr,
    /// Tolerance for the times in a token.
    pub clock_skew_seconds: u32,
}

/// Keys of an issuer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum JwtKeysIr {
    /// A JSON Web Key Set.
    Inline {
        /// The set.
        jwks: String,
    },
    /// The `https` address of a set.
    Remote {
        /// URL.
        url: String,
        /// PEM certificates of the CAs to trust instead of the public ones.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_pem: Option<String>,
    },
}

/// Where a token is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum TokenSourceIr {
    /// `Authorization: Bearer`.
    Bearer,
    /// The whole value of a header.
    Header {
        /// Lowercase name.
        name: String,
    },
    /// A cookie.
    Cookie {
        /// Name.
        name: String,
    },
}

/// Login at an OpenID provider. The matches of the rule must cover both paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcIr {
    /// Issuer.
    pub issuer: String,
    /// Endpoints; absent discovers them from the issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<OidcEndpointsIr>,
    /// PEM certificates of the CAs to trust instead of the public ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Client id.
    pub client_id: String,
    /// Digest of the [`OidcCredentialsIr`], a secret object.
    pub credentials: Digest,
    /// Scopes besides `openid`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Algorithms of the ID token.
    pub algorithms: Vec<JwtAlgorithmIr>,
    /// Name of the session cookie.
    pub cookie_name: String,
    /// Path the provider sends the browser back to.
    pub callback_path: String,
    /// Path that ends the session.
    pub logout_path: String,
    /// `https` address after the logout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_logout: Option<String>,
    /// Longest time until the next login.
    pub session_seconds: u32,
    /// Claims for the backend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_headers: Vec<ClaimHeaderIr>,
    /// Sends the access token to the backend.
    #[serde(default)]
    pub forward_access_token: bool,
}

/// Endpoints of an OpenID provider, all `https`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcEndpointsIr {
    /// Authorization endpoint.
    pub authorization: String,
    /// Token endpoint.
    pub token: String,
    /// Key set.
    pub jwks: String,
    /// End of the provider's session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session: Option<String>,
}

/// Secrets of a login; `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcCredentialsIr {
    /// 32 hex digits, random, so the digest is not a stable fingerprint of the secrets.
    pub salt: String,
    /// Client secret.
    pub client_secret: String,
    /// Keys for the cookies in base64, 32 bytes or more each, the newest first.
    pub cookie_keys: Vec<String>,
}

impl fmt::Debug for OidcCredentialsIr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCredentialsIr").finish_non_exhaustive()
    }
}

/// The response cache of a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerCacheIr {
    /// Memory for all responses.
    pub max_bytes: u64,
    /// Largest response that is kept.
    pub max_entry_bytes: u32,
    /// Longest time a response is kept.
    pub max_ttl_seconds: u32,
}

impl Default for ListenerCacheIr {
    fn default() -> Self {
        ListenerCacheIr {
            max_bytes: 64 * 1024 * 1024,
            max_entry_bytes: 1024 * 1024,
            max_ttl_seconds: 86_400,
        }
    }
}

/// HTTP/3 on the UDP port with the number of the listener's port. Only for `HTTPS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Http3Ir {
    /// Connections at a time.
    pub max_connections: u32,
    /// Open requests per connection.
    pub max_concurrent_streams: u32,
    /// Port in `Alt-Svc`, when clients reach another one than the listener's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_port: Option<u16>,
    /// Seconds a client may remember the offer; 0 does not advertise it.
    pub advertised_seconds: u32,
}

impl Default for Http3Ir {
    fn default() -> Self {
        Http3Ir {
            max_connections: 1000,
            max_concurrent_streams: 100,
            advertised_port: None,
            advertised_seconds: 86_400,
        }
    }
}

fn is_https(url: &str) -> bool {
    url.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(['/', '?']))
        && url.bytes().all(|b| (b'!'..=b'~').contains(&b) && b != b'#')
}

impl CorsIr {
    fn problems(&self, out: &mut Vec<String>) {
        for (name, list) in [
            ("allowMethods", &self.allow_methods),
            ("allowHeaders", &self.allow_headers),
            ("exposeHeaders", &self.expose_headers),
        ] {
            let any = list.iter().any(|v| v == "*");
            if list.len() > MAX_FEATURE_LIST
                || (any && list.len() > 1)
                || !list.iter().all(|v| is_token(v))
            {
                out.push(format!("cors.{name}"));
            }
        }
        let origins = &self.allow_origins;
        let origin = |o: &String| {
            let host = o.strip_prefix("https://").or(o.strip_prefix("http://"));
            host.is_some_and(|h| {
                let h = h.strip_prefix("*.").unwrap_or(h);
                !h.is_empty()
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._[]:".contains(&b))
            })
        };
        let any = origins.len() == 1 && origins[0] == "*";
        if origins.len() > MAX_FEATURE_LIST || !(any || origins.iter().all(origin)) {
            out.push("cors.allowOrigins".to_owned());
        }
        if self.max_age == 0 {
            out.push("cors.maxAge must be 1 or more".to_owned());
        }
    }
}

fn claim_headers(list: &[ClaimHeaderIr], out: &mut Vec<String>) {
    let mut seen = HashSet::new();
    for c in list {
        if c.claim.is_empty()
            || !is_lower_token(&c.header)
            || is_reserved_header(&c.header)
            || matches!(c.header.as_str(), "authorization" | "cookie")
            || c.header.starts_with("x-forwarded-")
            || !seen.insert(&c.header)
        {
            out.push(format!("claimHeaders: header {:?}", c.header));
        }
    }
    if list.len() > MAX_FEATURE_LIST {
        out.push(format!("claimHeaders: more than {MAX_FEATURE_LIST}"));
    }
}

impl JwtIr {
    fn problems(&self, out: &mut Vec<String>) {
        if self.issuers.is_empty() || self.issuers.len() > MAX_JWT_ISSUERS {
            out.push(format!("jwt.issuers must be 1..={MAX_JWT_ISSUERS}"));
        }
        let mut seen = HashSet::new();
        for i in &self.issuers {
            let keys = match &i.keys {
                JwtKeysIr::Inline { jwks } => !jwks.is_empty(),
                JwtKeysIr::Remote { url, .. } => is_https(url),
            };
            if i.issuer.is_empty()
                || !seen.insert(&i.issuer)
                || i.audiences.is_empty()
                || i.audiences.iter().any(String::is_empty)
                || i.algorithms.is_empty()
                || !keys
                || i.clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS
            {
                out.push(format!("jwt issuer {:?}", i.issuer));
            }
        }
        let source = |s: &TokenSourceIr| match s {
            TokenSourceIr::Bearer => true,
            TokenSourceIr::Header { name } => is_lower_token(name) && !is_reserved_header(name),
            TokenSourceIr::Cookie { name } => is_token(name),
        };
        if self.sources.is_empty()
            || self.sources.len() > MAX_FEATURE_LIST
            || !self.sources.iter().all(source)
        {
            out.push("jwt.sources".to_owned());
        }
        claim_headers(&self.claim_headers, out);
    }
}

impl OidcIr {
    fn problems(&self, out: &mut Vec<String>) {
        let e = self.endpoints.as_ref();
        let urls = [Some(&self.issuer), self.after_logout.as_ref()];
        let endpoints = [
            e.map(|e| &e.authorization),
            e.map(|e| &e.token),
            e.map(|e| &e.jwks),
            e.and_then(|e| e.end_session.as_ref()),
        ];
        for url in urls.into_iter().chain(endpoints).flatten() {
            if !is_https(url) {
                out.push(format!("oidc: {url:?} is not an https URL"));
            }
        }
        if self.client_id.is_empty()
            || self.algorithms.is_empty()
            || !is_token(&self.cookie_name)
            || self.cookie_name.len() > 64
        {
            out.push("oidc needs clientId, algorithms and cookieName".to_owned());
        }
        let scope = |s: &String| !s.is_empty() && is_header_value(s) && !s.contains(' ');
        if self.scopes.len() > MAX_FEATURE_LIST || !self.scopes.iter().all(scope) {
            out.push("oidc.scopes".to_owned());
        }
        if !is_route_path(&self.callback_path)
            || !is_route_path(&self.logout_path)
            || self.callback_path == self.logout_path
        {
            out.push("oidc.callbackPath and logoutPath must be two paths".to_owned());
        }
        if !(60..=MAX_SESSION_SECONDS).contains(&self.session_seconds) {
            out.push(format!(
                "oidc.sessionSeconds must be 60..={MAX_SESSION_SECONDS}"
            ));
        }
        claim_headers(&self.claim_headers, out);
    }
}

/// Whether the backend may get this header from the proxy as a fact about the user.
fn is_identity_header(name: &str) -> bool {
    is_lower_token(name)
        && !is_reserved_header(name)
        && name != "cookie"
        && !name.starts_with("x-forwarded-for")
        && !matches!(name, "x-forwarded-proto" | "x-forwarded-host")
}

impl BasicIr {
    fn problems(&self, out: &mut Vec<String>) {
        if !is_header_value(&self.realm) || self.realm.contains(['"', '\\']) {
            out.push("basic.realm".to_owned());
        }
        if let Some(name) = &self.user_header
            && (!is_identity_header(name) || name == "authorization")
        {
            out.push(format!("basic.userHeader {name:?}"));
        }
    }
}

impl ExternalIr {
    fn problems(&self, out: &mut Vec<String>) {
        let path = self.path.split('?').next().unwrap_or_default();
        let visible = |s: &str| s.bytes().all(|b| (b'!'..=b'~').contains(&b) && b != b'#');
        if !is_route_path(path) || !visible(&self.path) {
            out.push(format!("external.path {:?}", self.path));
        }
        let mut seen = HashSet::new();
        let asked = &self.request_headers;
        if asked.len() > MAX_FEATURE_LIST
            || !asked
                .iter()
                .all(|n| is_lower_token(n) && !is_reserved_header(n) && seen.insert(n))
        {
            out.push("external.requestHeaders".to_owned());
        }
        let mut seen = HashSet::new();
        let given = &self.response_headers;
        if given.len() > MAX_FEATURE_LIST
            || !given
                .iter()
                .all(|n| is_identity_header(n) && seen.insert(n))
        {
            out.push("external.responseHeaders".to_owned());
        }
        if let Some(url) = &self.sign_in {
            let own = url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\");
            let plain = url.strip_prefix("http://").is_some_and(|r| !r.is_empty());
            let printable = url.bytes().all(|b| (b'!'..=b'~').contains(&b));
            if !printable || !(own || plain || url.starts_with("https://") && url.len() > 8) {
                out.push("external.signInUrl is neither a path nor an http(s) URL".to_owned());
            }
        }
        if !is_token(&self.return_parameter) {
            out.push("external.returnParameter".to_owned());
        }
        if !(1..=MAX_EXTERNAL_TIMEOUT_MS).contains(&self.timeout_ms) {
            out.push(format!(
                "external.timeoutMs must be 1..={MAX_EXTERNAL_TIMEOUT_MS}"
            ));
        }
    }
}

impl SessionAffinityIr {
    fn problems(&self, out: &mut Vec<String>) {
        if !is_token(&self.cookie_name) || self.cookie_name.len() > 64 {
            out.push("sessionAffinity.cookieName".to_owned());
        }
        if let Some(age) = self.max_age_seconds
            && !(1..=MAX_AFFINITY_SECONDS).contains(&age)
        {
            out.push(format!(
                "sessionAffinity.maxAgeSeconds must be 1..={MAX_AFFINITY_SECONDS}"
            ));
        }
    }
}

impl RuleFeaturesIr {
    /// The services these settings refer to.
    pub fn targets(&self) -> impl Iterator<Item = &HttpTargetIr> {
        let external = match &self.authentication {
            Some(AuthenticationIr::External(e)) => Some(&e.target),
            _ => None,
        };
        self.mirrors.iter().map(|m| &m.target).chain(external)
    }

    /// [`Self::targets`] to change.
    pub fn targets_mut(&mut self) -> impl Iterator<Item = &mut HttpTargetIr> {
        let external = match &mut self.authentication {
            Some(AuthenticationIr::External(e)) => Some(&mut e.target),
            _ => None,
        };
        self.mirrors
            .iter_mut()
            .map(|m| &mut m.target)
            .chain(external)
    }

    /// Problems with these settings that need no other object.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(cors) = &self.cors {
            cors.problems(&mut out);
        }
        if self.mirrors.len() > MAX_MIRRORS {
            out.push(format!("more than {MAX_MIRRORS} mirrors"));
        }
        for m in &self.mirrors {
            if m.denominator == 0 || m.numerator > m.denominator {
                out.push(format!("mirror {} of {}", m.numerator, m.denominator));
            }
        }
        if let Some(w) = &self.web_socket
            && (w.max_message_bytes > MAX_WEBSOCKET_BYTES
                || !(125..=w.max_message_bytes).contains(&w.max_frame_bytes))
        {
            out.push(format!(
                "webSocket needs 125 <= maxFrameBytes <= maxMessageBytes <= {MAX_WEBSOCKET_BYTES}"
            ));
        }
        if let Some(c) = &self.compression {
            let distinct: HashSet<_> = c.encodings.iter().collect();
            if c.encodings.is_empty() || distinct.len() != c.encodings.len() {
                out.push("compression.encodings".to_owned());
            }
            let media = |t: &String| {
                t.split_once('/')
                    .is_some_and(|(a, b)| is_lower_token(a) && is_lower_token(b))
            };
            if c.types.len() > MAX_FEATURE_LIST || !c.types.iter().all(media) {
                out.push("compression.types".to_owned());
            }
        }
        if let Some(c) = &self.cache {
            let mut seen = HashSet::new();
            let names = c.key_headers.iter().chain(&c.ignore_headers);
            if c.key_headers.len() + c.ignore_headers.len() > MAX_FEATURE_LIST
                || names
                    .into_iter()
                    .any(|n| !is_lower_token(n) || !seen.insert(n))
            {
                out.push("cache.keyHeaders or ignoreHeaders".to_owned());
            }
        }
        match &self.authentication {
            Some(AuthenticationIr::Jwt(jwt)) => jwt.problems(&mut out),
            Some(AuthenticationIr::Oidc(oidc)) => oidc.problems(&mut out),
            Some(AuthenticationIr::Basic(basic)) => basic.problems(&mut out),
            Some(AuthenticationIr::External(external)) => external.problems(&mut out),
            None => {}
        }
        if let Some(affinity) = &self.session_affinity {
            affinity.problems(&mut out);
        }
        out
    }
}

/// The secrets of a login must be listed as such.
pub(super) fn validate_credentials(
    manifest: &Manifest,
    what: &str,
    features: &RuleFeaturesIr,
    p: &mut Problems,
) {
    let (digest, kind, message) = match &features.authentication {
        Some(AuthenticationIr::Oidc(oidc)) => (
            &oidc.credentials,
            ObjectKind::GwOidcCredentials,
            "the login's credentials are not a listed GW_OIDC_CREDENTIALS object",
        ),
        Some(AuthenticationIr::Basic(basic)) => (
            &basic.users,
            ObjectKind::GwBasicUsers,
            "the users are not a listed GW_BASIC_USERS object",
        ),
        _ => return,
    };
    if manifest.object(digest).map(|o| o.kind) != Some(kind) {
        p.push(codes::REFERENCE, format!("{what}: {message}"));
    }
}

impl ListenerCacheIr {
    pub(super) fn problems(&self, out: &mut Vec<String>) {
        if self.max_bytes == 0 || self.max_bytes > MAX_CACHE_BYTES {
            out.push(format!("http.cache.maxBytes must be 1..={MAX_CACHE_BYTES}"));
        }
        if self.max_entry_bytes == 0 || u64::from(self.max_entry_bytes) > self.max_bytes {
            out.push("http.cache.maxEntryBytes must be 1..=maxBytes".to_owned());
        }
        if !(1..=MAX_CACHE_TTL_SECONDS).contains(&self.max_ttl_seconds) {
            out.push(format!(
                "http.cache.maxTtlSeconds must be 1..={MAX_CACHE_TTL_SECONDS}"
            ));
        }
    }
}

impl Http3Ir {
    pub(super) fn problems(&self, out: &mut Vec<String>) {
        if !(1..=MAX_HTTP3_CONNECTIONS).contains(&self.max_connections) {
            out.push(format!(
                "http.http3.maxConnections must be 1..={MAX_HTTP3_CONNECTIONS}"
            ));
        }
        if !(1..=super::MAX_CONCURRENT_STREAMS).contains(&self.max_concurrent_streams) {
            out.push(format!(
                "http.http3.maxConcurrentStreams must be 1..={}",
                super::MAX_CONCURRENT_STREAMS
            ));
        }
        if self.advertised_port == Some(0) {
            out.push("http.http3.advertisedPort 0".to_owned());
        }
    }
}
