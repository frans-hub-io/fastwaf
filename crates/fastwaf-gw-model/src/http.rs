//! Snapshot IR of HTTP: the HTTP settings of a listener, and `HTTPRoute` and `GRPCRoute`.
//!
//! [`HttpRouteIr`] lives in `GwTopologyIr.httpRoutes`, next to the L4 routes. The controller
//! has already done everything that needs the cluster: attachment, hostname intersection per
//! listener, conflicts between the two route kinds, backend references. What is left to the
//! proxy is matching and serving:
//!
//! - **Hostname.** The listener is chosen first ([`crate::GatewaySnapshot::http_listener_for`]),
//!   then the routes attached to it by [`HttpAttachmentIr::hostnames`], most specific first.
//! - **Rule.** Among the matches of all routes with the winning hostname, Gateway API
//!   precedence applies: exact path, longest prefix, method, number of headers, number of query
//!   parameters (for gRPC: service, method, headers); ties go to the lower route id (the
//!   controller numbers routes by age), then to the lower rule index.
//! - **Action.** A rule the controller could not translate in full is still in the snapshot
//!   with [`HttpActionIr::Refuse`]: its requests get a 500 (gRPC: `UNAVAILABLE`) and never fall
//!   through to a broader rule. A backend that cannot be used keeps its weight as
//!   [`HttpTargetIr::Invalid`], so its share of the requests gets the 500.
//!
//! [`HttpRuleIr::index`] is the position in `spec.rules[]`, the same number as in
//! `fastwaf_core::BindingKey::Route`: the proxy asks the WAF for the rule it has matched.

use std::collections::{HashMap, HashSet};

use fastwaf_core::Digest;
use fastwaf_snapshot::{Manifest, ObjectKind};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::ids::{ListenerId, RouteId};
use crate::ir::{L4Protocol, ListenerIr, MAX_WEIGHT, Problems, RouteKindIr, codes};
use crate::store::{host_score, normalize_host};

mod features;
mod fetch;
pub use features::*;
pub use fetch::*;

/// Longest HTTP timeout: one day.
pub const MAX_HTTP_TIMEOUT_MS: u32 = 86_400_000;
/// Largest `headers.maxCount`.
pub const MAX_HEADER_COUNT: u32 = 1_000;
/// Largest `headers.maxBytes`.
pub const MAX_HEADER_BYTES: u32 = 1024 * 1024;
/// Largest `headers.maxRequestLineBytes`.
pub const MAX_REQUEST_LINE_BYTES: u32 = 64 * 1024;
/// Largest `http2.maxConcurrentStreams`.
pub const MAX_CONCURRENT_STREAMS: u32 = 1_000;
/// Smallest HTTP/2 flow-control window (RFC 9113 §6.9.2).
pub const MIN_HTTP2_WINDOW: u32 = 65_535;
/// Largest HTTP/2 flow-control window accepted here.
pub const MAX_HTTP2_WINDOW: u32 = 16 * 1024 * 1024;
/// Smallest `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2).
pub const MIN_HTTP2_FRAME: u32 = 16_384;
/// Largest `SETTINGS_MAX_FRAME_SIZE` accepted here.
pub const MAX_HTTP2_FRAME: u32 = 1024 * 1024;
/// Largest `clientAddress.trustedProxies` list (as in the WAF data plane).
pub const MAX_TRUSTED_PROXIES: usize = 64;
/// Largest `clientAddress.trustedHops` (as in the WAF data plane).
pub const MAX_TRUSTED_HOPS: u8 = 16;
/// Largest number of further connect attempts of a rule.
pub const MAX_CONNECT_RETRIES: u32 = 10;

/// HTTP settings of an `HTTP` or `HTTPS` listener.
///
/// Listeners that share a port are told apart by SNI or `Host`, so what applies before that is
/// known comes from the listener of the port with the lowest id: the PROXY protocol, and for
/// `HTTP` also the limits and the timeout of the request head.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpListenerIr {
    /// Timeouts.
    pub timeouts: HttpTimeoutsIr,
    /// HTTP/2 limits.
    pub http2: Http2LimitsIr,
    /// Limits of the request head.
    pub headers: HeaderLimitsIr,
    /// Strict-parsing rules this listener does not apply; sorted, empty is fully strict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relaxations: Vec<ParsingRelaxation>,
    /// How the client address is found.
    pub client_address: ClientAddressIr,
    /// The response cache; absent keeps nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<ListenerCacheIr>,
    /// Offers WebSocket over HTTP/2 (RFC 8441).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_socket_over_http2: bool,
    /// HTTP/3; absent does not serve it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<Http3Ir>,
}

/// HTTP timeouts of a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpTimeoutsIr {
    /// The whole request head within (10 s).
    pub request_header_ms: u32,
    /// Longest pause between two parts of a request body (30 s).
    pub body_idle_ms: u32,
    /// A connection without an open request is closed after (60 s).
    pub keep_alive_ms: u32,
    /// Whole request and response of a rule without its own `timeouts.request`; 0 is no limit
    /// (0, so that event streams and WebSocket work).
    pub request_ms: u32,
    /// One backend request of a rule without its own `timeouts.backendRequest`; 0 is no limit
    /// (0).
    pub backend_request_ms: u32,
}

impl Default for HttpTimeoutsIr {
    fn default() -> Self {
        HttpTimeoutsIr {
            request_header_ms: 10_000,
            body_idle_ms: 30_000,
            keep_alive_ms: 60_000,
            request_ms: 0,
            backend_request_ms: 0,
        }
    }
}

/// HTTP/2 limits of a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Http2LimitsIr {
    /// Open streams per connection (100).
    pub max_concurrent_streams: u32,
    /// Flow-control window of a stream in bytes (65 535).
    pub stream_window_bytes: u32,
    /// Flow-control window of a connection in bytes (1 MiB).
    pub connection_window_bytes: u32,
    /// Largest frame in bytes (16 384).
    pub max_frame_bytes: u32,
    /// Streams the client reset before they were served; one more closes the connection (20).
    pub max_pending_resets: u32,
}

impl Default for Http2LimitsIr {
    fn default() -> Self {
        Http2LimitsIr {
            max_concurrent_streams: 100,
            stream_window_bytes: MIN_HTTP2_WINDOW,
            connection_window_bytes: 1024 * 1024,
            max_frame_bytes: MIN_HTTP2_FRAME,
            max_pending_resets: 20,
        }
    }
}

/// Limits of a request head, for HTTP/1.1 and HTTP/2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderLimitsIr {
    /// Header fields (100).
    pub max_count: u32,
    /// Bytes of all header names and values (32 KiB).
    pub max_bytes: u32,
    /// Bytes of the request line, or of `:path` in HTTP/2 (8 KiB).
    pub max_request_line_bytes: u32,
}

impl Default for HeaderLimitsIr {
    fn default() -> Self {
        HeaderLimitsIr {
            max_count: 100,
            max_bytes: 32 * 1024,
            max_request_line_bytes: 8 * 1024,
        }
    }
}

/// A strict HTTP/1.1 parsing rule a listener may give up for old clients. The request to the
/// backend is always written anew, without the relaxed form. Everything not listed here has no
/// relaxation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParsingRelaxation {
    /// Chunk extensions are accepted and dropped.
    ChunkExtensions,
    /// A folded header line is accepted and joined with one space.
    FoldedHeaders,
    /// Several `Content-Length` headers with the same value count as one.
    RepeatedContentLength,
}

/// The header that carries the client address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientAddressHeader {
    /// `X-Forwarded-For`.
    XForwardedFor,
    /// `Forwarded`, the `for=` parameters.
    Forwarded,
    /// `X-Real-IP`.
    XRealIp,
    /// A header with one address.
    Custom {
        /// Lowercase header name.
        name: String,
    },
}

/// How a listener finds the client address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAddressIr {
    /// Every connection starts with a PROXY protocol header (v1 or v2). Only a peer in
    /// `trustedProxies` may connect.
    pub proxy_protocol: bool,
    /// Proxies in front of the Gateway: their PROXY header and `header` are believed.
    pub trusted_proxies: Vec<IpNet>,
    /// Header to read when the peer is trusted; `None` uses the connection's address.
    pub header: Option<ClientAddressHeader>,
    /// Hops trusted by position, counting the peer as the first.
    pub trusted_hops: u8,
}

impl HttpListenerIr {
    /// Problems with these settings, each prefixed `http.`.
    pub fn problems(&self) -> Vec<String> {
        fn range(out: &mut Vec<String>, name: &str, value: u32, min: u32, max: u32) {
            if !(min..=max).contains(&value) {
                out.push(format!("http.{name} must be {min}..={max}"));
            }
        }
        let mut out = Vec::new();
        let t = &self.timeouts;
        for (name, value, min) in [
            ("timeouts.requestHeaderMs", t.request_header_ms, 1),
            ("timeouts.bodyIdleMs", t.body_idle_ms, 1),
            ("timeouts.keepAliveMs", t.keep_alive_ms, 1),
            ("timeouts.requestMs", t.request_ms, 0),
            ("timeouts.backendRequestMs", t.backend_request_ms, 0),
        ] {
            range(&mut out, name, value, min, MAX_HTTP_TIMEOUT_MS);
        }
        if t.request_ms > 0 && t.backend_request_ms > t.request_ms {
            out.push("http.timeouts.backendRequestMs above requestMs".to_owned());
        }
        let h = &self.http2;
        for (name, value, min, max) in [
            (
                "http2.maxConcurrentStreams",
                h.max_concurrent_streams,
                1,
                MAX_CONCURRENT_STREAMS,
            ),
            (
                "http2.streamWindowBytes",
                h.stream_window_bytes,
                MIN_HTTP2_WINDOW,
                MAX_HTTP2_WINDOW,
            ),
            (
                "http2.connectionWindowBytes",
                h.connection_window_bytes,
                MIN_HTTP2_WINDOW,
                MAX_HTTP2_WINDOW,
            ),
            (
                "http2.maxFrameBytes",
                h.max_frame_bytes,
                MIN_HTTP2_FRAME,
                MAX_HTTP2_FRAME,
            ),
            (
                "http2.maxPendingResets",
                h.max_pending_resets,
                1,
                MAX_CONCURRENT_STREAMS,
            ),
            (
                "headers.maxCount",
                self.headers.max_count,
                1,
                MAX_HEADER_COUNT,
            ),
            (
                "headers.maxBytes",
                self.headers.max_bytes,
                1_024,
                MAX_HEADER_BYTES,
            ),
            (
                "headers.maxRequestLineBytes",
                self.headers.max_request_line_bytes,
                256,
                MAX_REQUEST_LINE_BYTES,
            ),
        ] {
            range(&mut out, name, value, min, max);
        }
        if self.relaxations.windows(2).any(|w| w[0] >= w[1]) {
            out.push("http.relaxations not unique or not sorted".to_owned());
        }
        let c = &self.client_address;
        if c.trusted_proxies.len() > MAX_TRUSTED_PROXIES {
            out.push(format!(
                "http.clientAddress.trustedProxies: at most {MAX_TRUSTED_PROXIES} entries"
            ));
        }
        for net in c.trusted_proxies.iter().filter(|n| n.prefix_len() == 0) {
            out.push(format!(
                "http.clientAddress.trustedProxies: {net} would trust every client"
            ));
        }
        if c.trusted_hops > MAX_TRUSTED_HOPS {
            out.push(format!(
                "http.clientAddress.trustedHops above {MAX_TRUSTED_HOPS}"
            ));
        }
        if c.proxy_protocol && c.trusted_proxies.is_empty() {
            out.push("http.clientAddress.proxyProtocol needs trustedProxies".to_owned());
        }
        if c.header.is_some() && c.trusted_proxies.is_empty() {
            out.push("http.clientAddress.header needs trustedProxies".to_owned());
        }
        if c.trusted_hops > 0 && c.header.is_none() {
            out.push("http.clientAddress.trustedHops needs header".to_owned());
        }
        if let Some(cache) = &self.cache {
            cache.problems(&mut out);
        }
        if let Some(http3) = &self.http3 {
            http3.problems(&mut out);
            if c.proxy_protocol {
                out.push("http.http3 with http.clientAddress.proxyProtocol".to_owned());
            }
        }
        if let Some(ClientAddressHeader::Custom { name }) = &c.header
            && (!is_lower_token(name)
                || name.len() > 64
                || is_reserved_header(name)
                || matches!(
                    name.as_str(),
                    "x-forwarded-for" | "forwarded" | "x-forwarded-host" | "x-forwarded-uri"
                ))
        {
            out.push(format!(
                "http.clientAddress.header: {name:?} is not a single-address header"
            ));
        }
        out
    }
}

/// One `HTTPRoute` or `GRPCRoute` attached to the Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteIr {
    /// Id, in one number space with the L4 routes; lower is older.
    pub id: RouteId,
    /// `HTTP` or `GRPC`.
    pub kind: RouteKindIr,
    /// Route namespace.
    pub namespace: String,
    /// Route name.
    pub name: String,
    /// Listeners that serve this route, sorted by id.
    pub attachments: Vec<HttpAttachmentIr>,
    /// Rules in `spec.rules[]` order.
    pub rules: Vec<HttpRuleIr>,
}

/// A route on one listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpAttachmentIr {
    /// The listener.
    pub listener: ListenerId,
    /// Route hostnames intersected with the listener's, normalised and sorted. Empty is any
    /// name, only on a listener without a hostname.
    pub hostnames: Vec<String>,
}

/// One rule of a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRuleIr {
    /// Position in `spec.rules[]`, the `rule` of `BindingKey::Route`.
    pub index: u32,
    /// `spec.rules[].name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The rule applies when any of these matches; never empty.
    pub matches: Vec<HttpMatchIr>,
    /// Changes to the request headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<HeaderChangesIr>,
    /// Changes to the response headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<HeaderChangesIr>,
    /// Host and path the backend sees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<UrlRewriteIr>,
    /// Timeouts; absent fields take the listener's.
    #[serde(default)]
    pub timeouts: RuleTimeoutsIr,
    /// Further attempts after a failed connect; absent takes `GwSettingsIr.upstream`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_retries: Option<u32>,
    /// CORS, mirroring, authentication and other optional features.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Box<RuleFeaturesIr>>,
    /// What happens to a request.
    pub action: HttpActionIr,
}

/// One match of a rule: every condition must hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpMatchIr {
    /// Path, or gRPC service and method.
    pub path: HttpPathIr,
    /// Method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Request headers, names in lowercase and distinct.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<ValueMatchIr>,
    /// Query parameters, names distinct; the first value of a repeated parameter counts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<ValueMatchIr>,
}

/// Path condition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum HttpPathIr {
    /// The whole path.
    Exact {
        /// Path.
        value: String,
    },
    /// Whole path elements: `/abc` matches `/abc`, `/abc/` and `/abc/def`, not `/abcd`. The
    /// value has no trailing `/`, except `/` itself, which matches every path.
    Prefix {
        /// Prefix.
        value: String,
    },
    /// `/{service}/{method}` of a gRPC request; `None` is any.
    Grpc {
        /// Service.
        service: Option<String>,
        /// Method.
        method: Option<String>,
    },
}

/// A named value: a header or a query parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueMatchIr {
    /// Name.
    pub name: String,
    /// Exact value. `None` is any value of a present name, only in a refused rule whose match
    /// on this name is not supported.
    pub value: Option<String>,
}

/// Header changes. A name appears once in all three lists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderChangesIr {
    /// Replace the header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<HeaderIr>,
    /// Append to the header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add: Vec<HeaderIr>,
    /// Remove the header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

/// A header with its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderIr {
    /// Lowercase name.
    pub name: String,
    /// Value.
    pub value: String,
}

impl HeaderChangesIr {
    /// Problems with these changes.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let values = self.set.iter().chain(&self.add);
        let names = values
            .clone()
            .map(|h| &h.name)
            .chain(&self.remove)
            .collect::<Vec<_>>();
        for name in names {
            if !is_lower_token(name) {
                out.push(format!("{name:?} is not a lowercase header name"));
            } else if is_reserved_header(name) {
                out.push(format!("header {name} belongs to the proxy"));
            }
            if !seen.insert(name) {
                out.push(format!("header {name} is changed twice"));
            }
        }
        for h in values {
            if !is_header_value(&h.value) {
                out.push(format!("header {} has a value that cannot be sent", h.name));
            }
        }
        out
    }
}

/// `URLRewrite`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlRewriteIr {
    /// New `Host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// New path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathChangeIr>,
}

/// A path change of a redirect or a rewrite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PathChangeIr {
    /// Replaces the whole path; the query stays.
    Full {
        /// New path.
        value: String,
    },
    /// Replaces the matched prefix, by path elements; every match of the rule is a prefix.
    /// Empty and `/` remove the prefix, the result always starts with `/`.
    Prefix {
        /// New prefix.
        value: String,
    },
}

/// `RequestRedirect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectIr {
    /// Scheme; `None` keeps the request's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<SchemeIr>,
    /// Hostname; `None` keeps the request's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Path; `None` keeps the request's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathChangeIr>,
    /// Port; `None` is the well-known port of `scheme`, or the listener's port without
    /// `scheme`. 80 with http and 443 with https are not written to `Location`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// 301, 302, 303, 307 or 308.
    pub status: u16,
}

/// URL scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SchemeIr {
    /// `http`.
    Http,
    /// `https`.
    Https,
}

/// Timeouts of a rule; 0 is no limit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTimeoutsIr {
    /// Whole request and response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_ms: Option<u32>,
    /// One backend request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_request_ms: Option<u32>,
}

/// What a rule does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum HttpActionIr {
    /// Sends the request to one of the backends by weight; at least one weight is not 0.
    Forward {
        /// Backends.
        backends: Vec<HttpBackendIr>,
    },
    /// Answers with a redirect.
    Redirect {
        /// The redirect.
        redirect: RedirectIr,
    },
    /// Answers 500 (gRPC: `UNAVAILABLE`).
    Refuse {
        /// Why.
        reason: RefuseReason,
    },
}

/// Why a rule answers 500.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RefuseReason {
    /// The rule uses a field or value the Gateway does not support.
    Unsupported,
    /// The rule has no backend with a weight above 0.
    NoBackend,
    /// A policy of the rule cannot be applied, and the rule must not be served without it.
    Policy,
}

/// One `backendRefs[]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpBackendIr {
    /// Weight; 0 never receives traffic.
    pub weight: u32,
    /// Where the share goes.
    pub target: HttpTargetIr,
}

/// Target of a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum HttpTargetIr {
    /// A Service.
    Service {
        /// `GW_ENDPOINTS` digest. Without addresses the share gets a 503.
        endpoints: Digest,
        /// Protocol to the backend.
        protocol: AppProtocolIr,
        /// TLS to the backend, from its `BackendTLSPolicy`; `None` is cleartext.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<BackendTlsIr>,
    },
    /// The reference cannot be used: the share gets a 500 (gRPC: `UNAVAILABLE`).
    Invalid,
}

/// Protocol to a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AppProtocolIr {
    /// HTTP/1.1; a WebSocket upgrade is passed on.
    Http1,
    /// HTTP/2: with prior knowledge in cleartext, by ALPN `h2` over TLS.
    H2c,
    /// HTTP/1.1 for WebSocket (`kubernetes.io/ws`, `kubernetes.io/wss`).
    WebSocket,
}

/// TLS to a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsIr {
    /// `GW_CLIENT_CA` digest of the CA bundle.
    pub ca: Digest,
    /// SNI, and the name the certificate must have when `sans` is empty.
    pub hostname: String,
    /// When not empty, the certificate must have one of these names instead of `hostname`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<SanIr>,
}

/// A subject alternative name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum SanIr {
    /// DNS name, may start with `*.`.
    Dns {
        /// Name.
        value: String,
    },
    /// URI.
    Uri {
        /// URI.
        value: String,
    },
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// An HTTP token (method, header name).
pub fn is_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(is_token_byte)
}

fn is_lower_token(s: &str) -> bool {
    is_token(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Headers that carry the message framing, the connection or the host: only the proxy writes
/// them.
pub fn is_reserved_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "expect"
    )
}

/// A header value that can be sent: visible ASCII with inner spaces and tabs.
pub fn is_header_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
        && !s.starts_with([' ', '\t'])
        && !s.ends_with([' ', '\t'])
}

/// A path as routes write it: starts with `/`, visible ASCII, no query, fragment, empty or dot
/// elements (the proxy matches the normalised path, which has none).
pub fn is_route_path(s: &str) -> bool {
    s.starts_with('/')
        && s.bytes()
            .all(|b| (b'!'..=b'~').contains(&b) && !b"?#\\".contains(&b))
        && !s.contains("//")
        && !s.split('/').any(|e| e == "." || e == "..")
}

/// Whether every name of the pattern `host` belongs to the pattern `own`.
pub fn host_covers(own: &str, host: &str) -> bool {
    match (own.strip_prefix("*."), host.strip_prefix("*.")) {
        (Some(o), Some(h)) => h == o || h.strip_suffix(o).is_some_and(|x| x.ends_with('.')),
        (None, Some(_)) => false,
        _ => host_score(own, host).is_some(),
    }
}

/// Whether two hostname patterns have a name in common; `None` is any name.
pub fn hosts_intersect(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, _) | (_, None) => true,
        (Some(a), Some(b)) => host_covers(a, b) || host_covers(b, a),
    }
}

fn sets_intersect(a: &[String], b: &[String]) -> bool {
    a.is_empty()
        || b.is_empty()
        || a.iter()
            .any(|x| b.iter().any(|y| hosts_intersect(Some(x), Some(y))))
}

fn precise_host(h: &str) -> bool {
    !h.starts_with('*') && normalize_host(h).as_deref() == Some(h)
}

pub(crate) fn validate_http_routes(
    manifest: &Manifest,
    listeners: &HashMap<ListenerId, &ListenerIr>,
    l4_routes: &HashSet<RouteId>,
    routes: &[HttpRouteIr],
    p: &mut Problems,
) {
    for l in listeners.values() {
        let udp = |o: &&&ListenerIr| o.protocol == L4Protocol::Udp && o.port == l.port;
        if l.http.as_ref().is_some_and(|h| h.http3.is_some())
            && let Some(other) = listeners.values().find(udp)
        {
            p.push(
                codes::LISTENER,
                format!(
                    "listener {}: http3 on the UDP port of listener {}",
                    l.id.0, other.id.0
                ),
            );
        }
    }
    let mut previous: Option<RouteId> = None;
    let mut attached: HashMap<ListenerId, Vec<(&HttpRouteIr, &[String])>> = HashMap::new();
    for r in routes {
        let what = format!("{:?} route {} ({}/{})", r.kind, r.id.0, r.namespace, r.name);
        if previous.is_some_and(|prev| prev >= r.id) {
            p.push(
                codes::ROUTE,
                format!("{what}: ids not unique or not sorted"),
            );
        }
        if !r.kind.is_http() {
            p.push(codes::ROUTE, format!("{what}: not an HTTP route"));
        }
        if l4_routes.contains(&r.id) {
            p.push(codes::ROUTE, format!("{what}: id of another route"));
        }
        previous = Some(r.id);
        if r.attachments
            .windows(2)
            .any(|w| w[0].listener >= w[1].listener)
        {
            p.push(
                codes::ROUTE,
                format!("{what}: listeners not unique or not sorted"),
            );
        }
        for a in &r.attachments {
            let id = a.listener;
            let Some(l) = listeners.get(&id) else {
                p.push(codes::ROUTE, format!("{what}: listener {} not found", id.0));
                continue;
            };
            if !l.protocol.is_http() {
                p.push(
                    codes::ROUTE,
                    format!("{what}: on {:?} listener {}", l.protocol, id.0),
                );
            }
            if a.hostnames.windows(2).any(|w| w[0] >= w[1]) {
                p.push(
                    codes::ROUTE,
                    format!("{what}: hostnames not unique or not sorted"),
                );
            }
            let own = l.hostname.as_deref().and_then(normalize_host);
            for h in &a.hostnames {
                if normalize_host(h).as_ref() != Some(h) {
                    p.push(codes::ROUTE, format!("{what}: hostname {h:?}"));
                } else if own.as_deref().is_some_and(|own| !host_covers(own, h)) {
                    p.push(
                        codes::ROUTE,
                        format!("{what}: hostname {h} outside listener {}", id.0),
                    );
                }
            }
            if own.is_some() && a.hostnames.is_empty() {
                p.push(
                    codes::ROUTE,
                    format!("{what}: any hostname on listener {} with its own", id.0),
                );
            }
            let on = attached.entry(id).or_default();
            if let Some((other, _)) = on
                .iter()
                .find(|(o, h)| o.kind != r.kind && sets_intersect(h, &a.hostnames))
            {
                p.push(
                    codes::ROUTE,
                    format!(
                        "{what}: shares a hostname of listener {} with {:?} route {}",
                        id.0, other.kind, other.id.0
                    ),
                );
            }
            on.push((r, &a.hostnames));
        }
        if r.rules.windows(2).any(|w| w[0].index >= w[1].index) {
            p.push(
                codes::ROUTE,
                format!("{what}: rules not unique or not sorted"),
            );
        }
        for rule in &r.rules {
            let what = format!("{what} rule {}", rule.index);
            validate_rule(manifest, &what, r.kind, rule, p);
            let Some(features) = &rule.features else {
                continue;
            };
            features::validate_credentials(manifest, &what, features, p);
            if let Some(path) = uncovered_login_path(&r.rules, features) {
                p.push(
                    codes::ROUTE,
                    format!("{what}: no match for {path} of the login"),
                );
            }
            for (i, m) in features.mirrors.iter().enumerate() {
                let what = format!("{what} mirror {i}");
                validate_target(manifest, &what, r.kind, &m.target, p);
            }
            if let Some(AuthenticationIr::External(e)) = &features.authentication {
                let what = format!("{what} external authentication");
                if e.target == HttpTargetIr::Invalid {
                    p.push(codes::ROUTE, format!("{what}: no service"));
                }
                validate_target(manifest, &what, r.kind, &e.target, p);
            }
        }
    }
}

fn validate_rule(
    manifest: &Manifest,
    what: &str,
    kind: RouteKindIr,
    rule: &HttpRuleIr,
    p: &mut Problems,
) {
    let mut bad = |cond: bool, message: String| {
        if cond {
            p.push(codes::ROUTE, format!("{what}: {message}"));
        }
    };
    let refused = matches!(rule.action, HttpActionIr::Refuse { .. });
    bad(rule.matches.is_empty(), "no matches".into());
    for (i, m) in rule.matches.iter().enumerate() {
        match &m.path {
            HttpPathIr::Exact { value } => {
                bad(!is_route_path(value), format!("match {i}: path {value:?}"));
            }
            HttpPathIr::Prefix { value } => bad(
                !is_route_path(value) || (value.len() > 1 && value.ends_with('/')),
                format!("match {i}: path prefix {value:?}"),
            ),
            HttpPathIr::Grpc { service, method } => {
                for part in [service, method].into_iter().flatten() {
                    bad(
                        part.is_empty()
                            || !is_route_path(&format!("/{part}"))
                            || part.contains('/'),
                        format!("match {i}: gRPC name {part:?}"),
                    );
                }
            }
        }
        let grpc = matches!(m.path, HttpPathIr::Grpc { .. });
        bad(
            grpc != (kind == RouteKindIr::Grpc),
            format!("match {i}: path of another route kind"),
        );
        bad(
            grpc && (m.method.is_some() || !m.query.is_empty()),
            format!("match {i}: method or query on a gRPC route"),
        );
        bad(
            m.method.as_deref().is_some_and(|m| !is_token(m)),
            format!("match {i}: method"),
        );
        let mut names = HashSet::new();
        for h in &m.headers {
            bad(
                !is_lower_token(&h.name) || !names.insert(&h.name),
                format!("match {i}: header {:?}", h.name),
            );
        }
        let mut names = HashSet::new();
        for q in &m.query {
            bad(
                q.name.is_empty() || !names.insert(&q.name),
                format!("match {i}: query parameter {:?}", q.name),
            );
        }
        bad(
            !refused && m.headers.iter().chain(&m.query).any(|v| v.value.is_none()),
            format!("match {i}: a name without a value in a rule that is served"),
        );
    }
    for (name, changes) in [
        ("request headers", &rule.request_headers),
        ("response headers", &rule.response_headers),
    ] {
        for problem in changes.iter().flat_map(HeaderChangesIr::problems) {
            bad(true, format!("{name}: {problem}"));
        }
    }
    let prefixes = rule
        .matches
        .iter()
        .all(|m| matches!(m.path, HttpPathIr::Prefix { .. }));
    let redirect = match &rule.action {
        HttpActionIr::Redirect { redirect } => Some(redirect),
        _ => None,
    };
    bad(
        kind == RouteKindIr::Grpc && (rule.rewrite.is_some() || redirect.is_some()),
        "rewrite or redirect on a gRPC route".into(),
    );
    bad(
        rule.rewrite.is_some() && redirect.is_some(),
        "rewrite with a redirect".into(),
    );
    let hosts = [
        rule.rewrite.as_ref().and_then(|r| r.hostname.as_ref()),
        redirect.and_then(|r| r.hostname.as_ref()),
    ];
    for h in hosts.into_iter().flatten() {
        bad(!precise_host(h), format!("hostname {h:?}"));
    }
    let paths = [
        rule.rewrite.as_ref().and_then(|r| r.path.as_ref()),
        redirect.and_then(|r| r.path.as_ref()),
    ];
    for path in paths.into_iter().flatten() {
        match path {
            PathChangeIr::Full { value } => bad(!is_route_path(value), format!("path {value:?}")),
            PathChangeIr::Prefix { value } => {
                bad(
                    !value.is_empty() && !is_route_path(value),
                    format!("path prefix {value:?}"),
                );
                bad(!prefixes, "prefix change without a prefix match".into());
            }
        }
    }
    if let Some(r) = redirect {
        bad(
            !matches!(r.status, 301 | 302 | 303 | 307 | 308),
            format!("redirect status {}", r.status),
        );
        bad(r.port == Some(0), "redirect port 0".into());
    }
    let t = &rule.timeouts;
    for (name, v) in [
        ("request", t.request_ms),
        ("backendRequest", t.backend_request_ms),
    ] {
        bad(
            v.is_some_and(|v| v > MAX_HTTP_TIMEOUT_MS),
            format!("timeout {name} above {MAX_HTTP_TIMEOUT_MS} ms"),
        );
    }
    bad(
        matches!((t.request_ms, t.backend_request_ms), (Some(r), Some(b)) if r > 0 && b > r),
        "timeout backendRequest above request".into(),
    );
    bad(
        rule.connect_retries
            .is_some_and(|n| n > MAX_CONNECT_RETRIES),
        format!("connectRetries above {MAX_CONNECT_RETRIES}"),
    );
    if let Some(features) = &rule.features {
        for problem in features.problems() {
            bad(true, problem);
        }
    }
    let HttpActionIr::Forward { backends } = &rule.action else {
        return;
    };
    bad(
        backends.iter().all(|b| b.weight == 0),
        "no backend with a weight".into(),
    );
    for (i, b) in backends.iter().enumerate() {
        let what = format!("{what} backend {i}");
        if b.weight > MAX_WEIGHT {
            p.push(
                codes::ROUTE,
                format!("{what}: weight {} above {MAX_WEIGHT}", b.weight),
            );
        }
        validate_target(manifest, &what, kind, &b.target, p);
    }
}

/// The callback or logout path of a login that no rule with the same login serves.
pub fn uncovered_login_path<'f>(
    rules: &[HttpRuleIr],
    features: &'f RuleFeaturesIr,
) -> Option<&'f str> {
    let login = features.authentication.as_ref()?;
    let AuthenticationIr::Oidc(oidc) = login else {
        return None;
    };
    let served = |path: &str| {
        rules
            .iter()
            .filter(|r| {
                !matches!(r.action, HttpActionIr::Refuse { .. })
                    && r.features.as_ref().and_then(|f| f.authentication.as_ref()) == Some(login)
            })
            .flat_map(|r| &r.matches)
            .any(|m| {
                m.headers.is_empty()
                    && m.query.is_empty()
                    && m.method.as_deref().is_none_or(|m| m == "GET")
                    && covers_path(&m.path, path)
            })
    };
    [&oidc.callback_path, &oidc.logout_path]
        .into_iter()
        .map(String::as_str)
        .find(|p| !served(p))
}

fn covers_path(own: &HttpPathIr, path: &str) -> bool {
    match own {
        HttpPathIr::Exact { value } => value == path,
        HttpPathIr::Prefix { value } if value == "/" => true,
        HttpPathIr::Prefix { value } => path
            .strip_prefix(value.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
        HttpPathIr::Grpc { .. } => false,
    }
}

fn validate_target(
    manifest: &Manifest,
    what: &str,
    kind: RouteKindIr,
    target: &HttpTargetIr,
    p: &mut Problems,
) {
    let HttpTargetIr::Service {
        endpoints,
        protocol,
        tls,
    } = target
    else {
        return;
    };
    p.reference(manifest, endpoints, ObjectKind::GwEndpoints, what);
    if kind == RouteKindIr::Grpc && *protocol != AppProtocolIr::H2c {
        p.push(codes::ROUTE, format!("{what}: gRPC over {protocol:?}"));
    }
    if let Some(tls) = tls {
        validate_backend_tls(manifest, what, tls, p);
    }
}

pub(crate) fn validate_backend_tls(
    manifest: &Manifest,
    what: &str,
    tls: &BackendTlsIr,
    p: &mut Problems,
) {
    p.reference(
        manifest,
        &tls.ca,
        ObjectKind::GwClientCa,
        &format!("{what} CA"),
    );
    if !precise_host(&tls.hostname) {
        p.push(
            codes::ROUTE,
            format!("{what}: TLS hostname {:?}", tls.hostname),
        );
    }
    for san in &tls.sans {
        let ok = match san {
            SanIr::Dns { value } => normalize_host(value).as_ref() == Some(value),
            SanIr::Uri { value } => value.contains(':') && is_header_value(value),
        };
        if !ok {
            p.push(codes::ROUTE, format!("{what}: subject name {san:?}"));
        }
    }
}

pub(crate) fn validate_http_listener(what: &str, l: &ListenerIr, p: &mut Problems) {
    match (&l.http, l.protocol.is_http()) {
        (None, true) => p.push(
            codes::LISTENER,
            format!("{what}: {:?} without http", l.protocol),
        ),
        (Some(_), false) => p.push(
            codes::LISTENER,
            format!("{what}: http on a {:?} listener", l.protocol),
        ),
        (Some(http), true) => {
            for problem in http.problems() {
                p.push(codes::LISTENER, format!("{what}: {problem}"));
            }
            if http.http3.is_some() && l.protocol != L4Protocol::Https {
                p.push(
                    codes::LISTENER,
                    format!("{what}: http3 on a {:?} listener", l.protocol),
                );
            }
        }
        (None, false) => {}
    }
}

/// Whether two listeners may use one port: both HTTP, or both starting with a TLS hello, told
/// apart by hostname.
pub(crate) fn may_share_port(a: L4Protocol, b: L4Protocol) -> bool {
    (a == L4Protocol::Http && b == L4Protocol::Http) || (a.is_tls() && b.is_tls())
}

#[cfg(test)]
pub(crate) mod tests;
