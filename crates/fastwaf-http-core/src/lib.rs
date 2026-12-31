//! FastWAF's HTTP reverse-proxy core.
//!
//! [`Proxy::serve`] takes a connection that the caller accepted (limits, TLS and the PROXY
//! header are done) and speaks HTTP/1.1 or HTTP/2 on it, and
//! [`Proxy::serve_quic`] speaks HTTP/3 on a UDP socket. Each request takes one way:
//!
//! 1. the [framing filter](framing) decides where it starts and ends, before the HTTP library
//!    reads it;
//! 2. it becomes a [`RequestHead`], with one [normalised path](path) that routing, inspection
//!    and the backend share;
//! 3. the [`RouteTable`] picks a rule and a backend;
//! 4. the caller's [`Inspector`] decides; without its explicit permission nothing reaches a
//!    backend;
//! 5. a new request is written to the backend, and the response is streamed back, after the
//!    [`Inspector`] has seen it when it asks for that.
//!
//! Nothing here knows Kubernetes or the WAF engine. No type of the HTTP library appears in the
//! public API, and no other crate of the workspace may use that library directly
//! (`scripts/ci/check-http-imports.py`).

mod affinity;
mod basic;
mod body;
mod cache;
mod cache_control;
mod canonical;
mod client_addr;
mod compress;
mod cors;
mod external;
mod fetch;
pub mod framing;
mod h1;
mod h2;
mod headers;
mod http3;
mod inspect;
mod jwt;
mod mirror;
mod observe;
mod oidc;
pub mod path;
mod proxy;
mod quic;
mod response;
mod routes;
mod scopes;
mod tunnel;
mod upstream;
mod websocket;

pub use affinity::{SameSite, SessionAffinity};
pub use basic::{BasicAuth, BasicUsers, MAX_BASIC_USERS};
pub use cache::{CacheOptions, CacheRule, CacheStats, ListenerCache, ResponseCache};
pub use canonical::{
    ConnectionInfo, MatchedRoute, RequestHead, RouteContext, SourceFilter, TlsScope,
};
pub use client_addr::{
    ClientAddrOptions, ClientAddressSource, ClientSource, is_trusted, read_proxy_header,
};
pub use compress::{Compression, ContentCoding};
pub use cors::Cors;
pub use external::ExternalAuth;
pub use fetch::{Fetch, FetchError, FetchFuture, FetchRequest, FetchResponse, HttpsFetcher};
pub use framing::{FramingOptions, HeadLimits, Reject};
pub use h2::Http2Options;
pub use headers::HeaderChanges;
#[cfg(feature = "test-client")]
pub use http3::client as http3_client;
pub use http3::{
    AltSvc, Http3Options, QuicAdmission, QuicDecision, QuicGuest, QuicLimits, QuicPeer, QuicSite,
    QuicTraffic,
};
pub use inspect::{
    BodyDecision, BodyDelivery, DenyResponse, HeadDecision, HookError, HookFuture, Inspection,
    Inspector, MemoryBudget, RequestEnd, Reservation,
};
pub use jwt::{
    AuthError, Authentication, ClaimHeader, Claims, JwtAlgorithm, JwtIssuer, JwtKeys, JwtRule,
    JwtVerifier, RemoteKeys, TokenSource,
};
pub use mirror::{Mirror, MirrorOptions, MirrorStats};
pub use observe::{Answered, Observer};
pub use oidc::{OidcConfig, OidcEndpoints, OidcLogin};
pub use path::PathOptions;
pub use proxy::{ConnectionSummary, Listener, ListenerOptions, Protocol, Proxy, Timeouts};
pub use response::{
    OnFailure, ResponseBodyDecision, ResponseDecision, ResponseDelivery, ResponseHead,
    ResponseTrailersDecision,
};
pub use routes::{
    BackendTarget, BodyMode, Filter, LoginCookies, MatchSpec, PathMatch, PathModifier, Redirect,
    RouteError, RouteSpec, RouteTable, RuleSpec, RuleTimeouts, StringMatch, WeightedBackend,
};
pub use scopes::{HostScope, ScopeError};
pub use upstream::{
    Backend, BackendProtocol, BackendTls, ConnectFuture, Connector, Io, TcpConnector,
    UpstreamOptions,
};
pub use websocket::{MessageDecision, MessageInspection, WebSocketMessage, WebSocketOptions};
