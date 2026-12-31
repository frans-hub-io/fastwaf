//! The compiled route table: Gateway API `HTTPRoute` and `GRPCRoute` matching, precedence
//! and filters.
//!
//! A [`RouteTable`] is immutable; a listener swaps in a new one ([`crate::Listener`]). The
//! caller passes hostnames already intersected with the listener's.
//!
//! Among all matching rules the winner is, in this order: the most specific hostname (exact
//! before wildcard, then the longer one), an exact path, a regular expression (longer pattern
//! first), the longest prefix, a method match, more header matches, more query matches, the
//! older route, the route id, the earlier rule.
//!
//! Repeated request headers are matched as one value joined with `,`; of a repeated query
//! parameter the first value counts, percent-decoded and with `+` as a space. Regular
//! expressions must match the whole value.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::header::{HeaderName, HeaderValue, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use percent_encoding::percent_decode_str;
use regex::Regex;

use crate::affinity::SessionAffinity;
use crate::basic::BasicAuth;
use crate::cache::CacheRule;
use crate::canonical::{
    ConnectionInfo, MatchedRoute, RequestHead, RouteContext, join_target, parse_authority,
};
use crate::compress::Compression;
use crate::cors::{Cors, CorsRule};
use crate::external::ExternalAuth;
use crate::headers::HeaderChanges;
use crate::jwt::{JwtRule, remove_cookies};
use crate::mirror::Mirror;
use crate::oidc::{OidcLogin, owns};
use crate::path::{PathOptions, normalize_path};
use crate::upstream::Backend;
use crate::websocket::WebSocketOptions;

const REGEX_SIZE: usize = 1 << 20;

/// Why a route table cannot be compiled.
#[derive(Debug, thiserror::Error)]
#[error("route {route}: {reason}")]
pub struct RouteError {
    /// The route's id.
    pub route: String,
    /// What is wrong.
    pub reason: String,
}

/// An exact value or a regular expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StringMatch {
    /// The same string.
    Exact(String),
    /// A regular expression for the whole value.
    Regex(String),
}

/// A path match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathMatch {
    /// The same path.
    Exact(String),
    /// The path or anything below it, by whole segments.
    Prefix(String),
    /// A regular expression for the whole path.
    Regex(String),
    /// A gRPC method, `/{service}/{method}`; `None` matches any.
    Grpc {
        /// The full service name.
        service: Option<StringMatch>,
        /// The method name.
        method: Option<StringMatch>,
    },
}

/// One match of a rule; all its parts must hold.
#[derive(Clone, Debug, Default)]
pub struct MatchSpec {
    /// The path; `None` is the prefix `/`.
    pub path: Option<PathMatch>,
    /// The method.
    pub method: Option<Method>,
    /// Headers. Of entries with the same name only the first counts.
    pub headers: Vec<(HeaderName, StringMatch)>,
    /// Query parameters. Of entries with the same name only the first counts.
    pub query: Vec<(String, StringMatch)>,
}

/// A path change of a redirect or rewrite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathModifier {
    /// Replaces the whole path.
    ReplaceFull(String),
    /// Replaces the matched prefix; every match of the rule must be a prefix.
    ReplacePrefix(String),
}

/// `RequestRedirect`.
#[derive(Clone, Debug)]
pub struct Redirect {
    /// The scheme; `None` keeps the request's.
    pub scheme: Option<String>,
    /// The host; `None` keeps the request's.
    pub hostname: Option<String>,
    /// The path; `None` keeps the request's.
    pub path: Option<PathModifier>,
    /// The port; `None` is the scheme's own port when `scheme` is set, else the listener's.
    pub port: Option<u16>,
    /// 301, 302, 303, 307 or 308.
    pub status: StatusCode,
}

/// A filter of a rule.
#[derive(Clone, Debug)]
pub enum Filter {
    /// Changes the headers of the request to the backend.
    RequestHeaders(HeaderChanges),
    /// Changes the headers of the backend's response.
    ResponseHeaders(HeaderChanges),
    /// Answers with a redirect; no backend is used.
    Redirect(Redirect),
    /// Changes the host and the path the backend gets.
    Rewrite {
        /// The new `Host`.
        hostname: Option<String>,
        /// The new path.
        path: Option<PathModifier>,
    },
    /// Demands or reads a JSON Web Token. At most one filter for authentication per rule.
    Jwt(JwtRule),
    /// Demands a login at an identity provider. Excludes [`Filter::Jwt`].
    Oidc(Arc<OidcLogin>),
    /// Demands a user name and a password. Excludes the other filters for authentication.
    Basic(BasicAuth),
    /// Asks a service of the user. Excludes the other filters for authentication.
    External(ExternalAuth),
    /// Keeps the requests of a client on one endpoint. At most one per rule.
    Affinity(SessionAffinity),
    /// Uses the listener's [`ListenerCache`](crate::ListenerCache). At most one per rule.
    Cache(CacheRule),
    /// Compresses responses. At most one per rule.
    Compress(Compression),
    /// Checks the frames of WebSockets and bounds their messages. At most one per rule.
    WebSocket(WebSocketOptions),
    /// Sends copies of requests to another backend. May be repeated.
    Mirror(Mirror),
    /// Answers preflights and writes the CORS headers of responses. At most one per rule.
    Cors(Cors),
}

/// What a backend reference points to.
#[derive(Clone, Debug)]
pub enum BackendTarget {
    /// A reference that does not resolve: its share of requests gets 500.
    Invalid,
    /// A backend; without endpoints its share of requests gets 503.
    Backend(Arc<Backend>),
}

/// A backend reference.
#[derive(Clone, Debug)]
pub struct WeightedBackend {
    /// Its share of the requests; 0 gets none.
    pub weight: u32,
    /// The backend.
    pub target: BackendTarget,
    /// Header changes for this reference only.
    pub request_headers: HeaderChanges,
    /// Response header changes for this reference only.
    pub response_headers: HeaderChanges,
}

impl WeightedBackend {
    /// `backend` with weight 1 and no header changes.
    pub fn new(backend: Arc<Backend>) -> Self {
        WeightedBackend {
            weight: 1,
            target: BackendTarget::Backend(backend),
            request_headers: HeaderChanges::default(),
            response_headers: HeaderChanges::default(),
        }
    }
}

/// `timeouts` of a rule; `None` uses the listener's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleTimeouts {
    /// From the request head to the end of the response.
    pub request: Option<Duration>,
    /// From the start of the backend connection to the end of the response.
    pub backend_request: Option<Duration>,
}

/// What happens to the request body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyMode {
    /// The inspection may ask for the body.
    Inspect {
        /// The most the proxy buffers for it; a longer body that has to be buffered whole gets
        /// 413.
        max_bytes: usize,
    },
    /// Streamed to the backend after the head was inspected; the body itself is not inspected
    /// (gRPC).
    Stream,
}

/// A rule of a route.
#[derive(Clone, Debug)]
pub struct RuleSpec {
    /// The number reported in [`MatchedRoute::rule`]; the position in [`RouteSpec::rules`] when
    /// absent. Ties between rules always go by position.
    pub index: Option<usize>,
    /// The matches, any of which is enough; none matches everything.
    pub matches: Vec<MatchSpec>,
    /// The filters.
    pub filters: Vec<Filter>,
    /// The backends; none gives 500 unless the rule redirects.
    pub backends: Vec<WeightedBackend>,
    /// The timeouts.
    pub timeouts: RuleTimeouts,
    /// Connection attempts per request, at least 1;
    /// [`UpstreamOptions::connect_attempts`](crate::UpstreamOptions::connect_attempts) when
    /// absent.
    pub connect_attempts: Option<u32>,
    /// The treatment of the body.
    pub body: BodyMode,
}

/// A route.
#[derive(Clone, Debug)]
pub struct RouteSpec {
    /// `namespace/name`; breaks ties and names the route to the inspector.
    pub id: String,
    /// Creation time in seconds; the older route wins a tie.
    pub created: i64,
    /// Hostnames, exact or `*.suffix`; none matches every host.
    pub hostnames: Vec<String>,
    /// The rules.
    pub rules: Vec<RuleSpec>,
}

#[derive(Debug)]
enum Matcher {
    Exact(String),
    Regex(Regex),
}

impl Matcher {
    fn matches(&self, value: &str) -> bool {
        match self {
            Matcher::Exact(e) => e == value,
            Matcher::Regex(r) => r.is_match(value),
        }
    }
}

#[derive(Debug)]
enum PathMatcher {
    Exact(String),
    /// Without a trailing slash; empty for `/`.
    Prefix(String),
    Regex(Regex),
    Grpc(Option<Matcher>, Option<Matcher>),
}

impl PathMatcher {
    fn matches(&self, path: &str) -> bool {
        match self {
            PathMatcher::Exact(p) => p == path,
            PathMatcher::Prefix(p) => path
                .strip_prefix(p.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
            PathMatcher::Regex(r) => r.is_match(path),
            PathMatcher::Grpc(service, method) => {
                let Some((s, m)) = path[1..].split_once('/') else {
                    return false;
                };
                !s.is_empty()
                    && !m.is_empty()
                    && !m.contains('/')
                    && service.as_ref().is_none_or(|x| x.matches(s))
                    && method.as_ref().is_none_or(|x| x.matches(m))
            }
        }
    }
}

/// Smaller sorts first and wins.
type Rank = (
    Reverse<(u8, usize, usize)>,
    Reverse<bool>,
    Reverse<usize>,
    Reverse<usize>,
    i64,
    String,
    usize,
);

#[derive(Debug)]
struct Entry {
    rank: Rank,
    path: PathMatcher,
    method: Option<Method>,
    headers: Vec<(HeaderName, Matcher)>,
    query: Vec<(String, Matcher)>,
    rule: Arc<Rule>,
}

impl Entry {
    fn matches(&self, head: &RequestHead) -> bool {
        self.method.as_ref().is_none_or(|m| *m == head.method)
            && self.path.matches(&head.path)
            && self
                .headers
                .iter()
                .all(|(name, m)| joined(&head.headers, name).is_some_and(|v| m.matches(&v)))
            && self.query.iter().all(|(name, m)| {
                query_value(head.query.as_deref(), name).is_some_and(|v| m.matches(&v))
            })
    }
}

fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut out: Option<String> = None;
    for v in headers.get_all(name) {
        let v = v.to_str().ok()?;
        match &mut out {
            None => out = Some(v.to_owned()),
            Some(o) => {
                o.push(',');
                o.push_str(v);
            }
        }
    }
    out
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    let decode = |s: &str| {
        let spaced = s.replace('+', " ");
        percent_decode_str(&spaced).decode_utf8_lossy().into_owned()
    };
    query?.split('&').find_map(|pair| {
        let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(n) == name).then(|| decode(v))
    })
}

/// How a rule finds out who sent a request.
#[derive(Debug)]
pub(crate) enum Auth {
    Jwt(JwtRule),
    Oidc(Arc<OidcLogin>),
    Basic(BasicAuth),
    External(ExternalAuth),
}

#[derive(Debug)]
pub(crate) struct Rule {
    route: Arc<str>,
    index: usize,
    pub(crate) redirect: Option<Redirect>,
    rewrite_host: Option<String>,
    rewrite_path: Option<PathModifier>,
    request_headers: Vec<HeaderChanges>,
    response_headers: Vec<HeaderChanges>,
    pub(crate) backends: Vec<WeightedBackend>,
    total_weight: u64,
    pub(crate) timeouts: RuleTimeouts,
    pub(crate) connect_attempts: Option<u32>,
    pub(crate) cors: Option<CorsRule>,
    pub(crate) mirrors: Vec<Mirror>,
    pub(crate) websocket: Option<WebSocketOptions>,
    pub(crate) compression: Option<Compression>,
    pub(crate) cache: Option<CacheRule>,
    pub(crate) auth: Option<Auth>,
    pub(crate) affinity: Option<SessionAffinity>,
    pub(crate) body: BodyMode,
}

/// A rule that matched, with the matched prefix.
#[derive(Clone, Debug)]
pub(crate) struct Selected {
    pub(crate) rule: Arc<Rule>,
    prefix: Option<usize>,
    context: Option<RouteContext>,
}

/// The cookies of a login and the hosts it is on. A browser sends them with every request to
/// such a host, whatever the port and the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginCookies {
    /// The session cookie; the others start with it and a dot.
    name: String,
    /// Hosts, or suffixes with their leading dot; none is every host.
    hosts: Vec<String>,
}

impl LoginCookies {
    /// The logins of `routes`. Routes without hostnames are on `host`, exact or `*.suffix`, and
    /// on every host when that is absent too.
    pub fn of(host: Option<&str>, routes: &[RouteSpec]) -> Vec<Self> {
        let mut all = Vec::new();
        for route in routes {
            let filters = route.rules.iter().flat_map(|r| &r.filters);
            for filter in filters {
                let Filter::Oidc(login) = filter else {
                    continue;
                };
                let named = route.hostnames.iter().map(String::as_str);
                let listener = host.filter(|_| route.hostnames.is_empty());
                let hosts = named.chain(listener).filter_map(|name| {
                    let (wild, host) = parse_hostname(name)?;
                    Some(if wild { format!(".{host}") } else { host })
                });
                let found = LoginCookies {
                    name: login.cookie().to_owned(),
                    hosts: hosts.collect(),
                };
                if !all.contains(&found) {
                    all.push(found);
                }
            }
        }
        all
    }

    fn is_on(&self, host: &str) -> bool {
        let on = |h: &String| match h.starts_with('.') {
            true => host.len() > h.len() && host.ends_with(h.as_str()),
            false => host == h,
        };
        self.hosts.is_empty() || self.hosts.iter().any(on)
    }
}

/// An immutable, compiled set of routes.
#[derive(Debug, Default)]
pub struct RouteTable {
    exact: HashMap<String, Vec<Arc<Entry>>>,
    /// Suffixes with their leading dot, longest first.
    wildcard: Vec<(String, Vec<Arc<Entry>>)>,
    any: Vec<Arc<Entry>>,
    context: Option<RouteContext>,
    /// A rule has a CORS filter.
    cors: bool,
    logins: Vec<LoginCookies>,
}

/// Whether a hostname is a wildcard, and its host in lower case without `*.`; `None` when it is
/// not `host` or `*.host`.
pub(crate) fn parse_hostname(name: &str) -> Option<(bool, String)> {
    let (wild, plain) = match name.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, name),
    };
    let (host, authority) = parse_authority(plain).ok()?;
    (host == authority).then_some((wild, host))
}

fn regex(pattern: &str) -> Result<Regex, String> {
    regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
        .size_limit(REGEX_SIZE)
        .dfa_size_limit(REGEX_SIZE)
        .build()
        .map_err(|e| format!("invalid regular expression {pattern:?}: {e}"))
}

fn matcher(m: &StringMatch) -> Result<Matcher, String> {
    Ok(match m {
        StringMatch::Exact(s) => Matcher::Exact(s.clone()),
        StringMatch::Regex(r) => Matcher::Regex(regex(r)?),
    })
}

fn canonical_path(path: &str) -> Result<String, String> {
    let options = PathOptions {
        keep_encoded_slash: true,
    };
    normalize_path(path, options).map_err(|e| format!("path {path:?}: {e}"))
}

fn compile_path(spec: Option<&PathMatch>) -> Result<(PathMatcher, (u8, usize, usize)), String> {
    Ok(match spec {
        None => (PathMatcher::Prefix(String::new()), (1, 0, 0)),
        Some(PathMatch::Exact(p)) => {
            let p = canonical_path(p)?;
            let len = p.len();
            (PathMatcher::Exact(p), (3, len, 0))
        }
        Some(PathMatch::Prefix(p)) => {
            let p = canonical_path(p)?;
            let p = p.trim_end_matches('/').to_owned();
            let len = p.len();
            (PathMatcher::Prefix(p), (1, len, 0))
        }
        Some(PathMatch::Regex(r)) => (PathMatcher::Regex(regex(r)?), (2, r.len(), 0)),
        Some(PathMatch::Grpc { service, method }) => {
            let len = |m: &Option<StringMatch>| match m {
                Some(StringMatch::Exact(s) | StringMatch::Regex(s)) => s.len(),
                None => 0,
            };
            let is_regex = |m: &Option<StringMatch>| matches!(m, Some(StringMatch::Regex(_)));
            let kind = if is_regex(service) || is_regex(method) {
                2
            } else if service.is_some() && method.is_some() {
                3
            } else {
                1
            };
            let rank = (kind, len(service), len(method));
            let compile = |m: &Option<StringMatch>| m.as_ref().map(matcher).transpose();
            (PathMatcher::Grpc(compile(service)?, compile(method)?), rank)
        }
    })
}

fn check_changes(c: &HeaderChanges) -> Result<(), String> {
    match c.reserved_header() {
        Some(n) => Err(format!("header {n} is written by the proxy only")),
        None => Ok(()),
    }
}

fn check_modifier(
    m: Option<&PathModifier>,
    matches: &[MatchSpec],
) -> Result<Option<PathModifier>, String> {
    Ok(match m {
        None => None,
        Some(PathModifier::ReplaceFull(p)) => Some(PathModifier::ReplaceFull(canonical_path(p)?)),
        Some(PathModifier::ReplacePrefix(p)) => {
            let prefixes = matches
                .iter()
                .all(|m| matches!(m.path, None | Some(PathMatch::Prefix(_))));
            if !prefixes {
                return Err("ReplacePrefixMatch needs PathPrefix matches".into());
            }
            let p = if p.is_empty() { "/" } else { p };
            let p = canonical_path(p)?;
            Some(PathModifier::ReplacePrefix(
                p.trim_end_matches('/').to_owned(),
            ))
        }
    })
}

fn compile_rule(route: &Arc<str>, index: usize, spec: &RuleSpec) -> Result<Rule, String> {
    let mut rule = Rule {
        route: Arc::clone(route),
        index,
        redirect: None,
        rewrite_host: None,
        rewrite_path: None,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        backends: spec.backends.clone(),
        total_weight: spec.backends.iter().map(|b| u64::from(b.weight)).sum(),
        timeouts: spec.timeouts,
        connect_attempts: spec.connect_attempts,
        body: spec.body,
        cors: None,
        mirrors: Vec::new(),
        websocket: None,
        compression: None,
        cache: None,
        auth: None,
        affinity: None,
    };
    for b in &spec.backends {
        check_changes(&b.request_headers)?;
        check_changes(&b.response_headers)?;
    }
    let host = |h: &Option<String>| -> Result<Option<String>, String> {
        h.as_ref()
            .map(|h| match parse_authority(h) {
                Ok((host, authority)) if host == authority => Ok(host),
                _ => Err(format!("invalid hostname {h:?}")),
            })
            .transpose()
    };
    for filter in &spec.filters {
        match filter {
            Filter::RequestHeaders(c) => {
                check_changes(c)?;
                rule.request_headers.push(c.clone());
            }
            Filter::ResponseHeaders(c) => {
                check_changes(c)?;
                rule.response_headers.push(c.clone());
            }
            Filter::Redirect(r) => {
                if !matches!(r.status.as_u16(), 301 | 302 | 303 | 307 | 308) {
                    return Err(format!("redirect status {}", r.status));
                }
                if let Some(s) = &r.scheme
                    && s != "http"
                    && s != "https"
                {
                    return Err(format!("redirect scheme {s:?}"));
                }
                rule.redirect = Some(Redirect {
                    hostname: host(&r.hostname)?,
                    path: check_modifier(r.path.as_ref(), &spec.matches)?,
                    ..r.clone()
                });
            }
            Filter::Rewrite { hostname, path } => {
                rule.rewrite_host = host(hostname)?;
                rule.rewrite_path = check_modifier(path.as_ref(), &spec.matches)?;
            }
            Filter::Mirror(m) => {
                if m.denominator == 0 || m.numerator > m.denominator {
                    return Err(format!("mirror {}/{}", m.numerator, m.denominator));
                }
                rule.mirrors.push(m.clone());
            }
            Filter::Jwt(jwt) => {
                jwt.check()?;
                if rule.auth.replace(Auth::Jwt(jwt.clone())).is_some() {
                    return Err("two filters for authentication".into());
                }
            }
            Filter::Oidc(login) => {
                if rule.auth.replace(Auth::Oidc(Arc::clone(login))).is_some() {
                    return Err("two filters for authentication".into());
                }
            }
            Filter::Basic(basic) => {
                basic.compile()?;
                if rule.auth.replace(Auth::Basic(basic.clone())).is_some() {
                    return Err("two filters for authentication".into());
                }
            }
            Filter::External(external) => {
                external.compile()?;
                if rule
                    .auth
                    .replace(Auth::External(external.clone()))
                    .is_some()
                {
                    return Err("two filters for authentication".into());
                }
            }
            Filter::Affinity(affinity) => {
                if rule.affinity.replace(affinity.clone()).is_some() {
                    return Err("two filters for session affinity".into());
                }
            }
            Filter::Cache(cache) => {
                if rule.cache.replace(cache.clone()).is_some() {
                    return Err("two cache filters".into());
                }
            }
            Filter::Compress(compression) => {
                compression.check()?;
                if rule.compression.replace(compression.clone()).is_some() {
                    return Err("two compression filters".into());
                }
            }
            Filter::WebSocket(options) => {
                if rule.websocket.replace(*options).is_some() {
                    return Err("two WebSocket filters".into());
                }
            }
            Filter::Cors(cors) => {
                if rule.cors.replace(CorsRule::compile(cors)?).is_some() {
                    return Err("two CORS filters".into());
                }
            }
        }
    }
    if rule.redirect.is_some() && (rule.rewrite_host.is_some() || rule.rewrite_path.is_some()) {
        return Err("a rule cannot both redirect and rewrite".into());
    }
    Ok(rule)
}

impl RouteTable {
    /// Compiles `routes`. A route with an error fails the whole table, so the caller decides
    /// which routes to leave out.
    pub fn compile(routes: &[RouteSpec]) -> Result<Self, RouteError> {
        let mut table = RouteTable {
            logins: LoginCookies::of(None, routes),
            ..RouteTable::default()
        };
        for route in routes {
            table.add(route).map_err(|reason| RouteError {
                route: route.id.clone(),
                reason,
            })?;
        }
        let lists = table
            .exact
            .values_mut()
            .chain(table.wildcard.iter_mut().map(|w| &mut w.1))
            .chain(std::iter::once(&mut table.any));
        for list in lists {
            list.sort_by(|a, b| a.rank.cmp(&b.rank));
        }
        table.wildcard.sort_by_key(|w| Reverse(w.0.len()));
        Ok(table)
    }

    /// Ties `context` to the table. The inspector gets it in [`MatchedRoute::context`] of every
    /// request that this table routed, so both always belong together.
    pub fn with_context(mut self, context: RouteContext) -> Self {
        self.context = Some(context);
        self
    }

    /// Also hides the cookies of these logins, which other tables have for the same hosts.
    pub fn with_logins(mut self, logins: &[LoginCookies]) -> Self {
        for login in logins {
            if !self.logins.contains(login) {
                self.logins.push(login.clone());
            }
        }
        self
    }

    /// Removes the cookies of the logins that the host has and `rule` does not ask for.
    pub(crate) fn hide_logins(&self, rule: &Rule, head: &mut RequestHead) {
        let own = match &rule.auth {
            Some(Auth::Oidc(login)) => Some(login.cookie()),
            _ => None,
        };
        let on_host = |l: &&LoginCookies| own != Some(l.name.as_str()) && l.is_on(&head.host);
        let others: Vec<&str> = self
            .logins
            .iter()
            .filter(on_host)
            .map(|l| l.name.as_str())
            .collect();
        if !others.is_empty() {
            remove_cookies(&mut head.headers, |name| {
                others.iter().any(|login| owns(login, name))
                    && !own.is_some_and(|login| owns(login, name))
            });
        }
    }

    fn add(&mut self, route: &RouteSpec) -> Result<(), String> {
        let id: Arc<str> = route.id.as_str().into();
        let mut entries = Vec::new();
        for (index, spec) in route.rules.iter().enumerate() {
            let rule = Arc::new(compile_rule(&id, spec.index.unwrap_or(index), spec)?);
            self.cors |= rule.cors.is_some();
            let all = [MatchSpec::default()];
            let matches = if spec.matches.is_empty() {
                &all[..]
            } else {
                &spec.matches[..]
            };
            for m in matches {
                let (path, path_rank) = compile_path(m.path.as_ref())?;
                let mut headers: Vec<(HeaderName, Matcher)> = Vec::new();
                for (name, value) in &m.headers {
                    if !headers.iter().any(|(n, _)| n == name) {
                        headers.push((name.clone(), matcher(value)?));
                    }
                }
                let mut query: Vec<(String, Matcher)> = Vec::new();
                for (name, value) in &m.query {
                    if !query.iter().any(|(n, _)| n == name) {
                        query.push((name.clone(), matcher(value)?));
                    }
                }
                entries.push(Arc::new(Entry {
                    rank: (
                        Reverse(path_rank),
                        Reverse(m.method.is_some()),
                        Reverse(headers.len()),
                        Reverse(query.len()),
                        route.created,
                        route.id.clone(),
                        index,
                    ),
                    path,
                    method: m.method.clone(),
                    headers,
                    query,
                    rule: Arc::clone(&rule),
                }));
            }
        }
        if route.hostnames.is_empty() {
            self.any.extend(entries.iter().cloned());
        }
        for name in &route.hostnames {
            let (wild, host) =
                parse_hostname(name).ok_or_else(|| format!("invalid hostname {name:?}"))?;
            let list = if wild {
                let suffix = format!(".{host}");
                let at = match self.wildcard.iter().position(|w| w.0 == suffix) {
                    Some(at) => at,
                    None => {
                        self.wildcard.push((suffix, Vec::new()));
                        self.wildcard.len() - 1
                    }
                };
                &mut self.wildcard[at].1
            } else {
                self.exact.entry(host).or_default()
            };
            list.extend(entries.iter().cloned());
        }
        Ok(())
    }

    /// The rule whose CORS filter answers `head`, when that is a preflight.
    pub(crate) fn preflight(&self, head: &RequestHead) -> Option<Selected> {
        if !self.cors {
            return None;
        }
        let method = crate::cors::preflight(head)?;
        let as_sent = |s: &Selected| s.rule.cors.is_some();
        let announced = RequestHead {
            method,
            ..head.clone()
        };
        self.select(&announced)
            .filter(as_sent)
            .or_else(|| self.select(head).filter(as_sent))
    }

    pub(crate) fn select(&self, head: &RequestHead) -> Option<Selected> {
        let exact = self.exact.get(&head.host).into_iter();
        let wildcard = self
            .wildcard
            .iter()
            .filter(|(suffix, _)| {
                head.host.len() > suffix.len() && head.host.ends_with(suffix.as_str())
            })
            .map(|w| &w.1);
        exact
            .chain(wildcard)
            .chain(std::iter::once(&self.any))
            .flatten()
            .find(|e| e.matches(head))
            .map(|e| Selected {
                rule: Arc::clone(&e.rule),
                prefix: match &e.path {
                    PathMatcher::Prefix(p) => Some(p.len()),
                    _ => None,
                },
                context: self.context.clone(),
            })
    }

    /// The rule that serves `head`.
    pub fn find(&self, head: &RequestHead) -> Option<MatchedRoute> {
        self.select(head).map(|s| s.matched())
    }
}

impl Selected {
    pub(crate) fn matched(&self) -> MatchedRoute {
        MatchedRoute {
            route: Arc::clone(&self.rule.route),
            rule: self.rule.index,
            context: self.context.clone(),
        }
    }

    fn modify(&self, modifier: Option<&PathModifier>, path: &str) -> String {
        match modifier {
            None => path.to_owned(),
            Some(PathModifier::ReplaceFull(p)) => p.clone(),
            Some(PathModifier::ReplacePrefix(p)) => {
                let out = format!("{p}{}", &path[self.prefix.unwrap_or(0)..]);
                if out.is_empty() { "/".into() } else { out }
            }
        }
    }

    /// Authority and target for the backend.
    pub(crate) fn backend_target(&self, head: &RequestHead) -> (String, String) {
        let authority = self
            .rule
            .rewrite_host
            .clone()
            .unwrap_or_else(|| head.authority.clone());
        let path = self.modify(self.rule.rewrite_path.as_ref(), &head.path);
        (authority, join_target(&path, head.query.as_deref()))
    }

    pub(crate) fn redirect(
        &self,
        head: &RequestHead,
        conn: &ConnectionInfo,
    ) -> Option<(StatusCode, HeaderMap)> {
        let r = self.rule.redirect.as_ref()?;
        let scheme = r.scheme.as_deref().unwrap_or(head.scheme);
        let own_port = if scheme == "https" { 443 } else { 80 };
        let port = match (r.port, &r.scheme) {
            (Some(p), _) => p,
            (None, Some(_)) => own_port,
            (None, None) => conn.local_port,
        };
        let host = r.hostname.as_deref().unwrap_or(&head.host);
        let target = join_target(
            &self.modify(r.path.as_ref(), &head.path),
            head.query.as_deref(),
        );
        let location = if port == own_port {
            format!("{scheme}://{host}{target}")
        } else {
            format!("{scheme}://{host}:{port}{target}")
        };
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&location) {
            headers.insert(LOCATION, v);
        }
        self.response_headers(None, &mut headers);
        Some((r.status, headers))
    }

    pub(crate) fn request_headers(
        &self,
        backend: Option<&WeightedBackend>,
        headers: &mut HeaderMap,
    ) {
        for c in &self.rule.request_headers {
            c.apply(headers);
        }
        if let Some(b) = backend {
            b.request_headers.apply(headers);
        }
    }

    pub(crate) fn response_headers(
        &self,
        backend: Option<&WeightedBackend>,
        headers: &mut HeaderMap,
    ) {
        for c in &self.rule.response_headers {
            c.apply(headers);
        }
        if let Some(b) = backend {
            b.response_headers.apply(headers);
        }
    }

    /// A backend by weight; `None` when no backend has a weight.
    pub(crate) fn pick(&self, random: u64) -> Option<&WeightedBackend> {
        let mut at = random.checked_rem(self.rule.total_weight)?;
        self.rule.backends.iter().find(|b| {
            let w = u64::from(b.weight);
            if at < w {
                true
            } else {
                at -= w;
                false
            }
        })
    }
}

/// A small generator for backend picks; not for secrets.
#[derive(Debug)]
pub(crate) struct Picker(AtomicU64);

impl Picker {
    pub(crate) fn new() -> Self {
        use std::hash::{BuildHasher, Hasher};
        let seed = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        Picker(AtomicU64::new(seed))
    }

    pub(crate) fn next(&self) -> u64 {
        const STEP: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut z = self.0.fetch_add(STEP, Ordering::Relaxed).wrapping_add(STEP);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::Authentication;
    use http::Version;

    fn head(method: Method, host: &str, target: &str, headers: &[(&str, &str)]) -> RequestHead {
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (target, None),
        };
        let mut map = HeaderMap::new();
        for (n, v) in headers {
            map.append(
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        RequestHead {
            method,
            scheme: "http",
            host: host.into(),
            authority: host.into(),
            path: path.into(),
            query,
            version: Version::HTTP_11,
            headers: map,
            content_length: None,
            has_body: false,
            body_inspectable: false,
            websocket: false,
            client: "198.51.100.1".parse().unwrap(),
            client_source: crate::ClientSource::Peer,
            peer: "198.51.100.1:1".parse().unwrap(),
            tls_fingerprint: None,
            matched: None,
            authentication: Authentication::None,
            te_trailers: false,
        }
    }

    fn rule(matches: Vec<MatchSpec>, filters: Vec<Filter>) -> RuleSpec {
        RuleSpec {
            index: None,
            matches,
            filters,
            backends: Vec::new(),
            timeouts: RuleTimeouts::default(),
            connect_attempts: None,
            body: BodyMode::Stream,
        }
    }

    fn path(p: PathMatch) -> MatchSpec {
        MatchSpec {
            path: Some(p),
            ..MatchSpec::default()
        }
    }

    fn prefix(p: &str) -> MatchSpec {
        path(PathMatch::Prefix(p.into()))
    }

    fn route(id: &str, created: i64, hosts: &[&str], rules: Vec<RuleSpec>) -> RouteSpec {
        RouteSpec {
            id: id.into(),
            created,
            hostnames: hosts.iter().map(|h| (*h).to_owned()).collect(),
            rules,
        }
    }

    fn found(t: &RouteTable, h: &RequestHead) -> String {
        t.find(h)
            .map_or("none".into(), |m| format!("{}#{}", m.route, m.rule))
    }

    #[test]
    fn hostname_precedence() {
        let one = |id: &str, hosts: &[&str]| route(id, 0, hosts, vec![rule(vec![], vec![])]);
        let mut only_x = one("x", &["a.example.com"]);
        only_x.rules[0].matches = vec![prefix("/x")];
        let t = RouteTable::compile(&[
            one("any", &[]),
            one("wild", &["*.example.com"]),
            one("deep", &["*.b.example.com"]),
            only_x,
        ])
        .unwrap();
        for (host, target, want) in [
            ("a.example.com", "/x", "x#0"),
            ("a.example.com", "/y", "wild#0"),
            ("c.b.example.com", "/", "deep#0"),
            ("d.c.b.example.com", "/", "deep#0"),
            ("b.example.com", "/", "wild#0"),
            ("example.com", "/", "any#0"),
            ("badexample.com", "/", "any#0"),
        ] {
            assert_eq!(
                found(&t, &head(Method::GET, host, target, &[])),
                want,
                "{host}"
            );
        }
    }

    #[test]
    fn match_precedence_and_ties() {
        let q = |v: &str| vec![("q".to_owned(), StringMatch::Exact(v.into()))];
        let hdr = |v: &str| vec![(HeaderName::from_static("v"), StringMatch::Exact(v.into()))];
        let rules = vec![
            rule(vec![prefix("/")], vec![]),
            rule(vec![prefix("/foo/")], vec![]),
            rule(vec![path(PathMatch::Exact("/foo/bar".into()))], vec![]),
            rule(vec![path(PathMatch::Regex("/f[a-z]+/r".into()))], vec![]),
            rule(
                vec![MatchSpec {
                    method: Some(Method::POST),
                    ..prefix("/foo")
                }],
                vec![],
            ),
            rule(
                vec![MatchSpec {
                    headers: hdr("1"),
                    ..prefix("/foo")
                }],
                vec![],
            ),
            rule(
                vec![MatchSpec {
                    query: q("a b"),
                    ..prefix("/foo")
                }],
                vec![],
            ),
        ];
        let t = RouteTable::compile(&[
            route("n/new", 9, &[], rules.clone()),
            route("n/b", 5, &[], rules.clone()),
            route("n/a", 5, &[], rules),
        ])
        .unwrap();
        for (method, target, headers, want) in [
            (Method::GET, "/foobar", &[][..], "n/a#0"),
            (Method::GET, "/foo", &[], "n/a#1"),
            (Method::GET, "/foo/x", &[], "n/a#1"),
            (Method::POST, "/foo/bar", &[], "n/a#2"),
            (Method::GET, "/foo/r", &[], "n/a#3"),
            (Method::GET, "/foo/rx", &[], "n/a#1"),
            (Method::POST, "/foo/x?q=a+b", &[("v", "1")], "n/a#4"),
            (Method::GET, "/foo?q=a%20b", &[("v", "1")], "n/a#5"),
            (
                Method::GET,
                "/foo?q=a+b&q=c",
                &[("v", "1"), ("v", "2")],
                "n/a#6",
            ),
            (Method::GET, "/foo?q=c&q=a+b", &[], "n/a#1"),
        ] {
            let h = head(method, "h", target, headers);
            assert_eq!(found(&t, &h), want, "{target}");
        }
    }

    #[test]
    fn grpc_matches() {
        let grpc = |s: Option<&str>, m: Option<&str>| {
            path(PathMatch::Grpc {
                service: s.map(|s| StringMatch::Exact(s.into())),
                method: m.map(|s| StringMatch::Exact(s.into())),
            })
        };
        let t = RouteTable::compile(&[route(
            "g",
            0,
            &[],
            vec![
                rule(vec![grpc(Some("a.S"), None)], vec![]),
                rule(vec![grpc(Some("a.S"), Some("Get"))], vec![]),
                rule(vec![grpc(None, Some("List"))], vec![]),
            ],
        )])
        .unwrap();
        for (target, want) in [
            ("/a.S/Get", "g#1"),
            ("/a.S/Put", "g#0"),
            ("/b.S/List", "g#2"),
            ("/b.S/Get", "none"),
            ("/a.S", "none"),
            ("/a.S/Get/x", "none"),
        ] {
            assert_eq!(
                found(&t, &head(Method::POST, "h", target, &[])),
                want,
                "{target}"
            );
        }
    }

    #[test]
    fn rewrites_and_redirects() {
        let rewrite = |m: MatchSpec, p: PathModifier| {
            RouteTable::compile(&[route(
                "r",
                0,
                &[],
                vec![rule(
                    vec![m],
                    vec![Filter::Rewrite {
                        hostname: Some("in.example".into()),
                        path: Some(p),
                    }],
                )],
            )])
        };
        for (from, to, input, want) in [
            ("/foo", "/xyz", "/foo/bar?a=1", "/xyz/bar?a=1"),
            ("/foo", "/xyz/", "/foo/bar", "/xyz/bar"),
            ("/foo/", "/xyz", "/foo", "/xyz"),
            ("/foo", "/xyz", "/foo/", "/xyz/"),
            ("/foo", "/", "/foo/bar", "/bar"),
            ("/foo", "", "/foo", "/"),
            ("/", "/xyz", "/a", "/xyz/a"),
        ] {
            let t = rewrite(prefix(from), PathModifier::ReplacePrefix(to.into())).unwrap();
            let h = head(Method::GET, "h", input, &[]);
            let got = t.select(&h).unwrap().backend_target(&h);
            assert_eq!(
                got,
                ("in.example".into(), want.into()),
                "{from} {to} {input}"
            );
        }
        let exact = path(PathMatch::Exact("/a".into()));
        assert!(rewrite(exact, PathModifier::ReplacePrefix("/b".into())).is_err());

        let conn = ConnectionInfo {
            peer: "198.51.100.1:1".parse().unwrap(),
            local_port: 8080,
            tls: false,
            tls_scope: None,
            tls_fingerprint: None,
        };
        let location = |scheme: Option<&str>, port: Option<u16>, path: Option<PathModifier>| {
            let t = RouteTable::compile(&[route(
                "r",
                0,
                &[],
                vec![rule(
                    vec![prefix("/foo")],
                    vec![Filter::Redirect(Redirect {
                        scheme: scheme.map(Into::into),
                        hostname: None,
                        path,
                        port,
                        status: StatusCode::FOUND,
                    })],
                )],
            )])
            .unwrap();
            let h = head(Method::GET, "h.example", "/foo/a?b", &[]);
            let (_, headers) = t.select(&h).unwrap().redirect(&h, &conn).unwrap();
            headers[LOCATION].to_str().unwrap().to_owned()
        };
        assert_eq!(location(None, None, None), "http://h.example:8080/foo/a?b");
        assert_eq!(
            location(Some("https"), None, None),
            "https://h.example/foo/a?b"
        );
        assert_eq!(
            location(Some("https"), Some(8443), None),
            "https://h.example:8443/foo/a?b"
        );
        let new = PathModifier::ReplacePrefix("/new".into());
        assert_eq!(
            location(None, Some(80), Some(new)),
            "http://h.example/new/a?b"
        );
    }

    #[test]
    fn weights_and_reserved_headers() {
        let mut r = rule(vec![], vec![]);
        for weight in [0, 1, 3] {
            r.backends.push(WeightedBackend {
                weight,
                target: BackendTarget::Invalid,
                request_headers: HeaderChanges::default(),
                response_headers: HeaderChanges::default(),
            });
        }
        let table = |r: RuleSpec| RouteTable::compile(&[route("r", 0, &[], vec![r])]);
        let h = head(Method::GET, "h", "/", &[]);
        let s = table(r.clone()).unwrap().select(&h).unwrap();
        let picks: Vec<u32> = (0..4).map(|n| s.pick(n).unwrap().weight).collect();
        assert_eq!(picks, [1, 3, 3, 3]);
        r.backends.clear();
        assert!(
            table(r.clone())
                .unwrap()
                .select(&h)
                .unwrap()
                .pick(1)
                .is_none()
        );
        r.filters = vec![Filter::RequestHeaders(HeaderChanges {
            set: vec![(
                http::header::TRANSFER_ENCODING,
                HeaderValue::from_static("x"),
            )],
            ..HeaderChanges::default()
        })];
        assert!(table(r).is_err());
    }
}
