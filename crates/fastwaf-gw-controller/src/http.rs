//! `HTTPRoute` and `GRPCRoute` rules and `BackendTLSPolicy`, translated for the snapshot.
//!
//! - A rule is read from its JSON as written. A field, type or value that is not supported,
//!   known to this version or not, refuses the whole rule: its requests get a 500 and the route
//!   says which rule and why. What the rule matches stays as narrow as it can be expressed, and
//!   never becomes part of a broader rule that is served.
//! - A backend that cannot be used keeps its weight and answers its share with a 500.
//! - A Service port with a `BackendTLSPolicy` is reached over TLS or not at all: while the
//!   policy is not usable, neither is the backend.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use fastwaf_core::Digest;
use fastwaf_gw_model::http::{
    AppProtocolIr, AuthenticationIr, BackendTlsIr, CorsIr, HeaderChangesIr, HeaderIr, HttpActionIr,
    HttpBackendIr, HttpMatchIr, HttpPathIr, HttpRuleIr, HttpTargetIr, MAX_CONNECT_RETRIES,
    MAX_HTTP_TIMEOUT_MS, MirrorIr, PathChangeIr, RedirectIr, RefuseReason, RuleFeaturesIr,
    RuleTimeoutsIr, SanIr, SchemeIr, SessionAffinityIr, UrlRewriteIr, ValueMatchIr,
    is_header_value, is_reserved_header, is_route_path, is_token, uncovered_login_path,
};
use fastwaf_gw_model::ir::{ClientCaIr, EndpointsIr, MAX_WEIGHT, NsNameIr, RouteKindIr};
use fastwaf_snapshot::ObjectKind;
use rustls::pki_types::CertificateDer;
use serde_json::Value;

use crate::certs::LoginSecret;
use crate::model::{BackendRef, BackendTlsPolicyView, GatewayView, RouteView, ServiceView};
use crate::plan::{
    GwWorld, MAX_GATEWAY_CA_BYTES, NsName, Objects, Problem, namespace_allowed, resolve_backend,
};
use crate::provision::EgressTarget;
use crate::refs::{MAX_GATEWAY_REFS, SharedDigests, is_object_name};
use crate::route_policy::{AFFINITY_COOKIE, RoutePolicies, Settings};
use crate::status::{Condition, reasons, types};

fn text<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

fn list<'a>(v: &'a Value, field: &str) -> &'a [Value] {
    v.get(field)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn given<'a>(v: &'a Value, field: &str) -> Option<&'a Value> {
    v.get(field).filter(|v| !v.is_null())
}

/// Lowercase DNS name without wildcard, as the snapshot wants it.
fn precise_host(h: &str) -> Option<String> {
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    ok.then_some(h)
}

/// A Gateway API duration (GEP-2257) in milliseconds.
fn duration_ms(s: &str) -> Option<u64> {
    let mut rest = s;
    let mut total = 0_u64;
    let mut parts = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .filter(|n| (1..=5).contains(n))?;
        let n: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let (unit, len) = if rest.starts_with("ms") {
            (1, 2)
        } else {
            match rest.as_bytes().first()? {
                b'h' => (3_600_000, 1),
                b'm' => (60_000, 1),
                b's' => (1_000, 1),
                _ => return None,
            }
        };
        rest = &rest[len..];
        total += n * unit;
        parts += 1;
    }
    (1..=4).contains(&parts).then_some(total)
}

/// Why a rule is refused.
#[derive(Default)]
struct Faults {
    messages: Vec<String>,
    incompatible: bool,
}

impl Faults {
    fn add(&mut self, message: impl Into<String>) {
        let message = message.into();
        if !self.messages.contains(&message) {
            self.messages.push(message);
        }
    }

    /// Reports the fields of `v` that are not in `known`.
    fn fields(&mut self, what: &str, v: &Value, known: &[&str]) {
        for (k, v) in v.as_object().into_iter().flatten() {
            if !v.is_null() && !known.contains(&k.as_str()) {
                self.add(format!("{what} field {k} is not supported"));
            }
        }
    }
}

/// Exact name and value conditions. Of entries with one name only the first counts. A
/// condition that cannot be expressed leaves "the name is present".
fn values(entries: &[Value], what: &str, header: bool, faults: &mut Faults) -> Vec<ValueMatchIr> {
    let mut out: Vec<ValueMatchIr> = Vec::new();
    for e in entries {
        faults.fields(what, e, &["type", "name", "value"]);
        let raw = text(e, "name").unwrap_or_default();
        let name = if header {
            raw.to_ascii_lowercase()
        } else {
            raw.to_owned()
        };
        if name.is_empty() || (header && !is_token(&name)) {
            faults.add(format!("{what} name {raw:?} is not valid"));
            continue;
        }
        if out.iter().any(|o| o.name == name) {
            continue;
        }
        let value = match (text(e, "type").unwrap_or("Exact"), text(e, "value")) {
            ("Exact", Some(v)) => Some(v.to_owned()),
            ("Exact", None) => {
                faults.add(format!("{what} {name} has no value"));
                None
            }
            (other, _) => {
                faults.add(format!("{what} type {other} is not supported"));
                None
            }
        };
        out.push(ValueMatchIr { name, value });
    }
    out
}

fn any_path() -> HttpPathIr {
    HttpPathIr::Prefix { value: "/".into() }
}

fn http_path(v: Option<&Value>, faults: &mut Faults) -> HttpPathIr {
    let Some(v) = v else { return any_path() };
    faults.fields("path match", v, &["type", "value"]);
    let value = text(v, "value").unwrap_or("/");
    let type_ = text(v, "type").unwrap_or("PathPrefix");
    if !matches!(type_, "Exact" | "PathPrefix") {
        faults.add(format!("path match type {type_} is not supported"));
        return any_path();
    }
    if !is_route_path(value) {
        faults.add(format!("path {value:?} is not supported"));
        return any_path();
    }
    if type_ == "Exact" {
        return HttpPathIr::Exact {
            value: value.to_owned(),
        };
    }
    match value.trim_end_matches('/') {
        "" => any_path(),
        value => HttpPathIr::Prefix {
            value: value.to_owned(),
        },
    }
}

fn grpc_path(v: Option<&Value>, faults: &mut Faults) -> HttpPathIr {
    let mut part = |v: &Value, field: &str| {
        let name = text(v, field).filter(|s| !s.is_empty())?;
        if name.contains('/') || !is_route_path(&format!("/{name}")) {
            faults.add(format!("gRPC {field} {name:?} is not supported"));
            return None;
        }
        Some(name.to_owned())
    };
    let Some(v) = v else {
        return HttpPathIr::Grpc {
            service: None,
            method: None,
        };
    };
    let type_ = text(v, "type").unwrap_or("Exact");
    let out = if type_ == "Exact" {
        HttpPathIr::Grpc {
            service: part(v, "service"),
            method: part(v, "method"),
        }
    } else {
        faults.add(format!("gRPC method match type {type_} is not supported"));
        HttpPathIr::Grpc {
            service: None,
            method: None,
        }
    };
    faults.fields("method match", v, &["type", "service", "method"]);
    out
}

fn matches(kind: RouteKindIr, rule: &Value, faults: &mut Faults) -> Vec<HttpMatchIr> {
    let grpc = kind == RouteKindIr::Grpc;
    let mut out: Vec<HttpMatchIr> = list(rule, "matches")
        .iter()
        .map(|m| {
            let headers = values(list(m, "headers"), "header match", true, faults);
            if grpc {
                faults.fields("match", m, &["method", "headers"]);
                return HttpMatchIr {
                    path: grpc_path(given(m, "method"), faults),
                    method: None,
                    headers,
                    query: Vec::new(),
                };
            }
            faults.fields("match", m, &["path", "headers", "queryParams", "method"]);
            let method = text(m, "method").map(str::to_owned);
            let valid = method.as_deref().is_none_or(is_token);
            if !valid {
                faults.add("method is not valid");
            }
            HttpMatchIr {
                path: http_path(given(m, "path"), faults),
                method: method.filter(|_| valid),
                headers,
                query: values(
                    list(m, "queryParams"),
                    "query parameter match",
                    false,
                    faults,
                ),
            }
        })
        .collect();
    if out.is_empty() {
        out.push(HttpMatchIr {
            path: if grpc {
                grpc_path(None, faults)
            } else {
                any_path()
            },
            method: None,
            headers: Vec::new(),
            query: Vec::new(),
        });
    }
    out
}

fn header_changes(v: &Value, what: &str, faults: &mut Faults) -> HeaderChangesIr {
    faults.fields(what, v, &["set", "add", "remove"]);
    let mut name_of = |raw: &str| {
        let name = raw.to_ascii_lowercase();
        if !is_token(&name) {
            faults.add(format!("{what}: header name {raw:?} is not valid"));
        } else if is_reserved_header(&name) {
            faults.add(format!("{what}: header {name} is set by the proxy only"));
        }
        name
    };
    let mut pairs = |field: &str| {
        let mut out: Vec<HeaderIr> = Vec::new();
        for h in list(v, field) {
            let name = name_of(text(h, "name").unwrap_or_default());
            if !out.iter().any(|o| o.name == name) {
                out.push(HeaderIr {
                    name,
                    value: text(h, "value").unwrap_or_default().to_owned(),
                });
            }
        }
        out
    };
    let (set, add) = (pairs("set"), pairs("add"));
    let mut remove: Vec<String> = Vec::new();
    for raw in list(v, "remove").iter().filter_map(Value::as_str) {
        let name = name_of(raw);
        if !remove.contains(&name) {
            remove.push(name);
        }
    }
    for h in set.iter().chain(&add) {
        if !is_header_value(&h.value) {
            faults.add(format!(
                "{what}: the value of {} cannot be sent in a header",
                h.name
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for name in set.iter().chain(&add).map(|h| &h.name).chain(&remove) {
        if !seen.insert(name) {
            faults.add(format!("{what}: header {name} is changed twice"));
        }
    }
    HeaderChangesIr { set, add, remove }
}

fn path_change(v: &Value, prefixes: bool, faults: &mut Faults) -> Option<PathChangeIr> {
    faults.fields(
        "path modifier",
        v,
        &["type", "replaceFullPath", "replacePrefixMatch"],
    );
    match text(v, "type").unwrap_or_default() {
        "ReplaceFullPath" => {
            let value = text(v, "replaceFullPath").unwrap_or_default();
            let value = if value.is_empty() { "/" } else { value };
            if !is_route_path(value) {
                faults.add(format!("replaceFullPath {value:?} is not supported"));
            }
            Some(PathChangeIr::Full {
                value: value.to_owned(),
            })
        }
        "ReplacePrefixMatch" => {
            let value = text(v, "replacePrefixMatch").unwrap_or_default();
            if !value.is_empty() && !is_route_path(value) {
                faults.add(format!("replacePrefixMatch {value:?} is not supported"));
            }
            if !prefixes {
                faults.add("replacePrefixMatch needs a PathPrefix match");
            }
            Some(PathChangeIr::Prefix {
                value: value.to_owned(),
            })
        }
        other => {
            faults.add(format!("path modifier type {other} is not supported"));
            None
        }
    }
}

fn hostname(v: &Value, what: &str, faults: &mut Faults) -> Option<String> {
    let raw = text(v, "hostname")?;
    let host = precise_host(raw);
    if host.is_none() {
        faults.add(format!("{what} hostname {raw:?} is not valid"));
    }
    host
}

fn redirect(v: &Value, prefixes: bool, faults: &mut Faults) -> RedirectIr {
    faults.fields(
        "requestRedirect",
        v,
        &["scheme", "hostname", "path", "port", "statusCode"],
    );
    let scheme = match text(v, "scheme") {
        None => None,
        Some("http") => Some(SchemeIr::Http),
        Some("https") => Some(SchemeIr::Https),
        Some(other) => {
            faults.add(format!("requestRedirect scheme {other} is not supported"));
            None
        }
    };
    let port = given(v, "port").and_then(|p| {
        let port = p
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0);
        if port.is_none() {
            faults.add("requestRedirect port is not valid");
        }
        port
    });
    let status = match given(v, "statusCode").map(Value::as_u64) {
        None => 302,
        Some(Some(s @ (301 | 302 | 303 | 307 | 308))) => u16::try_from(s).unwrap_or(302),
        Some(_) => {
            faults.add("requestRedirect statusCode is not supported");
            302
        }
    };
    RedirectIr {
        scheme,
        hostname: hostname(v, "requestRedirect", faults),
        path: given(v, "path").and_then(|p| path_change(p, prefixes, faults)),
        port,
        status,
    }
}

/// The strings of a list; entries of another type are a fault.
fn strings(v: &Value, what: &str, field: &str, faults: &mut Faults) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in list(v, field) {
        match e.as_str() {
            Some(s) if out.iter().any(|o| o == s) => {}
            Some(s) => out.push(s.to_owned()),
            None => faults.add(format!("{what}.{field} is not a list of strings")),
        }
    }
    out
}

fn cors(v: &Value, faults: &mut Faults) -> CorsIr {
    let known = [
        "allowOrigins",
        "allowCredentials",
        "allowMethods",
        "allowHeaders",
        "exposeHeaders",
        "maxAge",
    ];
    faults.fields("cors", v, &known);
    let max_age = match given(v, "maxAge") {
        None => 5,
        Some(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
    };
    CorsIr {
        allow_origins: strings(v, "cors", "allowOrigins", faults),
        allow_credentials: v.get("allowCredentials").and_then(Value::as_bool) == Some(true),
        allow_methods: strings(v, "cors", "allowMethods", faults),
        allow_headers: strings(v, "cors", "allowHeaders", faults),
        expose_headers: strings(v, "cors", "exposeHeaders", faults),
        max_age,
    }
}

/// A `RequestMirror` filter: the backend and the share of the requests that is copied.
struct Mirror {
    /// `None` when the reference is not readable.
    backend: Option<BackendRef>,
    numerator: u32,
    denominator: u32,
}

fn mirror(v: &Value, ns: &str, faults: &mut Faults) -> Mirror {
    faults.fields("requestMirror", v, &["backendRef", "percent", "fraction"]);
    let number = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok());
    let share = match (given(v, "percent"), given(v, "fraction")) {
        (None, None) => Some((1, 1)),
        (Some(p), None) => number(p).map(|p| (p, 100)),
        (None, Some(f)) => {
            faults.fields("fraction", f, &["numerator", "denominator"]);
            let denominator = given(f, "denominator").map_or(Some(100), number);
            given(f, "numerator").and_then(number).zip(denominator)
        }
        (Some(_), Some(_)) => None,
    };
    let (numerator, denominator) = share.filter(|(n, d)| *d > 0 && n <= d).unwrap_or_else(|| {
        faults.add("requestMirror needs a percent of 0..=100 or a fraction of at most 1");
        (0, 1)
    });
    let backend = given(v, "backendRef");
    if let Some(b) = backend {
        faults.fields(
            "requestMirror.backendRef",
            b,
            &["group", "kind", "name", "namespace", "port"],
        );
    }
    Mirror {
        backend: backend.and_then(|b| BackendRef::from_value(b, ns)),
        numerator,
        denominator,
    }
}

/// What the filters of a rule do.
#[derive(Default)]
struct Filters {
    request_headers: Option<HeaderChangesIr>,
    response_headers: Option<HeaderChangesIr>,
    rewrite: Option<UrlRewriteIr>,
    redirect: Option<RedirectIr>,
    cors: Option<CorsIr>,
    mirrors: Vec<Mirror>,
}

fn filters(
    kind: RouteKindIr,
    ns: &str,
    rule: &Value,
    prefixes: bool,
    faults: &mut Faults,
) -> Filters {
    let mut out = Filters::default();
    let http = kind == RouteKindIr::Http;
    for f in list(rule, "filters") {
        let type_ = text(f, "type").unwrap_or_default();
        let field = match type_ {
            "RequestHeaderModifier" => "requestHeaderModifier",
            "ResponseHeaderModifier" => "responseHeaderModifier",
            "RequestRedirect" if http => "requestRedirect",
            "URLRewrite" if http => "urlRewrite",
            "CORS" if http => "cors",
            "RequestMirror" => "requestMirror",
            other => {
                faults.add(format!("filter {other} is not supported"));
                continue;
            }
        };
        faults.fields("filter", f, &["type", field]);
        let Some(v) = given(f, field) else {
            faults.add(format!("filter {type_} has no {field}"));
            continue;
        };
        let twice = match type_ {
            "RequestHeaderModifier" => out
                .request_headers
                .replace(header_changes(v, field, faults))
                .is_some(),
            "ResponseHeaderModifier" => out
                .response_headers
                .replace(header_changes(v, field, faults))
                .is_some(),
            "RequestRedirect" => out
                .redirect
                .replace(redirect(v, prefixes, faults))
                .is_some(),
            "CORS" => out.cors.replace(cors(v, faults)).is_some(),
            "RequestMirror" => {
                out.mirrors.push(mirror(v, ns, faults));
                false
            }
            _ => {
                faults.fields("urlRewrite", v, &["hostname", "path"]);
                let rewrite = UrlRewriteIr {
                    hostname: hostname(v, "urlRewrite", faults),
                    path: given(v, "path").and_then(|p| path_change(p, prefixes, faults)),
                };
                out.rewrite.replace(rewrite).is_some()
            }
        };
        if twice {
            faults.add(format!("filter {type_} is repeated"));
            faults.incompatible = true;
        }
    }
    if out.rewrite.is_some() && out.redirect.is_some() {
        faults.add("URLRewrite and RequestRedirect cannot be combined");
        faults.incompatible = true;
    }
    if out.redirect.is_some() && !list(rule, "backendRefs").is_empty() {
        faults.add("RequestRedirect cannot be combined with backendRefs");
        faults.incompatible = true;
    }
    out
}

fn timeouts(rule: &Value, faults: &mut Faults) -> RuleTimeoutsIr {
    let Some(v) = given(rule, "timeouts") else {
        return RuleTimeoutsIr::default();
    };
    faults.fields("timeouts", v, &["request", "backendRequest"]);
    let mut read = |field: &str| {
        let raw = text(v, field)?;
        let ms = duration_ms(raw)
            .and_then(|ms| u32::try_from(ms).ok())
            .filter(|ms| *ms <= MAX_HTTP_TIMEOUT_MS);
        if ms.is_none() {
            faults.add(format!(
                "timeouts.{field} {raw:?} is not a duration of at most 24h"
            ));
        }
        ms
    };
    let out = RuleTimeoutsIr {
        request_ms: read("request"),
        backend_request_ms: read("backendRequest"),
    };
    if matches!((out.request_ms, out.backend_request_ms), (Some(r), Some(b)) if r > 0 && b > r) {
        faults.add("timeouts.backendRequest is longer than timeouts.request");
    }
    out
}

fn retries(rule: &Value, faults: &mut Faults) -> Option<u32> {
    let v = given(rule, "retry")?;
    faults.fields("retry", v, &["attempts", "codes"]);
    if !list(v, "codes").is_empty() {
        faults.add(
            "retry.codes is not supported; only a connection that could not be made is retried",
        );
    }
    let Some(n) = given(v, "attempts") else {
        return Some(1);
    };
    let Some(n) = n.as_u64() else {
        faults.add("retry.attempts must be a whole number, 0 or more");
        return None;
    };
    Some(u32::try_from(n).map_or(MAX_CONNECT_RETRIES, |n| n.min(MAX_CONNECT_RETRIES)))
}

/// A backend that can be used.
#[derive(Clone, Debug)]
pub(crate) struct Target<'a> {
    service: &'a ServiceView,
    port: i64,
    addresses: Vec<SocketAddr>,
    protocol: AppProtocolIr,
    tls: Option<Arc<BackendTls>>,
    /// `addresses` are the endpoints also when the Service has its own address.
    direct: bool,
}

/// One rule before its objects are added to a snapshot.
#[derive(Debug)]
struct RulePlan<'a> {
    ir: HttpRuleIr,
    /// Weight and target of each backend of a rule that forwards.
    backends: Vec<(u32, Option<Target<'a>>)>,
    /// Target, numerator and denominator of each mirror that can be used.
    mirrors: Vec<(Target<'a>, u32, u32)>,
    /// The service that authenticates the requests.
    external: Option<Target<'a>>,
    /// What the policies of the rule need besides what `ir` has.
    policy: Settings,
}

impl RulePlan<'_> {
    /// The rule answers 500 and does nothing else.
    fn refuse(&mut self, reason: RefuseReason) {
        let ir = &mut self.ir;
        ir.request_headers = None;
        ir.response_headers = None;
        ir.rewrite = None;
        ir.timeouts = RuleTimeoutsIr::default();
        ir.connect_retries = None;
        ir.action = HttpActionIr::Refuse { reason };
        ir.features = None;
        self.backends.clear();
        self.mirrors.clear();
        self.external = None;
        self.policy = Settings::default();
    }
}

/// An `HTTPRoute` or `GRPCRoute` as one Gateway serves it.
#[derive(Debug)]
pub(crate) struct HttpRoutePlan<'a> {
    rules: Vec<RulePlan<'a>>,
    /// `ResolvedRefs`.
    pub(crate) resolved: Condition,
    /// The refused rules: index and why.
    refused: Vec<(usize, String)>,
    incompatible: bool,
    /// `PolicyAttached`, with a `FastWafRoutePolicy`.
    pub(crate) policy: Option<Condition>,
}

/// Reads the rules of `route` and resolves their backends.
pub(crate) fn plan_route<'a>(
    world: &'a GwWorld,
    route: &RouteView,
    tls: &mut BackendTlsPlans<'a>,
    policies: &mut RoutePolicies<'a>,
) -> HttpRoutePlan<'a> {
    let kind = route.kind;
    let ns = &route.meta.key.namespace;
    let mut out = HttpRoutePlan {
        rules: Vec::with_capacity(route.rules.len()),
        resolved: Condition::new(
            types::RESOLVED_REFS,
            true,
            reasons::RESOLVED_REFS,
            "all backend references resolved",
            route.meta.generation,
        ),
        refused: Vec::new(),
        incompatible: false,
        policy: None,
    };
    let mut problems: Vec<Problem> = Vec::new();
    let known: &[&str] = if kind == RouteKindIr::Http {
        &[
            "name",
            "matches",
            "filters",
            "backendRefs",
            "timeouts",
            "retry",
        ]
    } else {
        &["name", "matches", "filters", "backendRefs"]
    };
    for (index, v) in route.rules.iter().enumerate() {
        let mut faults = Faults::default();
        faults.fields("rule", v, known);
        let matches = matches(kind, v, &mut faults);
        let prefixes = matches
            .iter()
            .all(|m| matches!(m.path, HttpPathIr::Prefix { .. }));
        let filters = filters(kind, ns, v, prefixes, &mut faults);
        let timeouts = timeouts(v, &mut faults);
        let connect_retries = retries(v, &mut faults);
        let mut backends = Vec::new();
        for b in list(v, "backendRefs") {
            faults.fields(
                "backendRef",
                b,
                &[
                    "group",
                    "kind",
                    "name",
                    "namespace",
                    "port",
                    "weight",
                    "filters",
                ],
            );
            if !list(b, "filters").is_empty() {
                faults.add("filters of a backendRef are not supported");
            }
            let weight = BackendRef::from_value(b, ns).map(|b| {
                let target = target(world, kind, ns, &b, tls)
                    .map_err(|p| problems.push(p))
                    .ok();
                (b.weight.min(MAX_WEIGHT), target)
            });
            backends.push(weight.unwrap_or((1, None)));
        }
        let mut mirrors = Vec::new();
        for m in &filters.mirrors {
            // A copy that cannot be sent is left out; the requests are served.
            let found = match &m.backend {
                Some(b) => target(world, kind, ns, b, tls),
                None => Err((
                    reasons::BACKEND_NOT_FOUND,
                    "requestMirror has no usable backendRef".to_owned(),
                )),
            };
            match found {
                Ok(t) => mirrors.push((t, m.numerator, m.denominator)),
                Err((reason, why)) => problems.push((reason, format!("mirror {why}"))),
            }
        }
        let features = RuleFeaturesIr {
            cors: filters.cors,
            ..RuleFeaturesIr::default()
        };
        for problem in features.problems() {
            faults.add(format!("{problem} is not valid"));
        }
        let mut ir = HttpRuleIr {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            name: text(v, "name").map(str::to_owned),
            matches,
            request_headers: filters.request_headers,
            response_headers: filters.response_headers,
            rewrite: filters.rewrite,
            timeouts,
            connect_retries,
            action: HttpActionIr::Refuse {
                reason: RefuseReason::NoBackend,
            },
            features: (features != RuleFeaturesIr::default()).then(|| Box::new(features)),
        };
        if let Some(redirect) = filters.redirect {
            ir.action = HttpActionIr::Redirect { redirect };
        } else if backends.iter().all(|(w, _)| *w == 0) {
            backends.clear();
        }
        let mut rule = RulePlan {
            ir,
            backends,
            mirrors,
            external: None,
            policy: Settings::default(),
        };
        if !faults.messages.is_empty() {
            out.incompatible |= faults.incompatible;
            out.refused.push((index, faults.messages.join(", ")));
            rule.refuse(RefuseReason::Unsupported);
        }
        out.rules.push(rule);
    }
    out.policy = apply_policies(world, route, &mut out.rules, policies, tls);
    if let Some((reason, _)) = problems.first() {
        let mut messages: Vec<&str> = Vec::new();
        for (_, m) in &problems {
            if !messages.contains(&m.as_str()) {
                messages.push(m);
            }
        }
        out.resolved = Condition::new(
            types::RESOLVED_REFS,
            false,
            reason,
            messages.join("; "),
            route.meta.generation,
        );
    }
    out
}

/// Adds what the `FastWafRoutePolicy` objects of the route say to its rules. A rule whose
/// policies cannot be applied answers 500.
fn apply_policies<'a>(
    world: &'a GwWorld,
    route: &RouteView,
    rules: &mut [RulePlan<'a>],
    policies: &mut RoutePolicies<'_>,
    tls: &mut BackendTlsPlans<'a>,
) -> Option<Condition> {
    let mut refused: Vec<(u32, String)> = Vec::new();
    let mut attached = false;
    for (i, rule) in rules.iter_mut().enumerate() {
        let name = rule.ir.name.clone();
        let Some(settings) = policies.for_rule(world, route, i, name.as_deref()) else {
            continue;
        };
        attached = true;
        // A rule that is refused for its own sake stays so.
        let unsupported = matches!(
            rule.ir.action,
            HttpActionIr::Refuse {
                reason: RefuseReason::Unsupported
            }
        );
        match settings {
            _ if unsupported => {}
            Ok(mut settings) => {
                if let Some(service) = &settings.external {
                    let ns = &route.meta.key.namespace;
                    match target(world, route.kind, ns, service, tls) {
                        Ok(t) => rule.external = Some(t),
                        Err((_, why)) => {
                            let why = format!("authentication.external.backendRef {why}");
                            policies.withdraw(route, i, name.as_deref(), &why);
                            rule.refuse(RefuseReason::Policy);
                            refused.push((rule.ir.index, why));
                            continue;
                        }
                    }
                }
                if let Some(affinity) = &mut settings.features.session_affinity {
                    stay(world, route, rule, affinity, settings.unnamed_cookie);
                }
                let own = rule.ir.features.take().map(|f| *f).unwrap_or_default();
                let features = RuleFeaturesIr {
                    cors: own.cors,
                    mirrors: own.mirrors,
                    ..settings.features.clone()
                };
                rule.ir.features =
                    (features != RuleFeaturesIr::default()).then(|| Box::new(features));
                rule.policy = settings;
            }
            Err(why) => {
                rule.refuse(RefuseReason::Policy);
                refused.push((rule.ir.index, why));
            }
        }
    }
    let names: Vec<Option<String>> = rules.iter().map(|r| r.ir.name.clone()).collect();
    policies.check_sections(route, &names.iter().flatten().map(String::as_str).collect());
    // The provider sends the browser back to a path that a rule with the same login must serve.
    loop {
        let irs: Vec<HttpRuleIr> = rules
            .iter()
            .map(|r| {
                let mut ir = r.ir.clone();
                if !r.backends.is_empty() {
                    ir.action = HttpActionIr::Forward { backends: vec![] };
                }
                ir
            })
            .collect();
        let missing = irs.iter().enumerate().find_map(|(i, ir)| {
            let path = uncovered_login_path(&irs, ir.features.as_deref()?)?;
            Some((i, path.to_owned()))
        });
        let Some((i, path)) = missing else { break };
        let why = format!(
            "no rule with this login matches GET {path} without other conditions, and the login needs it"
        );
        policies.withdraw(route, i, names[i].as_deref(), &why);
        rules[i].refuse(RefuseReason::Policy);
        refused.push((rules[i].ir.index, why));
    }
    if !attached {
        return None;
    }
    let names: Vec<Option<&str>> = names.iter().map(Option::as_deref).collect();
    let by = policies.names(route, &names).into_iter();
    let by = by.collect::<Vec<_>>().join(", ");
    let g = route.meta.generation;
    Some(if refused.is_empty() {
        let message = format!("FastWafRoutePolicy {by} applies");
        Condition::new(types::POLICY_ATTACHED, true, reasons::ATTACHED, message, g)
    } else {
        let why: Vec<String> = refused
            .iter()
            .map(|(i, why)| format!("rule {i}: {why}"))
            .collect();
        let message = format!("{}; requests that match get a 500", why.join("; "));
        Condition::new(types::POLICY_ATTACHED, false, reasons::INVALID, message, g)
    })
}

/// Prepares a rule for session affinity: its backends are reached at their endpoints, and the
/// key comes from the uid of the route. Who knows it can only choose among these endpoints.
fn stay(
    world: &GwWorld,
    route: &RouteView,
    rule: &mut RulePlan<'_>,
    affinity: &mut SessionAffinityIr,
    unnamed: bool,
) {
    affinity.key = Digest::sha256(format!("affinity\0{}", route.meta.uid).as_bytes());
    let mut services = Vec::new();
    for t in rule.backends.iter_mut().filter_map(|(_, t)| t.as_mut()) {
        t.addresses = world.endpoint_addresses(t.service, t.port);
        t.direct = true;
        services.push(format!("{}:{}", t.service.key, t.port));
    }
    if unnamed {
        // Rules that share their backends share the cookie; others do not disturb each other.
        services.sort();
        let of = format!("cookie\0{}\0{}", route.meta.uid, services.join("\0"));
        let of = &Digest::sha256(of.as_bytes()).to_hex()[..8];
        affinity.cookie_name = format!("{AFFINITY_COOKIE}-{of}");
    }
}

fn target<'a>(
    world: &'a GwWorld,
    kind: RouteKindIr,
    ns: &str,
    b: &BackendRef,
    tls: &mut BackendTlsPlans<'a>,
) -> Result<Target<'a>, Problem> {
    let service = resolve_backend(world, kind, ns, b)?;
    let port = b.port.unwrap_or(0);
    let shown = format!("{}:{port}", service.key);
    let Some(p) = service
        .ports
        .iter()
        .find(|p| p.port == port && p.protocol == "TCP")
    else {
        return Err((
            reasons::UNSUPPORTED_PROTOCOL,
            format!("{shown}: the Service port is not a TCP port"),
        ));
    };
    let policy = tls
        .get(world, &service.key, p.name.as_deref())
        .transpose()
        .map_err(|(reason, why)| (reason, format!("{shown}: {why}")))?;
    let protocol =
        app_protocol(kind, p.app_protocol.as_deref(), policy.is_some()).map_err(|why| {
            (
                reasons::UNSUPPORTED_PROTOCOL,
                format!("{shown}: appProtocol {why}"),
            )
        })?;
    Ok(Target {
        service,
        port,
        addresses: world.addresses(service, port),
        protocol,
        tls: policy,
        direct: false,
    })
}

/// How a backend port is spoken to. Without `appProtocol`: HTTP/1.1, and HTTP/2 for gRPC.
fn app_protocol(kind: RouteKindIr, name: Option<&str>, tls: bool) -> Result<AppProtocolIr, String> {
    let grpc = kind == RouteKindIr::Grpc;
    let own = if grpc {
        AppProtocolIr::H2c
    } else {
        AppProtocolIr::Http1
    };
    let service_name = name.map(str::to_ascii_lowercase);
    let service_name = service_name.as_deref();
    let name = match service_name {
        Some("http" | "https") => service_name,
        _ => name,
    };
    match name {
        None | Some("" | "http") => Ok(own),
        Some("kubernetes.io/h2c" | "grpc") => Ok(AppProtocolIr::H2c),
        Some(n @ ("https" | "kubernetes.io/wss")) if !tls => Err(format!(
            "{n} needs a BackendTLSPolicy for the Service, which has none"
        )),
        Some("https") => Ok(own),
        Some("kubernetes.io/ws" | "kubernetes.io/wss") if !grpc => Ok(AppProtocolIr::WebSocket),
        Some(other) if grpc => Err(format!("{other} is not supported for a GRPCRoute")),
        Some(other) => Err(format!("{other} is not supported")),
    }
}

impl<'a> HttpRoutePlan<'a> {
    /// The snapshot objects the route needs besides the topology.
    /// About what the rules take in the snapshot.
    pub(crate) fn bytes(&self) -> usize {
        let one = |r: &RulePlan<'_>| serde_json::to_vec(&r.ir).map_or(usize::MAX, |v| v.len());
        self.rules
            .iter()
            .fold(0, |sum: usize, r| sum.saturating_add(one(r)))
    }

    pub(crate) fn objects(&self) -> usize {
        let targets: BTreeSet<(&NsName, i64, bool)> = self
            .targets()
            .map(|t| (&t.service.key, t.port, t.direct))
            .collect();
        let cas: BTreeSet<&NsName> = self
            .targets()
            .filter_map(|t| t.tls.as_ref().map(|t| &t.policy))
            .collect();
        let logins: BTreeSet<usize> = self
            .rules
            .iter()
            .filter_map(|r| r.policy.login.as_ref().map(|l| Arc::as_ptr(l).addr()))
            .collect();
        targets.len() + cas.len() + logins.len()
    }

    /// Different Service ports the route names.
    pub(crate) fn service_ports(&self) -> usize {
        self.targets()
            .map(|t| (&t.service.key, t.port))
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn targets(&self) -> impl Iterator<Item = &Target<'a>> {
        self.rules.iter().flat_map(|r| {
            let backends = r.backends.iter().filter_map(|(_, t)| t.as_ref());
            let mirrors = r.mirrors.iter().map(|(t, _, _)| t);
            backends.chain(mirrors).chain(&r.external)
        })
    }

    pub(crate) fn rule_count(&self) -> u32 {
        u32::try_from(self.rules.len()).unwrap_or(u32::MAX)
    }

    /// What the refused rules mean for the route: `Accepted=False` when no rule is left,
    /// otherwise `PartiallyInvalid=True`.
    pub(crate) fn verdict(&self, generation: i64) -> Option<Condition> {
        if self.refused.is_empty() {
            return None;
        }
        let shown = self
            .refused
            .iter()
            .map(|(i, why)| format!("Dropped Rule {i}: {why}"))
            .collect::<Vec<_>>()
            .join("; ");
        let message = format!("{shown}; requests that match it get a 500");
        Some(if self.refused.len() < self.rules.len() {
            Condition::new(
                types::PARTIALLY_INVALID,
                true,
                reasons::UNSUPPORTED_VALUE,
                message,
                generation,
            )
        } else {
            let reason = if self.incompatible {
                reasons::INCOMPATIBLE_FILTERS
            } else {
                reasons::UNSUPPORTED_VALUE
            };
            Condition::new(types::ACCEPTED, false, reason, message, generation)
        })
    }

    /// The rules for the snapshot; adds what they refer to.
    pub(crate) fn build(
        &self,
        objects: &mut Objects,
        shared: &mut SharedDigests,
        egress: &mut Vec<EgressTarget>,
        fetch_ports: &mut BTreeSet<u16>,
        problems: &mut Vec<String>,
    ) -> Vec<HttpRuleIr> {
        let mut out = Vec::with_capacity(self.rules.len());
        for r in &self.rules {
            let mut ir = r.ir.clone();
            if !r.backends.is_empty() {
                let backends = r
                    .backends
                    .iter()
                    .map(|(weight, target)| HttpBackendIr {
                        weight: *weight,
                        target: target.as_ref().map_or(HttpTargetIr::Invalid, |t| {
                            t.build(objects, shared, egress).unwrap_or_else(|e| {
                                problems.push(e);
                                HttpTargetIr::Invalid
                            })
                        }),
                    })
                    .collect();
                ir.action = HttpActionIr::Forward { backends };
            }
            fetch_ports.extend(&r.policy.fetch_ports);
            if let Some(login) = &r.policy.login {
                let added = shared.get(login, |l| match l {
                    LoginSecret::Oidc(o) => objects.add(ObjectKind::GwOidcCredentials, o),
                    LoginSecret::Basic(b) => objects.add(ObjectKind::GwBasicUsers, b),
                });
                match (added, ir.features.as_mut().map(|f| &mut f.authentication)) {
                    (Ok(digest), Some(Some(AuthenticationIr::Oidc(oidc)))) => {
                        oidc.credentials = digest;
                    }
                    (Ok(digest), Some(Some(AuthenticationIr::Basic(basic)))) => {
                        basic.users = digest;
                    }
                    (Err(e), _) => problems.push(e.to_string()),
                    _ => problems.push("a login without its settings".into()),
                }
            }
            if let Some(service) = &r.external
                && let Some(AuthenticationIr::External(e)) =
                    ir.features.as_mut().and_then(|f| f.authentication.as_mut())
            {
                match service.build(objects, shared, egress) {
                    Ok(target) => e.target = target,
                    Err(e) => problems.push(e),
                }
            }
            for (target, numerator, denominator) in &r.mirrors {
                match target.build(objects, shared, egress) {
                    Ok(target) => ir.features.get_or_insert_default().mirrors.push(MirrorIr {
                        target,
                        numerator: *numerator,
                        denominator: *denominator,
                    }),
                    Err(e) => problems.push(e),
                }
            }
            out.push(ir);
        }
        out
    }
}

impl Target<'_> {
    fn build(
        &self,
        objects: &mut Objects,
        shared: &mut SharedDigests,
        egress: &mut Vec<EgressTarget>,
    ) -> Result<HttpTargetIr, String> {
        let port = u16::try_from(self.port).map_err(|e| e.to_string())?;
        if !egress
            .iter()
            .any(|e| e.port == self.port && e.service.key == self.service.key)
        {
            egress.push(EgressTarget {
                service: self.service.clone(),
                port: self.port,
            });
        }
        let endpoints = EndpointsIr {
            service: NsNameIr {
                namespace: self.service.key.namespace.clone(),
                name: self.service.key.name.clone(),
            },
            port,
            addresses: self.addresses.clone(),
        };
        let tls = match &self.tls {
            Some(t) => Some(
                t.ir(shared
                    .get(&t.ca, |ca| objects.add(ObjectKind::GwClientCa, ca))
                    .map_err(|e| e.to_string())?),
            ),
            None => None,
        };
        Ok(HttpTargetIr::Service {
            endpoints: objects
                .add(ObjectKind::GwEndpoints, &endpoints)
                .map_err(|e| e.to_string())?,
            protocol: self.protocol,
            tls,
        })
    }
}

/// TLS to a backend, from a usable `BackendTLSPolicy`.
#[derive(Debug)]
pub(crate) struct BackendTls {
    pub(crate) policy: NsName,
    pub(crate) ca: Arc<ClientCaIr>,
    hostname: String,
    sans: Vec<SanIr>,
}

impl BackendTls {
    /// The IR, with the digest of `ca`.
    pub(crate) fn ir(&self, ca: fastwaf_core::Digest) -> BackendTlsIr {
        BackendTlsIr {
            ca,
            hostname: self.hostname.clone(),
            sans: self.sans.clone(),
        }
    }
}

/// Whether the proxies of `gw` make connections of their own to the backends of `route`: not
/// for UDP, and not where every listener of the route passes TLS through.
pub(crate) fn connects_itself(gw: &GatewayView, route: &RouteView) -> bool {
    let protocol = match route.kind {
        RouteKindIr::Http | RouteKindIr::Grpc => return true,
        RouteKindIr::Udp => return false,
        RouteKindIr::Tcp => "TCP",
        RouteKindIr::Tls => "TLS",
    };
    let refs = route.parent_refs.iter();
    refs.filter(|p| p.is_gateway(&gw.meta.key)).any(|p| {
        gw.listeners.iter().any(|l| {
            l.protocol == protocol
                && l.tls.as_ref().is_none_or(|t| t.mode != "Passthrough")
                && p.section_name.as_ref().is_none_or(|s| *s == l.name)
                && p.port.is_none_or(|port| port == l.port)
        })
    })
}

/// One policy as this Gateway sees it.
struct PolicyEval {
    tls: Result<Arc<BackendTls>, Problem>,
    conditions: Vec<Condition>,
}

type PolicyTarget = (NsName, Option<String>);

/// The `BackendTLSPolicy` objects by target, oldest first, and what became of those that the
/// routes of one Gateway use.
pub(crate) struct BackendTlsPlans<'a> {
    by_target: BTreeMap<PolicyTarget, Vec<&'a BackendTlsPolicyView>>,
    /// CA ConfigMaps over the Gateway's limit; they are not read.
    over: BTreeSet<NsName>,
    pub(crate) room: usize,
    /// Bytes of CA certificates by the namespace of the policy.
    used: BTreeMap<String, usize>,
    evals: BTreeMap<NsName, PolicyEval>,
    /// Policies that lost a target to an older one, with that one.
    conflicts: BTreeMap<NsName, (i64, NsName)>,
    /// CA ConfigMaps in use that were never read, and why.
    pub(crate) unread: BTreeSet<String>,
}

fn index(world: &GwWorld) -> BTreeMap<PolicyTarget, Vec<&BackendTlsPolicyView>> {
    let mut out: BTreeMap<PolicyTarget, Vec<&BackendTlsPolicyView>> = BTreeMap::new();
    for p in &world.backend_tls {
        for t in &p.target_refs {
            if t.group.is_empty() && t.kind == "Service" {
                let service = NsName::new(p.meta.key.namespace.clone(), t.name.clone());
                out.entry((service, t.section_name.clone()))
                    .or_default()
                    .push(p);
            }
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    }
    out
}

/// The target that decides for a Service port: the port by name, then the whole Service.
fn deciding<'m, 'a>(
    by_target: &'m BTreeMap<PolicyTarget, Vec<&'a BackendTlsPolicyView>>,
    service: &NsName,
    port: Option<&str>,
) -> Option<&'m [&'a BackendTlsPolicyView]> {
    port.and_then(|p| by_target.get(&(service.clone(), Some(p.to_owned()))))
        .or_else(|| by_target.get(&(service.clone(), None)))
        .map(Vec::as_slice)
}

fn readable(world: &GwWorld, p: &BackendTlsPolicyView) -> impl Iterator<Item = NsName> {
    let listed = world.gateway_namespaces.contains(&p.meta.key.namespace);
    p.ca_refs
        .iter()
        .filter(move |r| {
            listed && r.group.is_empty() && r.kind == "ConfigMap" && is_object_name(&r.name)
        })
        .map(|r| NsName::new(r.namespace.clone(), r.name.clone()))
}

/// The CA ConfigMaps behind the routes that name `gw`, those of older routes first: up to
/// [`MAX_GATEWAY_REFS`] to read, and the others.
pub(crate) fn backend_cas(world: &GwWorld, gw: &GatewayView) -> (Vec<NsName>, BTreeSet<NsName>) {
    let mut read: Vec<NsName> = Vec::new();
    let mut over = BTreeSet::new();
    if world.backend_tls.is_empty() {
        return (read, over);
    }
    let by_target = index(world);
    let mut routes: Vec<&RouteView> = world
        .routes
        .iter()
        .filter(|r| r.parent_refs.iter().any(|p| p.is_gateway(&gw.meta.key)))
        .filter(|r| connects_itself(gw, r))
        .filter(|r| {
            gw.listeners
                .iter()
                .any(|l| namespace_allowed(world, gw, l, &r.meta.key.namespace))
        })
        .collect();
    routes.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    let mut seen = BTreeSet::new();
    for r in routes {
        for b in &r.backends {
            let Ok(service) = resolve_backend(world, r.kind, &r.meta.key.namespace, b) else {
                continue;
            };
            let port = service
                .ports
                .iter()
                .find(|p| Some(p.port) == b.port && p.protocol == "TCP");
            let name = port.and_then(|p| p.name.as_deref());
            let Some(policy) =
                deciding(&by_target, &service.key, name).and_then(|list| list.first())
            else {
                continue;
            };
            for key in readable(world, policy) {
                if !seen.insert(key.clone()) {
                    continue;
                }
                if read.len() < MAX_GATEWAY_REFS {
                    read.push(key);
                } else {
                    over.insert(key);
                }
            }
        }
    }
    (read, over)
}

impl<'a> BackendTlsPlans<'a> {
    pub(crate) fn new(world: &'a GwWorld, gw: &GatewayView) -> BackendTlsPlans<'a> {
        BackendTlsPlans {
            by_target: index(world),
            over: backend_cas(world, gw).1,
            room: MAX_GATEWAY_CA_BYTES,
            used: BTreeMap::new(),
            evals: BTreeMap::new(),
            conflicts: BTreeMap::new(),
            unread: BTreeSet::new(),
        }
    }

    /// The TLS settings of a Service port; `None` without a policy, an error when its policy
    /// cannot be used.
    pub(crate) fn get(
        &mut self,
        world: &GwWorld,
        service: &NsName,
        port: Option<&str>,
    ) -> Option<Result<Arc<BackendTls>, Problem>> {
        let list = deciding(&self.by_target, service, port)?;
        let (policy, losers) = list.split_first()?;
        let policy: &'a BackendTlsPolicyView = policy;
        for l in losers {
            self.conflicts.insert(
                l.meta.key.clone(),
                (l.meta.generation, policy.meta.key.clone()),
            );
        }
        let key = &policy.meta.key;
        if !self.evals.contains_key(key) {
            let eval = self.eval(world, policy);
            self.evals.insert(key.clone(), eval);
        }
        self.evals.get(key).map(|e| e.tls.clone())
    }

    fn eval(&mut self, world: &GwWorld, p: &BackendTlsPolicyView) -> PolicyEval {
        let g = p.meta.generation;
        let key = &p.meta.key;
        let mut invalid: Vec<String> = Vec::new();
        if let Some(w) = &p.well_known {
            invalid.push(format!(
                "wellKnownCACertificates {w} is not supported; use caCertificateRefs"
            ));
        }
        if !p.options.is_empty() {
            invalid.push(format!(
                "options {} are not supported",
                p.options.join(", ")
            ));
        }
        let host = precise_host(&p.hostname);
        if host.is_none() {
            invalid.push(format!("hostname {:?} is not valid", p.hostname));
        }
        let mut sans = Vec::new();
        for (type_, value) in &p.sans {
            let bare = value.strip_prefix("*.").unwrap_or(value);
            match type_.as_str() {
                "Hostname" if precise_host(bare).is_some() => sans.push(SanIr::Dns {
                    value: value.trim_end_matches('.').to_ascii_lowercase(),
                }),
                "URI" if value.contains(':') && is_header_value(value) => sans.push(SanIr::Uri {
                    value: value.clone(),
                }),
                _ => invalid.push(format!("subjectAltName {type_} {value:?} is not valid")),
            }
        }
        let mut problems: Vec<Problem> = Vec::new();
        let mut certs: Vec<CertificateDer<'_>> = Vec::new();
        let mut waiting = false;
        let readable = world.gateway_namespaces.contains(&key.namespace);
        for r in &p.ca_refs {
            let shown = format!("{}/{}", r.namespace, r.name);
            let cm = NsName::new(r.namespace.clone(), r.name.clone());
            let bad = reasons::INVALID_CA_CERTIFICATE_REF;
            if !(r.group.is_empty() && r.kind == "ConfigMap") {
                problems.push((
                    reasons::INVALID_KIND,
                    format!(
                        "{shown}: only core ConfigMaps are supported as CA, not {}/{}",
                        r.group, r.kind
                    ),
                ));
            } else if !readable {
                problems.push((bad, format!("{shown}: namespace {} is not in gateway.namespaces, so the controller cannot read its ConfigMaps", r.namespace)));
            } else if !is_object_name(&r.name) {
                problems.push((bad, format!("{shown}: not a valid object name")));
            } else if self.over.contains(&cm) {
                problems.push((
                    bad,
                    format!("{shown}: the backends of the Gateway use more than {MAX_GATEWAY_REFS} distinct CA ConfigMaps; this one is not read"),
                ));
            } else if let Some(why) = world.unread_ca_config_maps.get(&cm) {
                waiting = true;
                self.unread.insert(format!("{shown}: ConfigMap {why}"));
                problems.push((bad, format!("{shown}: ConfigMap {why}")));
            } else {
                match world.ca_config_maps.get(&cm).map(|l| &l.data) {
                    None => problems.push((bad, format!("{shown}: ConfigMap not found"))),
                    Some(Err(e)) => problems.push((bad, format!("{shown}: {e}"))),
                    Some(Ok(list)) => {
                        for c in list.iter() {
                            if !certs.iter().any(|o| o == c) {
                                certs.push(CertificateDer::from_slice(c.as_ref()));
                            }
                        }
                    }
                }
            }
        }
        if p.ca_refs.is_empty() && p.well_known.is_none() {
            problems.push((
                reasons::INVALID_CA_CERTIFICATE_REF,
                "a caCertificateRef is required".into(),
            ));
        }
        let size: usize = certs.iter().map(|c| c.len()).sum();
        // A namespace gets no more than what is still free for the others.
        let used = self.used.get(&key.namespace).copied().unwrap_or(0);
        if used + size > self.room {
            problems.push((
                reasons::INVALID_CA_CERTIFICATE_REF,
                format!("the CA certificates of the Gateway's backends are larger than {MAX_GATEWAY_CA_BYTES} bytes together, or those of namespace {} take more than its share", key.namespace),
            ));
            certs.clear();
        }
        let resolved = match problems.first() {
            None => Condition::new(
                types::RESOLVED_REFS,
                true,
                reasons::RESOLVED_REFS,
                "all references resolved",
                g,
            ),
            Some((reason, _)) => Condition::new(
                types::RESOLVED_REFS,
                false,
                reason,
                problems
                    .iter()
                    .map(|(_, m)| m.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
                g,
            ),
        };
        let refused = if !invalid.is_empty() {
            Some((reasons::INVALID, invalid.join("; ")))
        } else if certs.is_empty() {
            let reason = if waiting {
                reasons::PENDING
            } else {
                reasons::NO_VALID_CA_CERTIFICATE
            };
            Some((reason, resolved.message.clone()))
        } else {
            None
        };
        let accepted = match &refused {
            Some((reason, why)) => Condition::new(
                types::ACCEPTED,
                false,
                reason,
                format!("{why}; nothing is sent to the Service, and HTTP requests get a 500"),
                g,
            ),
            None => Condition::new(
                types::ACCEPTED,
                true,
                reasons::ACCEPTED,
                "the Service is reached over TLS",
                g,
            ),
        };
        let tls = match (refused, host) {
            (None, Some(hostname)) => {
                self.room -= size;
                *self.used.entry(key.namespace.clone()).or_default() += size;
                Ok(Arc::new(BackendTls {
                    policy: key.clone(),
                    ca: Arc::new(ClientCaIr {
                        source: NsNameIr {
                            namespace: key.namespace.clone(),
                            name: p
                                .ca_refs
                                .first()
                                .map(|r| r.name.clone())
                                .unwrap_or_default(),
                        },
                        bundle_pem: crate::certs::bundle_pem(&certs),
                    }),
                    hostname,
                    sans,
                }))
            }
            (refused, _) => {
                let why = refused.map(|(_, why)| why).unwrap_or_default();
                Err((
                    problems
                        .first()
                        .map_or(reasons::INVALID_CA_CERTIFICATE_REF, |(r, _)| *r),
                    format!("BackendTLSPolicy {key} cannot be used: {why}"),
                ))
            }
        };
        PolicyEval {
            tls,
            conditions: vec![accepted, resolved],
        }
    }

    /// The conditions of every policy that a route of the Gateway uses or would use.
    pub(crate) fn statuses(self) -> Vec<(NsName, Vec<Condition>)> {
        let mut out: BTreeMap<NsName, Vec<Condition>> = self
            .conflicts
            .into_iter()
            .map(|(key, (g, winner))| {
                let c = Condition::new(
                    types::ACCEPTED,
                    false,
                    reasons::CONFLICTED,
                    format!("the older BackendTLSPolicy {winner} already applies to the Service"),
                    g,
                );
                (key, vec![c])
            })
            .collect();
        for (key, e) in self.evals {
            out.insert(key, e.conditions);
        }
        out.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_follow_gep_2257() {
        for (s, want) in [
            ("10s", Some(10_000)),
            ("1h2m3s4ms", Some(3_723_004)),
            ("0s", Some(0)),
            ("500ms", Some(500)),
            ("", None),
            ("10", None),
            ("1.5s", None),
            ("-1s", None),
            ("123456s", None),
            ("1s1s1s1s1s", None),
            ("s", None),
        ] {
            assert_eq!(duration_ms(s), want, "{s}");
        }
    }

    #[test]
    fn backend_protocols() {
        use AppProtocolIr::{H2c, Http1, WebSocket};
        let http = |n, tls| app_protocol(RouteKindIr::Http, n, tls).ok();
        let grpc = |n, tls| app_protocol(RouteKindIr::Grpc, n, tls).ok();
        assert_eq!(
            (http(None, false), grpc(None, false)),
            (Some(Http1), Some(H2c))
        );
        assert_eq!(http(Some("kubernetes.io/h2c"), false), Some(H2c));
        assert_eq!(http(Some("kubernetes.io/ws"), false), Some(WebSocket));
        assert_eq!(
            http(Some("kubernetes.io/wss"), false),
            None,
            "never cleartext"
        );
        assert_eq!(http(Some("https"), false), None, "never cleartext");
        assert_eq!(http(Some("https"), true), Some(Http1));
        assert_eq!(http(Some("HTTPS"), false), None, "never cleartext");
        assert_eq!(http(Some("HTTPS"), true), Some(Http1));
        assert_eq!(http(Some("HTTP"), false), Some(Http1));
        assert_eq!(grpc(Some("kubernetes.io/ws"), false), None);
        assert_eq!(http(Some("mqtt"), false), None);
    }
    #[test]
    fn retry_attempts_are_capped() {
        let read = |attempts: Value| {
            let mut faults = Faults::default();
            let n = retries(
                &serde_json::json!({"retry": {"attempts": attempts}}),
                &mut faults,
            );
            (n, faults.messages.is_empty())
        };
        assert_eq!(read(2.into()), (Some(2), true));
        assert_eq!(read(100.into()), (Some(MAX_CONNECT_RETRIES), true));
        assert_eq!(read(u64::MAX.into()), (Some(MAX_CONNECT_RETRIES), true));
        assert_eq!(read((-1).into()), (None, false));
    }
}
