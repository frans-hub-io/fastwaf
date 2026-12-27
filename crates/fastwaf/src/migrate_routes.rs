//! `fastwaf migrate ingress-nginx --route-policies`: authentication and session affinity of
//! Ingress annotations as `FastWafRoutePolicy` objects for FastWAF's own gateway. What a policy
//! cannot express is reported, and authentication that is lost says so.

use serde_json::{Map, Value, json};

use crate::migrate::{
    ReportItem, ReportKind, TranslateOptions, annotation, class_of, cm_value, host_route_name,
    hosts, route_names,
};

/// Annotations this module reads or reports; one of them makes an Ingress interesting.
const ANNOTATIONS: [&str; 5] = [
    "auth-url",
    "auth-type",
    "auth-tls-secret",
    "affinity",
    "upstream-hash-by",
];
/// Annotations of external authentication without a counterpart.
const EXTERNAL_ONLY_NGINX: [&str; 6] = [
    "auth-always-set-cookie",
    "auth-cache-duration",
    "auth-cache-key",
    "auth-proxy-set-headers",
    "auth-request-redirect",
    "auth-snippet",
];
const MAX_TARGETS: usize = 16;
const MAX_COOKIE_SECONDS: u32 = fastwaf_gw_model::http::MAX_AFFINITY_SECONDS;
const UNPROTECTED: &str = "the route is served without this authentication until you add it";

/// Namespace, name and port.
type Service = (String, String, u16);

struct Report<'a> {
    source: String,
    items: &'a mut Vec<ReportItem>,
}

impl Report<'_> {
    fn add(&mut self, kind: ReportKind, item: String, reason: impl Into<String>) {
        self.items.push(ReportItem {
            kind,
            source: self.source.clone(),
            line: None,
            item,
            reason: reason.into(),
        });
    }

    fn not(&mut self, name: &str, value: &str, reason: impl Into<String>) {
        self.add(
            ReportKind::NotTranslated,
            format!("{name}: {value}"),
            reason,
        );
    }

    fn note(&mut self, name: &str, value: &str, reason: impl Into<String>) {
        self.add(ReportKind::Note, format!("{name}: {value}"), reason);
    }
}

/// An object name that is safe in a shell command and in a policy.
fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

/// `scheme`, `host` with its port, and the rest from the first slash.
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    (matches!(scheme, "http" | "https") && !host.is_empty()).then_some((scheme, host, path))
}

/// The host is the one of the request.
fn same_host(host: &str) -> bool {
    matches!(host, "$host" | "$http_host" | "$best_http_host")
}

/// Namespace, name and port of the Service in a cluster DNS name.
fn service(scheme: &str, host: &str) -> Option<Service> {
    let (dns, port) = match host.split_once(':') {
        Some((dns, port)) => (dns, port.parse().ok().filter(|p| *p != 0)?),
        None => (host, if scheme == "https" { 443 } else { 80 }),
    };
    let mut labels = dns.trim_end_matches('.').split('.');
    let (name, ns) = (labels.next()?, labels.next()?);
    let cluster = labels.next() == Some("svc");
    (cluster && is_name(name) && is_name(ns)).then(|| (ns.to_owned(), name.to_owned(), port))
}

/// The Service that an Ingress in the input serves `path` with, on one of `hosts`.
fn served_by(ingresses: &[Value], hosts: &[String], path: &str) -> Option<Service> {
    let path = path.split('?').next().unwrap_or(path);
    let mut best: Option<(usize, Option<Service>)> = None;
    for ing in ingresses {
        let rules = ing.pointer("/spec/rules").and_then(Value::as_array);
        for rule in rules.into_iter().flatten() {
            let host = rule.get("host").and_then(Value::as_str).unwrap_or("");
            if !hosts.iter().any(|h| h == host) {
                continue;
            }
            let paths = rule.pointer("/http/paths").and_then(Value::as_array);
            for p in paths.into_iter().flatten() {
                let prefix = p.get("path").and_then(Value::as_str).unwrap_or("/");
                let prefix = prefix.trim_end_matches('/');
                let under = path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
                if !under || best.as_ref().is_some_and(|(len, _)| *len >= prefix.len()) {
                    continue;
                }
                let plain = annotation(ing, "backend-protocol")
                    .is_none_or(|p| p.eq_ignore_ascii_case("HTTP"));
                let ns = ing.pointer("/metadata/namespace").and_then(Value::as_str);
                let name = p.pointer("/backend/service/name").and_then(Value::as_str);
                let port = p
                    .pointer("/backend/service/port/number")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok());
                let found = name.zip(port).filter(|(n, _)| plain && is_name(n));
                best = Some((
                    prefix.len(),
                    found.map(|(n, p)| (ns.unwrap_or("default").to_owned(), n.to_owned(), p)),
                ));
            }
        }
    }
    best?.1
}

/// `auth-signin` as `signInUrl`: a path when the host is the one of the request, without the
/// parameter that the gateway adds itself.
fn sign_in(value: &str, parameter: &str) -> Option<String> {
    let mut url = value.to_owned();
    if let Some((_, host, path)) = split_url(value)
        && same_host(host)
    {
        url = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
    }
    if let Some((base, query)) = url.split_once('?') {
        let own = |p: &&str| p.split('=').next() != Some(parameter);
        let kept: Vec<&str> = query
            .split('&')
            .filter(own)
            .filter(|p| !p.is_empty())
            .collect();
        url = if kept.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
    }
    let absolute = split_url(&url).is_some();
    let path = url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\");
    let clean = !url.contains(['$', '#']) && !url.contains(char::is_whitespace);
    ((absolute || path) && clean && url.len() <= 1024).then_some(url)
}

fn external(ing: &Value, all: &[Value], ns: &str, out: &mut Report<'_>) -> Option<Value> {
    let url = annotation(ing, "auth-url")?.trim();
    let lost = |out: &mut Report<'_>, why: &str| {
        out.not("auth-url", url, format!("{why}; {UNPROTECTED}"));
        None
    };
    let Some((scheme, host, path)) = split_url(url) else {
        return lost(out, "not an http or https URL");
    };
    if path.contains(['$', '#']) || path.contains(char::is_whitespace) {
        return lost(out, "the path has nginx variables");
    }
    if !annotation(ing, "auth-method").is_none_or(|m| m.eq_ignore_ascii_case("GET")) {
        return lost(out, "the service is asked with auth-method, not GET");
    }
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let found = if same_host(host) {
        served_by(all, &hosts(ing), &path)
    } else {
        service(scheme, host)
    };
    let Some((service_ns, name, port)) = found else {
        return lost(
            out,
            "names no Service of the cluster; set authentication.external.backendRef to one",
        );
    };
    let mut backend = json!({"name": name, "port": port});
    if service_ns != ns {
        backend["namespace"] = json!(service_ns);
        out.note("auth-url", url, format!("Service {name} is in namespace {service_ns}, which needs a ReferenceGrant from HTTPRoute in {ns}"));
    }
    if scheme == "https" && !same_host(host) {
        out.note(
            "auth-url",
            url,
            format!("Service {name} needs a BackendTLSPolicy to be asked over TLS"),
        );
    }
    out.note("auth-url", url, "the service gets Authorization, Cookie and a few other request headers; add those it also reads to requestHeaders");
    let mut e = json!({"backendRef": backend});
    if path != "/" {
        e["path"] = json!(path);
    }
    if let Some(list) = annotation(ing, "auth-response-headers") {
        let names: Vec<&str> = list
            .split(',')
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .collect();
        if !names.is_empty() {
            e["responseHeaders"] = json!(names);
        }
    }
    if let Some(to) = annotation(ing, "auth-signin") {
        let parameter = annotation(ing, "auth-signin-redirect-param").unwrap_or("rd");
        match sign_in(to.trim(), parameter) {
            Some(to) => {
                if to.starts_with('/') {
                    out.note("auth-signin", &to, "this path must be on an HTTPRoute without this policy, or browsers are sent there forever");
                }
                e["signInUrl"] = json!(to);
                if parameter != "rd" {
                    e["returnParameter"] = json!(parameter);
                }
            }
            None => out.not(
                "auth-signin",
                to,
                "has nginx variables; browsers without a session get the 401 instead",
            ),
        }
    }
    for name in EXTERNAL_ONLY_NGINX {
        if let Some(v) = annotation(ing, name) {
            out.not(name, v, "external authentication has no such setting");
        }
    }
    Some(json!({"external": e}))
}

fn basic(ing: &Value, ns: &str, out: &mut Report<'_>) -> Option<Value> {
    let kind = annotation(ing, "auth-type")?.trim();
    if kind != "basic" {
        let why = format!("only basic is supported; {UNPROTECTED}");
        out.not("auth-type", kind, why);
        return None;
    }
    let secret = annotation(ing, "auth-secret").unwrap_or("").trim();
    let (from, name) = secret.split_once('/').unwrap_or((ns, secret));
    if !is_name(from) || !is_name(name) || !is_name(ns) || name.len() > 247 {
        out.not(
            "auth-secret",
            secret,
            format!("names no Secret; {UNPROTECTED}"),
        );
        return None;
    }
    let to = format!("{name}-basic");
    let create = format!(
        "kubectl -n {ns} create secret generic {to} --type={} --from-file=auth=",
        fastwaf_gw_controller::certs::BASIC_SECRET_TYPE
    );
    if annotation(ing, "auth-secret-type") == Some("auth-map") {
        out.note(
            "auth-secret",
            secret,
            format!(
                "write a line user:hash for each key of the Secret to a file and run: {create}FILE"
            ),
        );
    } else {
        out.note("auth-secret", secret, format!("the policy needs a Secret of another type, run: kubectl -n {from} get secret {name} -o jsonpath='{{.data.auth}}' | base64 -d | {create}/dev/stdin"));
    }
    out.note(
        "auth-type",
        "basic",
        "the backend does not get the password; nginx passes it on, set forwardCredentials if the backend needs it",
    );
    let mut b = json!({"secretRef": {"name": to}});
    if let Some(realm) = annotation(ing, "auth-realm") {
        if realm.len() <= 256 && !realm.contains(|c: char| c.is_control() || c == '"' || c == '\\')
        {
            b["realm"] = json!(realm);
        } else {
            out.not("auth-realm", realm, "has characters a realm cannot have");
        }
    }
    Some(json!({"basic": b}))
}

fn affinity(ing: &Value, out: &mut Report<'_>) -> Option<Value> {
    if let Some(by) = annotation(ing, "upstream-hash-by") {
        out.not(
            "upstream-hash-by",
            by,
            "requests are not spread by a hash; sessionAffinity keeps a client on one endpoint",
        );
    }
    let kind = annotation(ing, "affinity")?.trim();
    if kind != "cookie" {
        out.not("affinity", kind, "only cookie is supported");
        return None;
    }
    let mut a = Map::new();
    if let Some(name) = annotation(ing, "session-cookie-name") {
        if fastwaf_gw_model::http::is_token(name) && name.len() <= 64 {
            a.insert("cookieName".into(), json!(name));
        } else {
            out.not("session-cookie-name", name, "not the name of a cookie");
        }
    }
    let age = ["session-cookie-max-age", "session-cookie-expires"]
        .into_iter()
        .find_map(|n| annotation(ing, n).map(|v| (n, v)));
    if let Some((name, value)) = age {
        match value.trim().parse::<u32>() {
            Ok(n) if (1..=MAX_COOKIE_SECONDS).contains(&n) => {
                a.insert("maxAgeSeconds".into(), json!(n));
            }
            _ => out.not(
                name,
                value,
                format!("must be 1 to {MAX_COOKIE_SECONDS} seconds"),
            ),
        }
    }
    if let Some(s) = annotation(ing, "session-cookie-samesite") {
        let known = ["Lax", "Strict", "None"];
        match known.into_iter().find(|k| k.eq_ignore_ascii_case(s.trim())) {
            Some("Lax") => {}
            Some(k) => {
                a.insert("sameSite".into(), json!(k));
            }
            None => out.not("session-cookie-samesite", s, "not Lax, Strict or None"),
        }
    }
    if let Some(p) = annotation(ing, "session-cookie-path").filter(|p| *p != "/") {
        out.not(
            "session-cookie-path",
            p,
            "the cookie is for the whole host; give the cookies of rules different names",
        );
    }
    if let Some(d) = annotation(ing, "session-cookie-domain") {
        out.not(
            "session-cookie-domain",
            d,
            "the cookie is for the host of the request only",
        );
    }
    Some(Value::Object(a))
}

/// The `FastWafRoutePolicy` objects of the Ingresses. With `write` unset only reports which
/// Ingresses have such settings.
pub fn translate_routes(
    ingresses: &[Value],
    config_map: Option<&Value>,
    opts: &TranslateOptions,
    write: bool,
    report: &mut Vec<ReportItem>,
) -> Vec<Value> {
    let mut policies = Vec::new();
    if let Some(url) = cm_value(config_map, "global-auth-url") {
        let mut out = Report {
            source: "ConfigMap of the controller".into(),
            items: report,
        };
        out.not("global-auth-url", url, "applies to every Ingress; give each HTTPRoute a FastWafRoutePolicy with authentication.external");
    }
    for ing in ingresses {
        let wanted = opts.ingress_class.as_deref();
        if wanted.is_some() && class_of(ing) != wanted {
            continue;
        }
        let text = |p: &str| ing.pointer(p).and_then(Value::as_str);
        let ns = text("/metadata/namespace").unwrap_or("default");
        let name = text("/metadata/name").unwrap_or("");
        let mut out = Report {
            source: format!("Ingress {ns}/{name}"),
            items: report,
        };
        let set = ANNOTATIONS
            .iter()
            .filter_map(|a| annotation(ing, a).map(|v| (*a, v)));
        let set: Vec<(&str, &str)> = set.collect();
        if !write {
            for (a, v) in set {
                out.not(
                    a,
                    v,
                    "for FastWAF's own gateway --route-policies writes FastWafRoutePolicy objects; other gateways have their own policies",
                );
            }
            continue;
        }
        if let Some(s) = annotation(ing, "auth-tls-secret") {
            out.not(
                "auth-tls-secret",
                s,
                "client certificates are a setting of the Gateway's listener, not of a route",
            );
        }
        let stay = affinity(ing, &mut out);
        let auth = if annotation(ing, "auth-url").is_some() {
            if let Some(kind) = annotation(ing, "auth-type") {
                out.not("auth-type", kind, "a rule has one authentication; the policy has auth-url, and the password is not asked for");
            }
            external(ing, ingresses, ns, &mut out)
        } else {
            basic(ing, ns, &mut out)
        };
        if stay.is_none() && auth.is_none() {
            continue;
        }
        let mut spec = Map::new();
        if let Some(a) = auth {
            spec.insert("authentication".into(), a);
        }
        if let Some(a) = stay {
            spec.insert("sessionAffinity".into(), a);
        }
        let routes = route_names(ing, name, opts.route_naming);
        for (i, routes) in routes.chunks(MAX_TARGETS).enumerate() {
            let mut spec = spec.clone();
            let refs = routes.iter().map(
                |r| json!({"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": r}),
            );
            spec.insert("targetRefs".into(), refs.collect());
            let name = if i == 0 {
                fastwaf_glue::names::truncate_name(name)
            } else {
                host_route_name(name, &(i + 1).to_string())
            };
            policies.push(json!({
                "apiVersion": "fastwaf.franshub.io/v1alpha1",
                "kind": "FastWafRoutePolicy",
                "metadata": {
                    "name": name,
                    "namespace": ns,
                    "annotations": {
                        "fastwaf.franshub.io/migrated-from": format!("ingress-nginx {}", out.source)
                    }
                },
                "spec": spec
            }));
        }
    }
    policies
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::ANNOTATION_PREFIX;

    fn ingress(name: &str, annotations: &[(&str, &str)], backend: Option<(&str, &str)>) -> Value {
        let a: Map<String, Value> = annotations
            .iter()
            .map(|(k, v)| (format!("{ANNOTATION_PREFIX}{k}"), json!(v)))
            .collect();
        let (path, service) = backend.unwrap_or(("/", "shop"));
        json!({
            "metadata": {"name": name, "namespace": "shop", "annotations": a},
            "spec": {"rules": [{"host": "shop.example.com", "http": {"paths": [
                {"path": path, "backend": {"service": {"name": service, "port": {"number": 4180}}}}
            ]}}]}
        })
    }

    fn run(ingresses: &[Value]) -> (Vec<Value>, String) {
        let mut report = Vec::new();
        let opts = TranslateOptions::default();
        let p = translate_routes(ingresses, None, &opts, true, &mut report);
        (p, crate::migrate::report_text(&report))
    }

    #[test]
    fn external_authentication_finds_its_service() {
        let own = [
            ("auth-url", "https://$host/oauth2/auth"),
            (
                "auth-signin",
                "https://$host/oauth2/start?rd=$escaped_request_uri&x=1",
            ),
            ("auth-response-headers", "X-User, X-Email"),
            ("auth-snippet", "x"),
        ];
        let proxy = ingress("proxy", &[], Some(("/oauth2", "oauth2-proxy")));
        let (p, report) = run(&[ingress("shop", &own, None), proxy]);
        assert_eq!(p.len(), 1);
        assert_eq!(
            p[0]["spec"],
            json!({
                "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "shop"}],
                "authentication": {"external": {
                    "backendRef": {"name": "oauth2-proxy", "port": 4180},
                    "path": "/oauth2/auth",
                    "responseHeaders": ["X-User", "X-Email"],
                    "signInUrl": "/oauth2/start?x=1"
                }}
            })
        );
        assert!(
            report.contains("not translated: Ingress shop/shop: auth-snippet"),
            "{report}"
        );

        let url = "http://auth.sso.svc.cluster.local:8080/check?a=b";
        let (p, report) = run(&[ingress("shop", &[("auth-url", url)], None)]);
        let e = &p[0]["spec"]["authentication"]["external"];
        assert_eq!(
            e["backendRef"],
            json!({"name": "auth", "namespace": "sso", "port": 8080})
        );
        assert_eq!(e["path"], "/check?a=b");
        assert!(report.contains("ReferenceGrant"), "{report}");
    }

    #[test]
    fn authentication_that_is_lost_is_reported() {
        for (annotations, why) in [
            (
                vec![("auth-url", "https://auth.example.com/check")],
                "names no Service",
            ),
            (
                vec![("auth-url", "http://auth.sso.svc/$request_uri")],
                "nginx variables",
            ),
            (
                vec![
                    ("auth-url", "http://auth.sso.svc/"),
                    ("auth-method", "POST"),
                ],
                "not GET",
            ),
            (vec![("auth-type", "digest")], "only basic"),
            (vec![("auth-type", "basic")], "names no Secret"),
            (
                vec![("auth-type", "basic"), ("auth-secret", "a;reboot")],
                "names no Secret",
            ),
        ] {
            let (p, report) = run(&[ingress("shop", &annotations, None)]);
            assert!(p.is_empty(), "{annotations:?}");
            assert!(
                report.contains(why) && report.contains("without this authentication"),
                "{report}"
            );
        }
    }

    #[test]
    fn passwords_and_cookies() {
        let (p, report) = run(&[ingress(
            "shop",
            &[
                ("auth-type", "basic"),
                ("auth-secret", "users"),
                ("auth-realm", "Shop"),
                ("affinity", "cookie"),
                ("session-cookie-name", "route"),
                ("session-cookie-expires", "3600"),
                ("session-cookie-samesite", "strict"),
                ("session-cookie-path", "/a"),
            ],
            None,
        )]);
        let spec = &p[0]["spec"];
        assert_eq!(
            spec["authentication"],
            json!({"basic": {"secretRef": {"name": "users-basic"}, "realm": "Shop"}})
        );
        assert_eq!(
            spec["sessionAffinity"],
            json!({"cookieName": "route", "maxAgeSeconds": 3600, "sameSite": "Strict"})
        );
        assert!(
            report.contains("--type=fastwaf.franshub.io/basic-auth"),
            "{report}"
        );
        assert!(report.contains("session-cookie-path"));
    }

    #[test]
    fn sign_in_addresses() {
        for (from, to) in [
            (
                "https://$host/oauth2/start?rd=$escaped_request_uri",
                Some("/oauth2/start"),
            ),
            (
                "https://sso.example.com/login",
                Some("https://sso.example.com/login"),
            ),
            ("https://sso.example.com/?next=$request_uri", None),
            ("https://$host//evil.example.com", None),
            ("javascript:alert(1)", None),
        ] {
            assert_eq!(sign_in(from, "rd").as_deref(), to, "{from}");
        }
    }

    #[test]
    fn nothing_is_written_unasked() {
        let ing = [ingress("shop", &[("affinity", "cookie")], None)];
        let mut report = Vec::new();
        let opts = TranslateOptions::default();
        assert!(translate_routes(&ing, None, &opts, false, &mut report).is_empty());
        assert!(report[0].reason.contains("--route-policies"));
    }
}
