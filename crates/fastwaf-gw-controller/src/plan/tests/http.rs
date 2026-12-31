//! HTTP and gRPC routes, `BackendTLSPolicy`, the WAF part and `FastWafProxyConfig`.

use fastwaf_gw_model::http::{
    AppProtocolIr, HttpActionIr, HttpPathIr, HttpTargetIr, ParsingRelaxation, RefuseReason,
    RuleFeaturesIr,
};

use super::*;
use crate::model::{BackendTlsPolicyView, ProxyConfigView};
use crate::waf::tests::TestWaf;

pub(super) const OLD: &str = "2026-01-01T00:00:00Z";
pub(super) const NEW: &str = "2026-02-01T00:00:00Z";

pub(super) fn http_world() -> (GwWorld, Arc<TestWaf>) {
    let mut w = world();
    let waf = Arc::new(TestWaf::default());
    w.waf = WafHandle(waf.clone());
    (w, waf)
}

pub(super) fn web(w: &mut GwWorld) -> NsName {
    let g = gateway(
        "gw",
        1,
        json!([{"name": "web", "port": 80, "protocol": "HTTP"}]),
    );
    add_gateway(w, g)
}

pub(super) fn add_route(
    w: &mut GwWorld,
    kind: RouteKindIr,
    name: &str,
    created: &str,
    spec: Value,
) {
    let mut spec = spec;
    if spec.get("parentRefs").is_none() {
        spec["parentRefs"] = json!([{"name": "gw"}]);
    }
    w.routes.push(route(kind, NS, name, created, spec));
}

pub(super) fn to(name: &str) -> Value {
    json!([{"name": name, "port": 8080}])
}

pub(super) fn ir<'a>(p: &'a GatewayPlan, name: &str) -> &'a HttpRouteIr {
    let topology = &p.snapshot.as_ref().unwrap().topology;
    topology
        .http_routes
        .iter()
        .find(|r| r.name == name)
        .unwrap()
}

fn accepted(p: &GatewayPlan, name: &str) -> (bool, String) {
    let c = cond(&parents(p, name)[0].conditions, types::ACCEPTED);
    (c.status, c.reason.clone())
}

fn unsupported() -> HttpActionIr {
    HttpActionIr::Refuse {
        reason: RefuseReason::Unsupported,
    }
}

#[test]
fn http_listeners_share_ports_by_hostname() {
    let (mut w, _) = http_world();
    let tls = |mode: &str| json!({"mode": mode, "certificateRefs": [{"name": "cert"}]});
    let g = gateway(
        "gw",
        1,
        json!([
            {"name": "any", "port": 80, "protocol": "HTTP"},
            {"name": "shop", "port": 80, "protocol": "HTTP", "hostname": "shop.example.com"},
            {"name": "https", "port": 443, "protocol": "HTTPS", "hostname": "shop.example.com", "tls": tls("Terminate")},
            {"name": "raw", "port": 443, "protocol": "TLS", "hostname": "raw.example.com", "tls": {"mode": "Passthrough"}},
            {"name": "same-a", "port": 444, "protocol": "HTTPS", "hostname": "a.example.com", "tls": tls("Terminate")},
            {"name": "same-b", "port": 444, "protocol": "TLS", "hostname": "a.example.com", "tls": {"mode": "Passthrough"}},
            {"name": "mix-a", "port": 81, "protocol": "HTTP"},
            {"name": "mix-b", "port": 81, "protocol": "TCP"},
            {"name": "pass", "port": 445, "protocol": "HTTPS", "tls": {"mode": "Passthrough"}}
        ]),
    );
    let k = add_gateway(&mut w, g);
    let p = plan_gateway(&w, &k, now());
    let conflict = |n: &str| {
        cond(&listener(&p, n).conditions, types::CONFLICTED)
            .reason
            .clone()
    };
    for n in ["any", "shop", "https", "raw"] {
        assert_eq!(conflict(n), reasons::NO_CONFLICTS, "{n}");
    }
    assert_eq!(conflict("same-a"), reasons::HOSTNAME_CONFLICT);
    assert_eq!(conflict("same-b"), reasons::HOSTNAME_CONFLICT);
    assert_eq!(conflict("mix-a"), reasons::PROTOCOL_CONFLICT);
    assert_eq!(
        cond(&listener(&p, "pass").conditions, types::ACCEPTED).reason,
        reasons::UNSUPPORTED_VALUE
    );
    for n in ["any", "https"] {
        assert_eq!(listener(&p, n).supported_kinds, ["HTTPRoute", "GRPCRoute"]);
    }
    let topology = &p.snapshot.as_ref().unwrap().topology;
    assert_eq!(topology.listeners.len(), 4);
    assert_eq!(
        topo_listener(&p, "shop").id,
        hostname_listener_id(80, L4Protocol::Http, hostname_slot("shop.example.com"))
    );
    assert!(topo_listener(&p, "raw").http.is_none());
    assert_eq!(p.hold, None);
    sealed_valid(&p);
}

#[test]
fn an_https_listener_without_its_certificate_does_not_leave_its_name_to_a_wider_one() {
    let (mut w, _) = http_world();
    let g = gateway(
        "gw",
        1,
        json!([
            {"name": "wide", "port": 443, "protocol": "HTTPS", "hostname": "*.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}},
            {"name": "shop", "port": 443, "protocol": "HTTPS", "hostname": "shop.example.com", "tls": {"certificateRefs": [{"name": "gone"}]}}
        ]),
    );
    let k = add_gateway(&mut w, g);
    let p = plan_gateway(&w, &k, now());
    let shop = topo_listener(&p, "shop");
    assert_eq!(shop.protocol, L4Protocol::Tls);
    assert_eq!(shop.tls.as_ref().unwrap().mode, TlsMode::Passthrough);
    sealed_valid(&p);
}

#[test]
fn rules_are_translated() {
    let (mut w, waf) = http_world();
    let k = web(&mut w);
    add_route(
        &mut w,
        RouteKindIr::Http,
        "shop",
        OLD,
        json!({
            "hostnames": ["Shop.example.com"],
            "rules": [
                {
                    "name": "api",
                    "matches": [
                        {"path": {"type": "PathPrefix", "value": "/api/"}, "method": "GET",
                         "headers": [{"name": "X-Tenant", "value": "a"}, {"name": "x-tenant", "value": "b"}],
                         "queryParams": [{"name": "v", "value": "1"}]},
                        {"path": {"type": "Exact", "value": "/health"}}
                    ],
                    "filters": [
                        {"type": "RequestHeaderModifier", "requestHeaderModifier": {"set": [{"name": "X-A", "value": "1"}], "remove": ["X-B"]}},
                        {"type": "URLRewrite", "urlRewrite": {"hostname": "in.example.com", "path": {"type": "ReplaceFullPath", "replaceFullPath": "/v2"}}}
                    ],
                    "timeouts": {"request": "10s", "backendRequest": "500ms"},
                    "retry": {"attempts": 2},
                    "backendRefs": [{"name": "echo", "port": 8080, "weight": 3}, {"name": "gone", "port": 80}]
                },
                {"filters": [{"type": "RequestRedirect", "requestRedirect": {"scheme": "https", "statusCode": 301}}]},
                {"matches": [{"path": {"value": "/none"}}]}
            ]
        }),
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(accepted(&p, "shop"), (true, reasons::ACCEPTED.into()));
    let resolved = cond(&parents(&p, "shop")[0].conditions, types::RESOLVED_REFS);
    assert_eq!(resolved.reason, reasons::BACKEND_NOT_FOUND);
    assert_eq!(listener(&p, "web").attached_routes, 1);
    let r = ir(&p, "shop");
    assert_eq!(r.attachments[0].hostnames, ["shop.example.com"]);
    let api = &r.rules[0];
    assert_eq!(
        api.matches[0].path,
        HttpPathIr::Prefix {
            value: "/api".into()
        }
    );
    assert_eq!(
        api.matches[0].headers.len(),
        1,
        "the first of one name counts"
    );
    assert_eq!(api.timeouts.backend_request_ms, Some(500));
    assert_eq!(api.connect_retries, Some(2));
    let HttpActionIr::Forward { backends } = &api.action else {
        panic!("{:?}", api.action)
    };
    assert_eq!((backends[0].weight, backends[1].weight), (3, 1));
    assert!(matches!(
        backends[0].target,
        HttpTargetIr::Service {
            protocol: AppProtocolIr::Http1,
            tls: None,
            ..
        }
    ));
    assert_eq!(backends[1].target, HttpTargetIr::Invalid);
    assert!(matches!(r.rules[1].action, HttpActionIr::Redirect { .. }));
    assert_eq!(
        r.rules[2].action,
        HttpActionIr::Refuse {
            reason: RefuseReason::NoBackend
        }
    );
    sealed_valid(&p);
    let policy = serde_json::to_string(&p.provision.as_ref().unwrap().network_policy).unwrap();
    assert!(policy.contains("\"app\":\"echo\""), "egress: {policy}");
    let asked = waf.requests.lock().unwrap()[0].clone();
    assert_eq!(asked.routes[0].rules, 3);
    assert_eq!(asked.routes[0].listeners, ["web"]);
}

#[test]
fn unsupported_rules_are_reported_and_refused() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let bad = [
        json!({"filters": [{"type": "RequestMirror", "requestMirror": {"backendRef": {"name": "echo", "port": 8080}, "percent": 101}}]}),
        json!({"filters": [{"type": "RequestMirror", "requestMirror": {"backendRef": {"name": "echo", "port": 8080}, "percent": 1, "fraction": {"numerator": 1}}}]}),
        json!({"filters": [{"type": "CORS", "cors": {"maxAge": 0}}]}),
        json!({"filters": [{"type": "CORS", "cors": {"allowOrigins": ["shop.example.com"]}}]}),
        json!({"filters": [{"type": "CORS", "cors": {"allowPrivateNetwork": true}}]}),
        json!({"filters": [{"type": "ExtensionRef", "extensionRef": {"group": "x", "kind": "Y", "name": "z"}}]}),
        json!({"sessionPersistence": {"sessionName": "s"}}),
        json!({"somethingNew": true}),
        json!({"retry": {"attempts": 1, "backoff": "1s"}}),
        json!({"retry": {"codes": [503]}}),
        json!({"timeouts": {"request": "1s", "backendRequest": "2s"}}),
        json!({"matches": [{"path": {"type": "RegularExpression", "value": "/a.*"}}]}),
        json!({"matches": [{"headers": [{"type": "RegularExpression", "name": "x", "value": ".*"}]}]}),
        json!({"filters": [{"type": "RequestHeaderModifier", "requestHeaderModifier": {"set": [{"name": "Host", "value": "x"}]}}]}),
        json!({"backendRefs": [{"name": "echo", "port": 8080, "filters": [{"type": "RequestHeaderModifier", "requestHeaderModifier": {}}]}]}),
    ];
    for (i, rule) in bad.iter().enumerate() {
        let mut rule = rule.clone();
        if rule.get("backendRefs").is_none() {
            rule["backendRefs"] = to("echo");
        }
        let good = json!({"backendRefs": to("echo")});
        for (name, rules) in [
            (format!("only-{i}"), json!([rule])),
            (format!("some-{i}"), json!([good, rule])),
        ] {
            let spec = json!({"hostnames": [format!("{name}.example.com")], "rules": rules});
            add_route(&mut w, RouteKindIr::Http, &name, OLD, spec);
        }
    }
    let p = plan_gateway(&w, &k, now());
    for (i, rule) in bad.iter().enumerate() {
        let only = format!("only-{i}");
        assert_eq!(
            accepted(&p, &only),
            (false, reasons::UNSUPPORTED_VALUE.into()),
            "{rule}"
        );
        assert_eq!(ir(&p, &only).rules[0].action, unsupported());
        let some = format!("some-{i}");
        assert!(accepted(&p, &some).0);
        let c = cond(&parents(&p, &some)[0].conditions, types::PARTIALLY_INVALID);
        assert!(c.status && c.message.starts_with("Dropped Rule"), "{c:?}");
        assert_eq!(c.reason, reasons::UNSUPPORTED_VALUE);
        let rules = &ir(&p, &some).rules;
        assert!(matches!(rules[0].action, HttpActionIr::Forward { .. }));
        assert_eq!(rules[1].action, unsupported());
    }
    assert_eq!(
        listener(&p, "web").attached_routes,
        i32::try_from(bad.len()).unwrap(),
        "only accepted routes count"
    );
    sealed_valid(&p);
}

#[test]
fn cors_and_mirrors_reach_the_rule() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let mirror = |v: Value| json!({"type": "RequestMirror", "requestMirror": v});
    let rules = json!([{
        "filters": [
            {"type": "CORS", "cors": {"allowOrigins": ["https://*.example.com"], "allowMethods": ["GET", "PUT"], "allowCredentials": true}},
            mirror(json!({"backendRef": {"name": "echo", "port": 8080}})),
            mirror(json!({"backendRef": {"name": "echo", "port": 8080}, "percent": 25})),
            mirror(json!({"backendRef": {"name": "echo", "port": 8080}, "fraction": {"numerator": 1, "denominator": 1000}})),
            mirror(json!({"backendRef": {"name": "gone", "port": 80}})),
            mirror(json!({"backendRef": {"name": "echo", "port": 8080, "namespace": "elsewhere"}})),
        ],
        "backendRefs": to("echo")
    }]);
    add_route(
        &mut w,
        RouteKindIr::Http,
        "shop",
        OLD,
        json!({"hostnames": ["shop.example.com"], "rules": rules}),
    );
    let mirrored = json!([{"filters": [mirror(json!({"backendRef": {"name": "echo", "port": 8080}}))], "backendRefs": to("echo")}]);
    add_route(
        &mut w,
        RouteKindIr::Grpc,
        "calls",
        OLD,
        json!({"hostnames": ["grpc.example.com"], "rules": mirrored}),
    );
    let refused = json!([{"filters": [{"type": "CORS", "cors": {}}], "backendRefs": to("echo")}]);
    add_route(
        &mut w,
        RouteKindIr::Grpc,
        "cors",
        OLD,
        json!({"hostnames": ["cors.example.com"], "rules": refused}),
    );
    let p = plan_gateway(&w, &k, now());
    assert!(accepted(&p, "calls").0 && !accepted(&p, "cors").0);
    let rule = &ir(&p, "shop").rules[0];
    assert!(matches!(rule.action, HttpActionIr::Forward { .. }));
    let features: &RuleFeaturesIr = rule.features.as_deref().unwrap();
    let cors = features.cors.as_ref().unwrap();
    assert_eq!((cors.max_age, cors.allow_credentials), (5, true));
    let shares: Vec<_> = features
        .mirrors
        .iter()
        .map(|m| (m.numerator, m.denominator))
        .collect();
    assert_eq!(
        shares,
        [(1, 1), (25, 100), (1, 1000)],
        "unusable ones are left out"
    );
    let resolved = cond(&parents(&p, "shop")[0].conditions, types::RESOLVED_REFS);
    assert!(!resolved.status, "{resolved:?}");
    assert_eq!(resolved.reason, reasons::BACKEND_NOT_FOUND);
    assert!(resolved.message.contains("mirror") && resolved.message.contains("ReferenceGrant"));
    let grpc = ir(&p, "calls").rules[0].features.as_deref().unwrap();
    assert_eq!(grpc.mirrors.len(), 1);
    sealed_valid(&p);
}

#[test]
fn a_rewrite_and_a_redirect_exclude_each_other() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let filters = json!([
        {"type": "URLRewrite", "urlRewrite": {"hostname": "a.example.com"}},
        {"type": "RequestRedirect", "requestRedirect": {"hostname": "b.example.com"}}
    ]);
    add_route(
        &mut w,
        RouteKindIr::Http,
        "r",
        OLD,
        json!({"rules": [{"filters": filters}]}),
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(
        accepted(&p, "r"),
        (false, reasons::INCOMPATIBLE_FILTERS.into())
    );
    sealed_valid(&p);
}

#[test]
fn the_older_route_kind_keeps_a_hostname() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let spec = |host: &str| json!({"hostnames": [host], "rules": [{"backendRefs": to("echo")}]});
    add_route(
        &mut w,
        RouteKindIr::Http,
        "young",
        NEW,
        spec("*.example.com"),
    );
    add_route(
        &mut w,
        RouteKindIr::Grpc,
        "old",
        OLD,
        spec("api.example.com"),
    );
    add_route(
        &mut w,
        RouteKindIr::Grpc,
        "beside",
        NEW,
        spec("example.org"),
    );
    add_route(
        &mut w,
        RouteKindIr::Http,
        "sibling",
        NEW,
        spec("example.net"),
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(accepted(&p, "young"), (false, reasons::CONFLICTED.into()));
    for n in ["old", "beside", "sibling"] {
        assert!(accepted(&p, n).0, "{n}");
    }
    assert_eq!(listener(&p, "web").attached_routes, 3);
    let grpc = ir(&p, "old");
    assert_eq!(
        grpc.rules[0].matches[0].path,
        HttpPathIr::Grpc {
            service: None,
            method: None
        }
    );
    let HttpActionIr::Forward { backends } = &grpc.rules[0].action else {
        panic!()
    };
    assert!(matches!(
        backends[0].target,
        HttpTargetIr::Service {
            protocol: AppProtocolIr::H2c,
            ..
        }
    ));
    sealed_valid(&p);
}

fn backend_policy(name: &str, created: &str, spec: Value) -> BackendTlsPolicyView {
    BackendTlsPolicyView::from_value(&json!({
        "metadata": {"namespace": NS, "name": name, "generation": 1, "creationTimestamp": created},
        "spec": spec
    }))
    .unwrap()
}

fn tls_spec(ca: &str) -> Value {
    json!({
        "targetRefs": [{"group": "", "kind": "Service", "name": "echo"}],
        "validation": {
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": ca}],
            "hostname": "echo.example.com",
            "subjectAltNames": [{"type": "URI", "uri": "spiffe://example.com/echo"}]
        }
    })
}

#[test]
fn a_backend_with_a_tls_policy_is_reached_over_tls_or_not_at_all() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    with_ca(&mut w, "ca", &test_ca("ca.crt"));
    add_route(
        &mut w,
        RouteKindIr::Http,
        "r",
        OLD,
        json!({"rules": [{"backendRefs": to("echo")}]}),
    );
    w.backend_tls = vec![
        backend_policy("late", NEW, tls_spec("ca")),
        backend_policy("first", OLD, tls_spec("ca")),
    ];
    assert_eq!(
        crate::refs::wanted(&w).cas,
        [NsName::new(NS, "ca")],
        "the CA of a backend is read"
    );
    let target = |p: &GatewayPlan| match &ir(p, "r").rules[0].action {
        HttpActionIr::Forward { backends } => backends[0].target.clone(),
        other => panic!("{other:?}"),
    };
    let policy = |p: &GatewayPlan, name: &str, t: &str| {
        let list = p.backend_tls.iter().find(|(k, _)| k.name == name);
        cond(&list.unwrap().1, t).clone()
    };
    let p = plan_gateway(&w, &k, now());
    let HttpTargetIr::Service { tls: Some(tls), .. } = target(&p) else {
        panic!()
    };
    assert_eq!(tls.hostname, "echo.example.com");
    assert_eq!(tls.sans.len(), 1);
    assert!(policy(&p, "first", types::ACCEPTED).status);
    assert_eq!(
        policy(&p, "late", types::ACCEPTED).reason,
        reasons::CONFLICTED
    );
    sealed_valid(&p);

    let mut system = tls_spec("ca");
    system["validation"] =
        json!({"wellKnownCACertificates": "System", "hostname": "echo.example.com"});
    for (spec, reason, resolved) in [
        (
            tls_spec("gone"),
            reasons::NO_VALID_CA_CERTIFICATE,
            reasons::INVALID_CA_CERTIFICATE_REF,
        ),
        (system, reasons::INVALID, reasons::RESOLVED_REFS),
    ] {
        w.backend_tls = vec![backend_policy("first", OLD, spec)];
        let p = plan_gateway(&w, &k, now());
        assert_eq!(target(&p), HttpTargetIr::Invalid);
        assert_eq!(policy(&p, "first", types::ACCEPTED).reason, reason);
        assert_eq!(policy(&p, "first", types::RESOLVED_REFS).reason, resolved);
        let route = cond(&parents(&p, "r")[0].conditions, types::RESOLVED_REFS);
        assert!(!route.status, "{route:?}");
        sealed_valid(&p);
    }
}

#[test]
fn one_namespace_does_not_take_the_room_for_ca_certificates_of_the_others() {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    w.gateway_namespaces.push("other".into());
    let pem = test_ca("ca.crt");
    let mut policy = |ns: &str, name: &str| {
        w.ca_config_maps.insert(
            NsName::new(ns, "ca"),
            Loaded::new(crate::certs::client_ca(&ca_config_map(ns, "ca", &pem))),
        );
        let mut spec = tls_spec("ca");
        spec["targetRefs"][0]["name"] = json!(name);
        let policy = BackendTlsPolicyView::from_value(&json!({
            "metadata": {"namespace": ns, "name": name, "creationTimestamp": OLD},
            "spec": spec
        }));
        w.backend_tls.push(policy.unwrap());
    };
    for name in ["a", "b", "c"] {
        policy(NS, name);
    }
    policy("other", "d");
    let gw = &w.gateways[&k];
    let mut plans = BackendTlsPlans::new(&w, gw);
    let one = {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .len()
    };
    plans.room = 3 * one;
    let mut works = |ns: &str, name: &str| {
        let r = plans.get(&w, &NsName::new(ns, name), None);
        r.unwrap().is_ok()
    };
    assert_eq!(["a", "b", "c"].map(|n| works(NS, n)), [true, true, false]);
    assert!(works("other", "d"));
}

#[test]
fn a_gateway_without_its_waf_part_is_held() {
    let (mut w, waf) = http_world();
    let k = web(&mut w);
    let spec = json!({"rules": [{"backendRefs": to("echo")}]});
    add_route(&mut w, RouteKindIr::Http, "r", OLD, spec);
    let held = |w: &GwWorld, text: &str| {
        let p = plan_gateway(w, &k, now());
        assert!(p.snapshot.is_none() && p.provision.is_none());
        assert!(p.hold.as_ref().unwrap().contains(text), "{:?}", p.hold);
        let c = cond(&p.gateway_status.conditions, types::PROGRAMMED);
        assert_eq!((c.status, c.reason.as_str()), (false, reasons::PENDING));
        assert!(c.message.contains(text), "{}", c.message);
        assert!(cond(&p.gateway_status.conditions, types::ACCEPTED).status);
    };
    waf.fail(Some("the policy cache is empty"));
    held(&w, "the policy cache is empty");
    waf.fail(None);
    assert!(plan_gateway(&w, &k, now()).snapshot.is_some());
    let known = waf.requests.lock().unwrap()[0].routes.clone();
    *waf.stale.lock().unwrap() = Some(known);
    w.routes[0].meta.generation += 1;
    held(&w, "generation 3 of HTTPRoute app/r");
    w.waf = WafHandle::default();
    held(&w, "no source of WAF policies");

    let mut l4 = world();
    let k = tcp_only(&mut l4, "tcp");
    let p = plan_gateway(&l4, &k, now());
    assert_eq!(p.snapshot.unwrap().settings.waf, None, "no HTTP, no WAF");
}

#[test]
fn listener_policies_set_http_per_gateway_and_listener() {
    let (mut w, _) = http_world();
    let g = gateway(
        "gw",
        1,
        json!([
            {"name": "web", "port": 80, "protocol": "HTTP"},
            {"name": "tcp", "port": 1883, "protocol": "TCP"}
        ]),
    );
    let k = add_gateway(&mut w, g);
    let policy = |name: &str, section: Option<&str>, http: Value| {
        let mut t = json!({"kind": "Gateway", "name": "gw"});
        if let Some(s) = section {
            t["sectionName"] = json!(s);
        }
        ListenerPolicyView::from_value(&json!({
            "metadata": {"namespace": NS, "name": name, "generation": 1},
            "spec": {"targetRefs": [t], "http": http}
        }))
        .unwrap()
    };
    w.listener_policies = vec![
        policy("all", None, json!({"timeouts": {"request": "5s"}})),
        policy(
            "one",
            Some("web"),
            json!({"relaxations": ["FoldedHeaders"]}),
        ),
        policy("raw", Some("tcp"), json!({"headers": {"maxCount": 5}})),
    ];
    w.overrides = vec![
        ListenerOverrideView::from_value(&json!({
            "metadata": {"namespace": NS, "name": "o", "creationTimestamp": "2026-12-18T00:00:00Z"},
            "spec": {
                "targetRef": {"kind": "Gateway", "name": "gw", "sectionName": "web"},
                "mode": "Passthrough", "reason": "x", "expiresAt": "2026-12-20T00:00:00Z"
            }
        }))
        .unwrap(),
    ];
    let p = plan_gateway(&w, &k, now());
    let http = topo_listener(&p, "web").http.clone().unwrap();
    assert_eq!(http.timeouts.request_ms, 5_000);
    assert_eq!(http.relaxations, [ParsingRelaxation::FoldedHeaders]);
    let message = |name: &str| {
        let n = p.policy_notes.iter().find(|n| n.policy.name == name);
        n.unwrap().message.clone()
    };
    assert!(message("one").contains("strict HTTP parsing is relaxed: FoldedHeaders"));
    assert!(message("raw").contains("spec.http has no effect"));
    assert!(message("o").contains("no Passthrough mode"));
    assert_eq!(topo_listener(&p, "web").mode, ListenerMode::Enforce);
    sealed_valid(&p);
}

fn config(w: &mut GwWorld, ns: &str, name: &str, spec: Value) {
    let c = ProxyConfigView::from_value(&json!({
        "metadata": {"namespace": ns, "name": name}, "spec": spec
    }))
    .unwrap();
    w.proxy_configs.insert(c.meta.key.clone(), c);
}

#[test]
fn proxy_configs_stay_within_the_platform_maxima() {
    let mut w = world();
    let k = tcp_only(&mut w, "gw");
    let reference = |name: &str| json!({"group": "fastwaf.franshub.io", "kind": "FastWafProxyConfig", "name": name});
    let mut class = json!({
        "metadata": {"name": "fastwaf", "generation": 1},
        "spec": {"controllerName": CONTROLLER_NAME, "parametersRef": reference("platform")}
    });
    let set_class = |w: &mut GwWorld, v: &Value| {
        w.classes
            .insert("fastwaf".into(), ClassView::from_value(v).unwrap());
    };
    let class_reason = |w: &GwWorld| {
        let c = plan_class(w, "fastwaf").unwrap();
        cond(&c.conditions, types::ACCEPTED).reason.clone()
    };
    set_class(&mut w, &class);
    assert_eq!(
        class_reason(&w),
        reasons::INVALID_PARAMETERS,
        "no namespace"
    );
    class["spec"]["parametersRef"]["namespace"] = json!("fastwaf-system");
    set_class(&mut w, &class);
    assert_eq!(class_reason(&w), reasons::INVALID_PARAMETERS, "not found");
    let p = plan_gateway(&w, &k, now());
    assert!(p.hold.is_some(), "running proxies are not taken away");
    assert!(!cond(&p.gateway_status.conditions, types::ACCEPTED).status);

    config(
        &mut w,
        "fastwaf-system",
        "platform",
        json!({"replicas": 3, "maxima": {"replicas": 4, "memory": "1Gi"}}),
    );
    assert_eq!(class_reason(&w), reasons::ACCEPTED);
    let p = plan_gateway(&w, &k, now());
    assert_eq!(p.provision.unwrap().deployment["spec"]["replicas"], 3);

    w.gateways.get_mut(&k).unwrap().parameters = GatewayView::from_value(&json!({
        "metadata": {"name": "x"},
        "spec": {"gatewayClassName": "fastwaf", "infrastructure": {"parametersRef": reference("own")}}
    }))
    .unwrap()
    .parameters;
    let limits = |memory: &str| json!({"limits": {"cpu": "1", "memory": memory}});
    for (spec, ok) in [
        (
            json!({"replicas": 4, "service": {"type": "ClusterIP"}, "resources": limits("512Mi")}),
            true,
        ),
        (json!({"replicas": 5}), false),
        (json!({"replicas": 0}), false),
        (json!({"resources": limits("2Gi")}), false),
        (json!({"resources": {"limits": {"cpu": "1"}}}), false),
        (json!({"service": {"type": "NodePort"}}), false),
        (json!({"maxima": {"replicas": 20}}), false),
        (json!({"image": "x"}), false),
    ] {
        config(&mut w, NS, "own", spec.clone());
        let p = plan_gateway(&w, &k, now());
        let a = cond(&p.gateway_status.conditions, types::ACCEPTED);
        assert_eq!(a.status, ok, "{spec}: {}", a.message);
        if ok {
            let p = p.provision.unwrap();
            assert_eq!(p.deployment["spec"]["replicas"], 4);
            assert_eq!(p.service["spec"]["type"], "ClusterIP");
        } else {
            assert_eq!(a.reason, reasons::INVALID_PARAMETERS);
            assert!(p.hold.is_some());
        }
    }
}

#[test]
fn http3_and_caches_need_a_free_port_and_memory() {
    let (mut w, _) = http_world();
    let g = gateway(
        "gw",
        1,
        json!([
            {"name": "secure", "port": 443, "protocol": "HTTPS", "tls": {"certificateRefs": [{"name": "cert"}]}},
            {"name": "web", "port": 80, "protocol": "HTTP"},
            {"name": "udp", "port": 5000, "protocol": "UDP"}
        ]),
    );
    let k = add_gateway(&mut w, g);
    let policy = |name: &str, section: Option<&str>, http: Value| {
        let mut t = json!({"kind": "Gateway", "name": k.name});
        if let Some(s) = section {
            t["sectionName"] = json!(s);
        }
        ListenerPolicyView::from_value(&json!({
            "metadata": {"namespace": k.namespace, "name": name, "generation": 1},
            "spec": {"targetRefs": [t], "http": http}
        }))
        .unwrap()
    };
    let ports = |p: &GatewayPlan| {
        let p = p.provision.as_ref().unwrap();
        let of = |v: &Value| {
            let list = v.as_array().unwrap().iter();
            list.filter(|p| p["protocol"] == "UDP").count()
        };
        [
            of(&p.service["spec"]["ports"]),
            of(&p.network_policy["spec"]["ingress"][0]["ports"]),
            of(&p.deployment["spec"]["template"]["spec"]["containers"][0]["ports"]),
        ]
    };
    let status = |w: &GwWorld, p: &GatewayPlan| {
        plan_policy_statuses(w, [p], now())[0].2.conditions[0].clone()
    };
    w.listener_policies = vec![policy(
        "fast",
        None,
        json!({"http3": {"maxConnections": 50}, "cache": {"maxBytes": 1000000}}),
    )];
    let p = plan_gateway(&w, &k, now());
    let http = topo_listener(&p, "secure").http.clone().unwrap();
    assert_eq!(http.http3.unwrap().max_connections, 50);
    assert_eq!(http.cache.unwrap().max_bytes, 1_000_000);
    assert_eq!(ports(&p), [2, 2, 2], "443 and 5000");
    assert!(status(&w, &p).status);
    sealed_valid(&p);

    // Half of 70 % of 512 MiB is less than what this one asks for.
    let limits = json!({"limits": {"memory": "512Mi"}});
    w.dataplane.resources = Some(serde_json::from_value(limits).unwrap());
    w.listener_policies = vec![policy(
        "fast",
        None,
        json!({"http3": {}, "cache": {"maxBytes": 200000000}, "timeouts": {"request": "9ms"}}),
    )];
    let listeners = &mut w.gateways.get_mut(&k).unwrap().listeners;
    let udp = listeners.iter_mut().find(|l| l.name == "udp").unwrap();
    udp.port = 443;
    let p = plan_gateway(&w, &k, now());
    let http = topo_listener(&p, "secure").http.clone().unwrap();
    assert!(http.http3.is_none() && http.cache.is_none());
    assert_eq!(
        http.timeouts.request_ms, 9,
        "the rest of the policy applies"
    );
    let c = status(&w, &p);
    assert!(c.message.contains("listener udp has UDP port 443"), "{c:?}");
    assert!(c.message.contains("no response cache"), "{c:?}");
    sealed_valid(&p);
}

#[test]
fn a_tls_route_reaches_its_backend_over_tls_where_the_listener_ends_tls() {
    let mut w = world();
    let k = add_gateway(&mut w, gateway("gw", 1, mixed_listeners(true, true)));
    with_ca(&mut w, "ca", &test_ca("ca.crt"));
    let on = |sections: &[&str]| {
        let refs: Vec<Value> = sections
            .iter()
            .map(|s| json!({"name": "gw", "sectionName": s}))
            .collect();
        route(
            RouteKindIr::Tls,
            NS,
            "mixed",
            OLD,
            json!({"parentRefs": refs, "hostnames": ["pass.example.com"], "rules": backends("broker", 1883)}),
        )
    };
    let spec = |ca: &str| {
        let mut s = tls_spec(ca);
        s["targetRefs"][0]["name"] = json!("broker");
        s
    };
    w.routes = vec![on(&["tls", "pass"])];
    w.backend_tls = vec![backend_policy("p", OLD, spec("ca"))];
    assert_eq!(crate::refs::wanted(&w).cas, [NsName::new(NS, "ca")]);
    let p = plan_gateway(&w, &k, now());
    let tls = route_on(&p, "tls", "mixed").backends[0].tls.clone();
    assert_eq!(tls.unwrap().hostname, "echo.example.com");
    assert_eq!(route_on(&p, "pass", "mixed").backends[0].tls, None);
    assert!(cond(&p.backend_tls[0].1, types::ACCEPTED).status);
    sealed_valid(&p);

    let addresses = |p: &GatewayPlan, listener: &str| {
        let digest = route_on(p, listener, "mixed").backends[0].endpoints;
        let (_, bytes) = p.snapshot.as_ref().unwrap().object(&digest).unwrap();
        let e: EndpointsIr = serde_json::from_slice(bytes).unwrap();
        e.addresses.len()
    };
    w.backend_tls = vec![backend_policy("p", OLD, spec("gone"))];
    let p = plan_gateway(&w, &k, now());
    assert_eq!(addresses(&p, "tls"), 0, "never without TLS");
    assert!(addresses(&p, "pass") > 0);
    assert!(!cond(&parents(&p, "mixed")[0].conditions, types::RESOLVED_REFS).status);
    sealed_valid(&p);

    w.routes = vec![on(&["pass"])];
    let p = plan_gateway(&w, &k, now());
    assert!(
        p.backend_tls.is_empty(),
        "the client's TLS reaches the backend"
    );
    assert!(cond(&parents(&p, "mixed")[0].conditions, types::RESOLVED_REFS).status);
}
