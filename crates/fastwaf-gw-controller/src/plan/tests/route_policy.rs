//! `FastWafRoutePolicy`.

use fastwaf_gw_model::http::{
    AuthenticationIr, HttpActionIr, HttpTargetIr, JwtKeysIr, RefuseReason,
};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;

use super::http::{NEW, OLD, add_route, http_world, ir, to, web};
use super::*;
use crate::certs::{BASIC_SECRET_TYPE, LOGIN_SECRET_TYPE, login_secret};
use crate::model::RoutePolicyView;
use crate::refs::Loaded;

const KEYS: &str =
    r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;

fn policy(w: &mut GwWorld, name: &str, created: &str, target: Value, spec: Value) {
    let mut spec = spec;
    spec["targetRefs"] = json!([target]);
    let object = json!({
        "metadata": {"namespace": NS, "name": name, "generation": 1, "creationTimestamp": created},
        "spec": spec,
    });
    w.route_policies
        .push(RoutePolicyView::from_value(&object).unwrap());
}

fn shop(section: Option<&str>) -> Value {
    json!({"kind": "HTTPRoute", "name": "shop", "sectionName": section})
}

fn jwt() -> Value {
    json!({"jwt": {"issuers": [{
        "issuer": "https://id.example.com", "audiences": ["shop"], "algorithms": ["EdDSA"],
        "jwks": {"inline": KEYS}
    }]}})
}

fn oidc() -> Value {
    json!({"oidc": {
        "issuer": "https://id.example.com:8443/realms/shop",
        "clientId": "shop",
        "secretRef": {"name": "login"}
    }})
}

fn basic(more: Value) -> Value {
    let mut v = json!({"secretRef": {"name": "users"}});
    v.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    json!({"authentication": {"basic": v}})
}

fn ask(more: Value) -> Value {
    let mut v = json!({"backendRef": {"name": "echo", "port": 8080}});
    v.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    json!({"authentication": {"external": v}})
}

fn login(type_: &str, data: &[(&str, &[u8])]) -> Secret {
    let mut s = Secret {
        type_: Some(type_.into()),
        data: Some(
            data.iter()
                .map(|(k, v)| ((*k).to_owned(), ByteString(v.to_vec())))
                .collect(),
        ),
        ..Secret::default()
    };
    s.metadata.uid = Some("u".into());
    s
}

/// `shop` has the rules `api` (/api) and `rest` (/).
fn shop_world() -> (GwWorld, NsName) {
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let rules = json!([
        {"name": "api", "matches": [{"path": {"value": "/api"}}], "backendRefs": to("echo")},
        {"name": "rest", "backendRefs": to("echo")}
    ]);
    add_route(
        &mut w,
        RouteKindIr::Http,
        "shop",
        OLD,
        json!({"rules": rules}),
    );
    (w, k)
}

fn status<'a>(p: &'a GatewayPlan, name: &str, type_: &str) -> &'a Condition {
    let (_, conditions) = p
        .route_policies
        .iter()
        .find(|(k, _)| k.name == name)
        .unwrap();
    cond(conditions, type_)
}

fn refused(p: &GatewayPlan, rule: usize) -> bool {
    let r = &ir(p, "shop").rules[rule];
    let refused = r.action
        == HttpActionIr::Refuse {
            reason: RefuseReason::Policy,
        };
    assert!(!refused || r.features.is_none());
    refused
}

fn attached(p: &GatewayPlan) -> Condition {
    cond(&parents(p, "shop")[0].conditions, types::POLICY_ATTACHED).clone()
}

#[test]
fn a_rule_takes_its_own_settings_and_then_those_of_the_route() {
    let (mut w, k) = shop_world();
    policy(
        &mut w,
        "route",
        OLD,
        shop(None),
        json!({
            "authentication": jwt(),
            "webSocket": {"maxMessageBytes": 65536},
            "compression": {"encodings": ["gzip"]}
        }),
    );
    policy(
        &mut w,
        "api",
        NEW,
        shop(Some("api")),
        json!({
            "compression": {}, "cache": {"keyHeaders": ["Accept-Language"]}
        }),
    );
    let p = plan_gateway(&w, &k, now());
    let rules = &ir(&p, "shop").rules;
    let (api, rest) = (
        rules[0].features.as_deref().unwrap(),
        rules[1].features.as_deref().unwrap(),
    );
    assert!(api.authentication.is_some(), "inherited from the route");
    assert_eq!(api.authentication, rest.authentication);
    assert_eq!(api.compression.as_ref().unwrap().encodings.len(), 2);
    assert_eq!(rest.compression.as_ref().unwrap().encodings.len(), 1);
    assert_eq!(api.cache.as_ref().unwrap().key_headers, ["accept-language"]);
    assert!(rest.cache.is_none());
    assert_eq!(rest.web_socket.as_ref().unwrap().max_frame_bytes, 65536);
    for name in ["route", "api"] {
        assert!(status(&p, name, types::ACCEPTED).status);
        assert!(status(&p, name, types::RESOLVED_REFS).status);
    }
    assert!(attached(&p).status, "{:?}", attached(&p));
    let snapshot = p.snapshot.as_ref().unwrap();
    assert!(snapshot.settings.fetch.is_none(), "nothing to fetch");
    let policy = p.provision.as_ref().unwrap().network_policy.to_string();
    assert!(!policy.contains("ipBlock"), "{policy}");
    sealed_valid(&p);
}

#[test]
fn a_policy_that_cannot_be_applied_refuses_its_rules() {
    let jwks = |v: Value| {
        let mut a = jwt();
        a["jwt"]["issuers"][0]["jwks"] = v;
        json!({"authentication": a})
    };
    for (bad, why) in [
        (jwks(json!({"inline": "{}"})), "inline"),
        (
            jwks(json!({"inline": KEYS, "url": "https://id.example.com/keys"})),
            "either",
        ),
        (jwks(json!({"url": "http://id.example.com/keys"})), "https"),
        (jwks(json!({"url": "https://10.1.2.3/keys"})), "not public"),
        (jwks(json!({"url": "https://[::1]/keys"})), "not public"),
        (
            jwks(json!({"url": "https://id.example.com/keys", "caCertificates": "x"})),
            "caCertificates",
        ),
        (json!({"authentication": {}}), "needs one of"),
        (json!({"authentication": {"basic": {}}}), "secretRef"),
        (
            json!({"authentication": {"basic": {"secretRef": {"name": "u"}}, "external": {"backendRef": {"name": "echo", "port": 8080}}}}),
            "needs one of",
        ),
        (
            basic(json!({})),
            "not found; it needs type fastwaf.franshub.io/basic-auth",
        ),
        (basic(json!({"realm": "a\"b"})), "realm"),
        (basic(json!({"userHeader": "Authorization"})), "userHeader"),
        (
            ask(json!({"backendRef": {"name": "nobody", "port": 80}})),
            "Service not found",
        ),
        (
            ask(json!({"backendRef": {"name": "echo", "port": 1}})),
            "no port 1",
        ),
        (
            ask(json!({"backendRef": {"name": "echo", "namespace": "other", "port": 8080}})),
            "ReferenceGrant",
        ),
        (ask(json!({"path": "auth"})), "path"),
        (
            ask(json!({"signInUrl": "//evil.example.com/"})),
            "signInUrl",
        ),
        (
            ask(json!({"signInUrl": "javascript:alert(1)"})),
            "signInUrl",
        ),
        (ask(json!({"responseHeaders": ["Host"]})), "responseHeaders"),
        (
            ask(json!({"responseHeaders": ["X-Forwarded-For"]})),
            "responseHeaders",
        ),
        (ask(json!({"timeoutSeconds": 0})), "timeoutMs"),
        (
            json!({"sessionAffinity": {"cookieName": "a b"}}),
            "cookieName",
        ),
        (
            json!({"sessionAffinity": {"maxAgeSeconds": 0}}),
            "maxAgeSeconds",
        ),
        (json!({"somethingNew": true}), "somethingNew"),
        (json!({"webSocket": {"maxFrameBytes": 1}}), "webSocket"),
        (json!({"authentication": oidc()}), "not found"),
    ] {
        let (mut w, k) = shop_world();
        policy(&mut w, "bad", OLD, shop(Some("api")), bad.clone());
        let p = plan_gateway(&w, &k, now());
        assert!(refused(&p, 0) && !refused(&p, 1), "{bad}");
        let c = status(&p, "bad", types::ACCEPTED);
        assert!(!c.status && c.message.contains(why), "{bad}: {c:?}");
        let on_route = attached(&p);
        assert!(!on_route.status && on_route.message.contains(why));
        sealed_valid(&p);
    }
}

#[test]
fn the_older_policy_counts_and_a_lost_authentication_refuses() {
    let (mut w, k) = shop_world();
    policy(
        &mut w,
        "new",
        NEW,
        shop(None),
        json!({"authentication": jwt()}),
    );
    policy(&mut w, "old", OLD, shop(None), json!({"compression": {}}));
    let p = plan_gateway(&w, &k, now());
    assert!(refused(&p, 0) && refused(&p, 1));
    let c = status(&p, "new", types::ACCEPTED);
    assert_eq!((c.status, c.reason.as_str()), (false, reasons::CONFLICTED));

    let (mut w, k) = shop_world();
    policy(&mut w, "new", NEW, shop(None), json!({"compression": {}}));
    policy(
        &mut w,
        "old",
        OLD,
        shop(None),
        json!({"authentication": jwt()}),
    );
    let p = plan_gateway(&w, &k, now());
    assert!(!refused(&p, 0) && !refused(&p, 1));
    let f = ir(&p, "shop").rules[0].features.as_deref().unwrap();
    assert!(f.authentication.is_some() && f.compression.is_none());
    assert!(status(&p, "old", types::ACCEPTED).status);
    assert_eq!(
        status(&p, "new", types::ACCEPTED).reason,
        reasons::CONFLICTED
    );
}

#[test]
fn a_policy_for_an_unknown_rule_or_a_grpc_route_is_reported() {
    let (mut w, k) = shop_world();
    policy(
        &mut w,
        "gone",
        OLD,
        shop(Some("nope")),
        json!({"cache": {}}),
    );
    add_route(
        &mut w,
        RouteKindIr::Grpc,
        "calls",
        OLD,
        json!({"parentRefs": [{"name": "gw"}], "hostnames": ["grpc.example.com"], "rules": [{"backendRefs": to("echo")}]}),
    );
    w.routes[0].hostnames = vec!["shop.example.com".into()];
    let calls = json!({"kind": "GRPCRoute", "name": "calls"});
    policy(
        &mut w,
        "tokens",
        OLD,
        calls.clone(),
        json!({"authentication": jwt()}),
    );
    let p = plan_gateway(&w, &k, now());
    let c = status(&p, "gone", types::ACCEPTED);
    assert_eq!(
        (c.status, c.reason.as_str()),
        (false, reasons::TARGET_NOT_FOUND)
    );
    assert!(!refused(&p, 0) && !refused(&p, 1));
    assert!(status(&p, "tokens", types::ACCEPTED).status);
    assert!(ir(&p, "calls").rules[0].features.is_some());
    sealed_valid(&p);

    w.route_policies.clear();
    policy(&mut w, "cached", OLD, calls, json!({"cache": {}}));
    let p = plan_gateway(&w, &k, now());
    assert!(!status(&p, "cached", types::ACCEPTED).status);
    assert!(matches!(
        ir(&p, "calls").rules[0].action,
        HttpActionIr::Refuse { .. }
    ));
}

#[test]
fn a_login_brings_its_secret_and_the_egress_it_needs() {
    let (mut w, k) = shop_world();
    w.dataplane.tenancy.identity_provider_cidrs = vec!["10.20.0.0/16".parse().unwrap()];
    policy(
        &mut w,
        "login",
        OLD,
        shop(None),
        json!({"authentication": oidc()}),
    );
    let secret = NsName::new(NS, "login");
    assert_eq!(
        crate::refs::wanted(&w).logins,
        std::slice::from_ref(&secret)
    );

    w.unread_logins
        .insert(secret.clone(), "not read yet".into());
    let p = plan_gateway(&w, &k, now());
    assert!(p.hold.is_some(), "the running proxies stay as they are");
    assert_eq!(
        status(&p, "login", types::RESOLVED_REFS).reason,
        reasons::PENDING
    );
    w.published.insert(k.clone());
    let p = plan_gateway(&w, &k, now());
    assert!(refused(&p, 0) && refused(&p, 1));
    w.unread_logins.clear();

    let key = [7_u8; 32];
    let good = login(
        LOGIN_SECRET_TYPE,
        &[("client-secret", b"hidden\n"), ("cookie-key", &key)],
    );
    for bad in [
        login(
            "Opaque",
            &[("client-secret", b"hidden"), ("cookie-key", &key)],
        ),
        login(
            LOGIN_SECRET_TYPE,
            &[("client-secret", b"hidden"), ("cookie-key", &key[1..])],
        ),
        login(LOGIN_SECRET_TYPE, &[("cookie-key", &key)]),
    ] {
        let data = login_secret(&bad, b"salt");
        let e = data.as_ref().unwrap_err();
        assert!(!e.contains("hidden"), "{e}");
        w.logins.insert(secret.clone(), Loaded::new(data));
        let p = plan_gateway(&w, &k, now());
        assert!(refused(&p, 0) && refused(&p, 1));
        let c = status(&p, "login", types::RESOLVED_REFS);
        assert_eq!(
            (c.status, c.reason.as_str()),
            (false, reasons::INVALID_SECRET_REF)
        );
    }

    w.logins
        .insert(secret, Loaded::new(login_secret(&good, b"salt")));
    let p = plan_gateway(&w, &k, now());
    assert!(!refused(&p, 0) && !refused(&p, 1), "{:?}", attached(&p));
    let snapshot = p.snapshot.as_ref().unwrap();
    let Some(AuthenticationIr::Oidc(o)) = &ir(&p, "shop").rules[0]
        .features
        .as_ref()
        .unwrap()
        .authentication
    else {
        panic!()
    };
    let (kind, bytes) = snapshot.object(&o.credentials).unwrap();
    assert_eq!(kind, ObjectKind::GwOidcCredentials);
    let held: fastwaf_gw_model::http::OidcCredentialsIr = serde_json::from_slice(bytes).unwrap();
    assert_eq!(held.client_secret, "hidden", "without the line end");
    assert!(!format!("{p:?}").contains("hidden"));
    assert_eq!(
        snapshot
            .settings
            .fetch
            .as_ref()
            .unwrap()
            .allowed_cidrs
            .len(),
        1
    );
    let rules = p.provision.as_ref().unwrap().network_policy["spec"]["egress"].clone();
    let rules = rules.as_array().unwrap();
    let dns = rules.iter().find(|r| r["ports"][0]["port"] == 53).unwrap();
    assert_eq!(
        dns["to"][0]["podSelector"]["matchLabels"]["k8s-app"],
        "kube-dns"
    );
    let out = rules
        .iter()
        .find(|r| r["to"][0]["ipBlock"].is_object())
        .unwrap();
    assert_eq!(
        out["ports"],
        json!([{"port": 443, "protocol": "TCP"}, {"port": 8443, "protocol": "TCP"}])
    );
    assert!(
        out["to"][0]["ipBlock"]["except"]
            .as_array()
            .unwrap()
            .contains(&json!("10.0.0.0/8"))
    );
    assert_eq!(out["to"][2]["ipBlock"]["cidr"], "10.20.0.0/16");
    sealed_valid(&p);

    // Only `api` has the login, and the provider sends the browser to a path of another rule.
    w.route_policies.clear();
    policy(
        &mut w,
        "login",
        OLD,
        shop(Some("api")),
        json!({"authentication": oidc()}),
    );
    let p = plan_gateway(&w, &k, now());
    assert!(refused(&p, 0) && !refused(&p, 1));
    let c = status(&p, "login", types::ACCEPTED);
    assert!(!c.status && c.message.contains("/oauth2/callback"), "{c:?}");
    sealed_valid(&p);
}

#[test]
fn a_remote_key_set_needs_only_its_port() {
    let (mut w, k) = shop_world();
    let mut a = jwt();
    a["jwt"]["issuers"][0]["jwks"] = json!({"url": "https://id.example.com/keys"});
    policy(
        &mut w,
        "keys",
        OLD,
        shop(None),
        json!({"authentication": a}),
    );
    let p = plan_gateway(&w, &k, now());
    let Some(AuthenticationIr::Jwt(j)) = &ir(&p, "shop").rules[0]
        .features
        .as_ref()
        .unwrap()
        .authentication
    else {
        panic!()
    };
    assert!(matches!(j.issuers[0].keys, JwtKeysIr::Remote { .. }));
    assert!(p.snapshot.as_ref().unwrap().settings.fetch.is_some());
    let egress = &p.provision.as_ref().unwrap().network_policy["spec"]["egress"];
    let out = egress.as_array().unwrap().last().unwrap();
    assert_eq!(out["ports"], json!([{"port": 443, "protocol": "TCP"}]));
    sealed_valid(&p);
}

#[test]
fn routes_leave_room_for_the_policies_and_rules_of_others() {
    // 16 rules with about 31 KiB of settings each: nine such routes are over the share of a
    // namespace, 17 over that of the Gateway.
    let padded = KEYS.replacen('{', &format!(r#"{{"pad":"{}","#, "x".repeat(31_000)), 1);
    let mut spec = json!({"authentication": jwt()});
    spec["authentication"]["jwt"]["issuers"][0]["jwks"]["inline"] = json!(padded);
    let many = |w: &mut GwWorld, ns: &str, n: usize| {
        let rules: Vec<Value> = (0..16)
            .map(|i| json!({"matches": [{"path": {"value": format!("/{i}")}}], "backendRefs": to("echo")}))
            .collect();
        for i in 0..n {
            let name = format!("many-{i}");
            let spec_ = json!({"parentRefs": [{"name": "gw", "namespace": NS}], "rules": rules});
            w.routes
                .push(route(RouteKindIr::Http, ns, &name, OLD, spec_));
            policy(
                w,
                &name,
                OLD,
                json!({"kind": "HTTPRoute", "name": name}),
                spec.clone(),
            );
            w.route_policies.last_mut().unwrap().meta.key.namespace = ns.to_owned();
        }
    };
    let own = |w: &mut GwWorld| {
        let rules = json!([{"backendRefs": to("echo")}]);
        add_route(w, RouteKindIr::Http, "shop", NEW, json!({"rules": rules}));
        policy(w, "own", NEW, shop(None), json!({"authentication": jwt()}));
    };

    // Routes of a namespace that may not attach.
    let (mut w, _) = http_world();
    let k = web(&mut w);
    many(&mut w, "stranger", 18);
    own(&mut w);
    let p = plan_gateway(&w, &k, now());
    assert!(!refused(&p, 0));
    assert!(ir(&p, "shop").rules[0].features.is_some());

    // The namespace itself has half of the room.
    let (mut w, _) = http_world();
    let k = web(&mut w);
    many(&mut w, NS, 9);
    own(&mut w);
    let p = plan_gateway(&w, &k, now());
    assert!(ir(&p, "many-0").rules[15].features.is_some());
    assert!(ir(&p, "many-8").rules[15].features.is_none());
    let c = status(&p, "many-8", types::ACCEPTED);
    assert!(
        c.message.contains("the namespace's routes"),
        "{}",
        c.message
    );

    // Rules that would not fit the snapshot.
    let (mut w, _) = http_world();
    let k = web(&mut w);
    let headers: Vec<Value> = (0..16)
        .map(|i| json!({"name": format!("x-{i}"), "value": "v".repeat(4000)}))
        .collect();
    let matches = vec![json!({"headers": headers}); 64];
    let rules = vec![json!({"matches": matches, "backendRefs": to("echo")}); 4];
    add_route(
        &mut w,
        RouteKindIr::Http,
        "big",
        OLD,
        json!({"rules": rules}),
    );
    own(&mut w);
    let p = plan_gateway(&w, &k, now());
    let big = cond(&parents(&p, "big")[0].conditions, types::ACCEPTED);
    assert_eq!((big.status, big.reason.as_str()), (false, "LimitExceeded"));
    assert!(!refused(&p, 0));
}

#[test]
fn basic_authentication_brings_its_users() {
    const LINE: &str = "bob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0";
    let (mut w, k) = shop_world();
    let spec = basic(json!({"userHeader": "X-User"}));
    policy(&mut w, "users", OLD, shop(None), spec);
    let secret = NsName::new(NS, "users");
    assert_eq!(
        crate::refs::wanted(&w).logins,
        std::slice::from_ref(&secret)
    );
    let key = [7_u8; 32];
    for (bad, why) in [
        (login("Opaque", &[("auth", LINE.as_bytes())]), "Secret type"),
        (login(BASIC_SECRET_TYPE, &[("users", b"x")]), "the key auth"),
        (
            login(BASIC_SECRET_TYPE, &[("auth", b"bob:hidden")]),
            "line 1",
        ),
        (
            login(
                LOGIN_SECRET_TYPE,
                &[("client-secret", b"hidden"), ("cookie-key", &key)],
            ),
            BASIC_SECRET_TYPE,
        ),
    ] {
        w.logins
            .insert(secret.clone(), Loaded::new(login_secret(&bad, b"salt")));
        let p = plan_gateway(&w, &k, now());
        assert!(refused(&p, 0) && refused(&p, 1));
        let c = status(&p, "users", types::RESOLVED_REFS);
        assert!(!c.status && c.message.contains(why), "{c:?}");
        assert!(!c.message.contains("hidden"));
    }
    let good = login(BASIC_SECRET_TYPE, &[("auth", LINE.as_bytes())]);
    w.logins
        .insert(secret, Loaded::new(login_secret(&good, b"salt")));
    let p = plan_gateway(&w, &k, now());
    let f = ir(&p, "shop").rules[0].features.as_deref().unwrap();
    let Some(AuthenticationIr::Basic(b)) = &f.authentication else {
        panic!()
    };
    assert_eq!(b.user_header.as_deref(), Some("x-user"));
    let (kind, _) = p.snapshot.as_ref().unwrap().object(&b.users).unwrap();
    assert_eq!(kind, ObjectKind::GwBasicUsers);
    assert!(!format!("{p:?}").contains("apr1"));
    sealed_valid(&p);
}

#[test]
fn an_external_service_is_resolved_and_may_be_reached() {
    let (mut w, k) = shop_world();
    let spec = ask(json!({"signInUrl": "/oauth2/start", "responseHeaders": ["X-User"]}));
    policy(&mut w, "ask", OLD, shop(Some("api")), spec);
    let p = plan_gateway(&w, &k, now());
    let rules = &ir(&p, "shop").rules;
    assert!(rules[1].features.is_none());
    let Some(AuthenticationIr::External(e)) = &rules[0].features.as_ref().unwrap().authentication
    else {
        panic!()
    };
    assert!(matches!(e.target, HttpTargetIr::Service { .. }));
    assert_eq!((e.path.as_str(), e.timeout_ms), ("/", 5000));
    assert_eq!(e.response_headers, ["x-user"]);
    assert!(status(&p, "ask", types::ACCEPTED).status);
    sealed_valid(&p);
}

#[test]
fn sessions_stay_with_the_endpoints_of_the_service() {
    let (mut w, k) = shop_world();
    let affinity = json!({"sessionAffinity": {"maxAgeSeconds": 3600, "sameSite": "Strict"}});
    policy(&mut w, "stay", OLD, shop(Some("api")), affinity);
    let echo = NsName::new(NS, "echo");
    assert_eq!(w.direct_backends(), BTreeSet::from([echo.clone()]));
    let port = w.services[&echo].ports[0].name.clone().unwrap_or_default();
    let pods: BTreeSet<std::net::SocketAddr> = ["10.1.0.1:80", "10.1.0.2:80"]
        .map(|a| a.parse().unwrap())
        .into();
    w.endpoints = BTreeMap::from([(echo, BTreeMap::from([(port, pods.clone())]))]);
    let p = plan_gateway(&w, &k, now());
    let rules = &ir(&p, "shop").rules;
    let addresses = |rule: usize| {
        let HttpActionIr::Forward { backends } = &rules[rule].action else {
            panic!()
        };
        let HttpTargetIr::Service { endpoints, .. } = &backends[0].target else {
            panic!()
        };
        let (_, bytes) = p.snapshot.as_ref().unwrap().object(endpoints).unwrap();
        let ep: fastwaf_gw_model::ir::EndpointsIr = serde_json::from_slice(bytes).unwrap();
        ep.addresses.into_iter().collect::<BTreeSet<_>>()
    };
    assert_eq!(addresses(0), pods);
    assert_ne!(
        addresses(1),
        pods,
        "the other rule keeps the cluster address"
    );
    let a = rules[0].features.as_ref().unwrap().session_affinity.clone();
    let a = a.unwrap();
    assert!(a.cookie_name.starts_with("fastwaf-affinity-"), "{a:?}");
    assert_ne!(a.key, fastwaf_core::Digest::sha256(b""));
    assert_eq!(a.max_age_seconds, Some(3600));
    sealed_valid(&p);
}
