//! Route-level policies on Istio Gateways.

use fastwaf_core::Mode;
use fastwaf_ir::{EnvoyRouteIr, RoutePolicyIr};

use super::*;
use crate::crd::FailureModeSpec;

fn mode(m: ModeSpec) -> PolicySettings {
    PolicySettings {
        mode: Some(m),
        ..Default::default()
    }
}

fn fail(f: FailureModeSpec) -> PolicySettings {
    PolicySettings {
        failure_mode: Some(f),
        ..Default::default()
    }
}

fn route_policy(
    ns: &str,
    route: &str,
    rule: Option<&str>,
    s: PolicySettings,
) -> crate::model::PolicyView {
    policy(ns, route, 5, vec![target("HTTPRoute", route, rule)], s)
}

fn edge(s: PolicySettings) -> crate::model::PolicyView {
    policy(
        "infra",
        "edge",
        1,
        vec![target("Gateway", "public", None)],
        s,
    )
}

fn hosts(w: &mut World, name: &str, hosts: &[&str]) {
    for r in w.routes.values_mut().filter(|r| r.key.name == name) {
        r.hostnames = hosts.iter().map(|h| (*h).to_owned()).collect();
    }
}

fn section(w: &mut World, name: &str, listener: &str) {
    for r in w.routes.values_mut().filter(|r| r.key.name == name) {
        r.parent_refs[0].section_name = Some(listener.into());
        r.parents_status[0].parent = r.parent_refs[0].clone();
    }
}

/// Turns the only route into a GRPCRoute.
fn as_grpc(w: &mut World) {
    let (key, mut view) = w.routes.pop_first().unwrap();
    view.key = RouteKey {
        kind: RouteKind::GrpcRoute,
        ..key
    };
    w.routes.insert(view.key.clone(), view);
}

fn bindings(plan: &Plan) -> Vec<&GlueBindingIr> {
    plan.bindings
        .glue
        .iter()
        .filter(|g| g.gateway_kind == GatewayKind::Istio)
        .collect()
}

fn named<'a>(b: &'a GlueBindingIr, name: &str) -> Vec<&'a EnvoyRouteIr> {
    b.envoy_routes.iter().filter(|r| r.name == name).collect()
}

fn policy_of(objects: &crate::build::Objects, r: &EnvoyRouteIr) -> PolicyIr {
    match r.policy {
        RoutePolicyIr::Policy(d) => ir(objects, &d),
        other => panic!("{other:?}"),
    }
}

fn filters(plan: &Plan) -> Vec<Value> {
    plan.glue_objects
        .iter()
        .filter(|o| o.types.as_ref().unwrap().kind == "EnvoyFilter")
        .flat_map(|o| o.data["spec"]["configPatches"].as_array().unwrap().clone())
        .filter(|p| p["applyTo"] == "HTTP_FILTER")
        .map(|p| p["patch"]["value"]["typed_config"].clone())
        .collect()
}

fn issues(plan: &Plan, ns: &str, name: &str) -> Vec<Issue> {
    plan.issues
        .get(&PolicyKey::new(ns, name))
        .into_iter()
        .flat_map(|m| m.values().flatten().cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn routes_and_rules_have_their_own_policies() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None, Some("pay")], true, ISTIO);
    add_route(&mut w, "shop", "plain", &[None], true, ISTIO);
    hosts(&mut w, "orders", &["shop.example.com"]);
    w.policies = vec![
        edge(mode(ModeSpec::Monitor)),
        route_policy("shop", "orders", None, mode(ModeSpec::Strict)),
        policy(
            "shop",
            "pay",
            6,
            vec![target("HTTPRoute", "orders", Some("pay"))],
            body("2Mi"),
        ),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert!(
        plan.issues.values().all(BTreeMap::is_empty),
        "{:?}",
        plan.issues
    );

    let b = bindings(&plan);
    assert_eq!(b.len(), 1);
    assert_eq!(
        (b[0].name.as_str(), b[0].gateway.as_deref()),
        ("fastwaf-public", Some("public"))
    );
    assert_eq!(ir(&objects, &b[0].policy.unwrap()).mode, Mode::Monitor);
    let names: Vec<&str> = b[0].envoy_routes.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        ["pay", "shop.orders.0"],
        "plain runs the policy of the Gateway"
    );

    let whole = named(b[0], "shop.orders.0")[0];
    assert_eq!(policy_of(&objects, whole).mode, Mode::Strict);
    assert_eq!(whole.listeners, ["http", "https"]);
    assert_eq!(whole.hosts, ["shop.example.com"]);
    assert_eq!(whole.route.as_ref().unwrap().rule, Some(0));
    let pay = policy_of(&objects, named(b[0], "pay")[0]);
    assert_eq!(
        (pay.mode, pay.body.max_body_bytes),
        (Mode::Strict, 2 * 1024 * 1024)
    );

    let contents = plan
        .snapshot_contents(&objects, UnmappedAction::Baseline, None)
        .unwrap();
    for d in b[0].policy_digests() {
        assert!(contents.objects.contains_key(d));
    }
    for p in [("infra", "edge"), ("shop", "orders"), ("shop", "pay")] {
        let c = &plan.contributions[&PolicyKey::new(p.0, p.1)];
        assert!(c.values().any(|d| !d.is_empty()), "{p:?}");
    }
    assert_eq!(filters(&plan).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_without_a_policy_serves_the_routes_that_have_one() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    add_route(&mut w, "shop", "plain", &[None], true, ISTIO);
    w.policies = vec![route_policy("shop", "orders", None, mode(ModeSpec::Strict))];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let b = bindings(&plan);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].policy, None, "other names run the unmapped action");
    assert_eq!(
        policy_of(&objects, named(b[0], "shop.orders.0")[0]).mode,
        Mode::Strict
    );
    assert_eq!(
        named(b[0], "shop.plain.0")[0].policy,
        RoutePolicyIr::NoPolicy
    );
    assert_eq!(filters(&plan).len(), 1);
}

/// `other/thief` names a rule like the generated name of `shop/orders`.
fn same_name_world(host: &str) -> World {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    add_route(
        &mut w,
        "other",
        "thief",
        &[Some("shop.orders.0")],
        true,
        ISTIO,
    );
    hosts(&mut w, "orders", &["shop.example.com"]);
    hosts(&mut w, "thief", &[host]);
    w
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_on_another_host_is_another_route() {
    let mut w = same_name_world("other.example.com");
    w.policies = vec![route_policy("shop", "orders", None, mode(ModeSpec::Strict))];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert!(
        plan.issues.values().all(BTreeMap::is_empty),
        "{:?}",
        plan.issues
    );
    let b = bindings(&plan);
    let same = named(b[0], "shop.orders.0");
    assert_eq!(same.len(), 2);
    for r in same {
        match r.hosts[0].as_str() {
            "shop.example.com" => assert_eq!(policy_of(&objects, r).mode, Mode::Strict),
            "other.example.com" => assert_eq!(r.policy, RoutePolicyIr::NoPolicy),
            h => panic!("{h}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_that_share_a_name_and_a_host_are_refused_when_their_policies_differ() {
    let mut w = same_name_world("shop.example.com");
    w.policies = vec![
        edge(mode(ModeSpec::EnforceKnown)),
        route_policy("shop", "orders", None, mode(ModeSpec::Strict)),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let b = bindings(&plan);
    let shared = named(b[0], "shop.orders.0");
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].route, None);
    let refusal = policy_of(&objects, shared[0]);
    assert_eq!(refusal.static_rules[0].name, AMBIGUOUS_NAME_RULE);
    assert_eq!(refusal.mode, Mode::Strict);
    let found = issues(&plan, "shop", "orders");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].reason, "AmbiguousRoute");
    for part in [
        "HTTPRoute shop/orders rule 0",
        "HTTPRoute other/thief rule 0",
        "\"shop.orders.0\"",
        "host shop.example.com",
        "denies",
    ] {
        assert!(
            found[0].message.contains(part),
            "{part}: {}",
            found[0].message
        );
    }
    assert!(issues(&plan, "infra", "edge").is_empty());
    assert!(
        plan.warnings[&PolicyKey::new("infra", "edge")]
            .iter()
            .any(|m| m.contains("one route name"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_name_blocks_nothing_when_no_policy_does() {
    let mut w = same_name_world("shop.example.com");
    w.policies = vec![route_policy(
        "shop",
        "orders",
        None,
        mode(ModeSpec::Monitor),
    )];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let refusal = policy_of(&objects, named(bindings(&plan)[0], "shop.orders.0")[0]);
    assert_eq!(refusal.static_rules[0].name, AMBIGUOUS_NAME_RULE);
    assert_eq!(refusal.mode, Mode::Monitor);
    assert!(
        issues(&plan, "shop", "orders")[0]
            .message
            .contains("only logged")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_name_with_one_policy_is_no_conflict() {
    let mut w = same_name_world("shop.example.com");
    w.policies = vec![edge(mode(ModeSpec::Strict))];
    let (plan, _) = run(&w, RouteAttachment::Manual).await;
    assert!(plan.issues.values().all(BTreeMap::is_empty));
    assert!(bindings(&plan)[0].envoy_routes.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_the_gateway_did_not_accept_claims_no_name() {
    let mut w = same_name_world("shop.example.com");
    for r in w.routes.values_mut().filter(|r| r.key.name == "thief") {
        r.parents_status[0].accepted = false;
    }
    w.policies = vec![route_policy("shop", "orders", None, mode(ModeSpec::Strict))];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert!(
        plan.issues.values().all(BTreeMap::is_empty),
        "{:?}",
        plan.issues
    );
    let r = named(bindings(&plan)[0], "shop.orders.0");
    assert_eq!(policy_of(&objects, r[0]).mode, Mode::Strict);
}

#[tokio::test(flavor = "multi_thread")]
async fn overrides_of_the_gateway_hold_on_routes() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "app", "orders", &[None], true, ISTIO);
    w.policies = vec![
        overrides_only(
            "infra",
            "edge",
            1,
            vec![target("Gateway", "public", None)],
            mode(ModeSpec::Strict),
        ),
        route_policy(
            "app",
            "orders",
            None,
            PolicySettings {
                mode: Some(ModeSpec::Monitor),
                ..body("2Mi")
            },
        ),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let p = policy_of(&objects, named(bindings(&plan)[0], "app.orders.0")[0]);
    assert_eq!(
        (p.mode, p.body.max_body_bytes),
        (Mode::Strict, 2 * 1024 * 1024)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn one_filter_takes_the_strictest_settings_of_its_routes() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    add_route(&mut w, "shop", "bulk", &[None], true, ISTIO);
    w.policies = vec![
        edge(fail(FailureModeSpec::FailOpen)),
        route_policy("shop", "orders", None, fail(FailureModeSpec::FailClosed)),
        route_policy("shop", "bulk", None, body("16Mi")),
    ];
    let (plan, _) = run(&w, RouteAttachment::Manual).await;
    let f = filters(&plan);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["failure_mode_allow"], false);
    assert!(
        plan.warnings[&PolicyKey::new("infra", "edge")]
            .iter()
            .any(|m| m.contains("failOpen does not hold")),
        "{:?}",
        plan.warnings
    );
    assert!(
        buffer_issue(&plan, "shop", "bulk")
            .unwrap()
            .contains("ceiling 4194304")
    );
    let limit = plan
        .glue_objects
        .iter()
        .find(|o| o.types.as_ref().unwrap().kind == "EnvoyFilter")
        .unwrap()
        .data["spec"]["configPatches"][1]["patch"]["value"]["per_connection_buffer_limit_bytes"]
        .as_u64()
        .unwrap();
    assert_eq!(limit, 5 * 1024 * 1024, "4Mi ceiling + 1Mi headroom");

    w.policies = vec![
        edge(fail(FailureModeSpec::FailOpen)),
        route_policy("shop", "orders", None, fail(FailureModeSpec::FailOpen)),
    ];
    let (plan, _) = run(&w, RouteAttachment::Manual).await;
    assert_eq!(filters(&plan)[0]["failure_mode_allow"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn listener_policies_reach_the_routes_of_their_listener_only() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    add_route(&mut w, "shop", "open", &[None], true, ISTIO);
    section(&mut w, "open", "http");
    w.policies = vec![
        policy(
            "infra",
            "tls",
            1,
            vec![target("Gateway", "public", Some("https"))],
            mode(ModeSpec::Strict),
        ),
        route_policy("shop", "orders", None, body("2Mi")),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert!(
        plan.issues.values().all(BTreeMap::is_empty),
        "{:?}",
        plan.issues
    );
    let b = bindings(&plan);
    let names: Vec<&str> = b.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "fastwaf-public-http-334a003e",
            "fastwaf-public-https-4bdcd02e"
        ]
    );
    assert_eq!(b[0].policy, None);
    let on = |i: usize| policy_of(&objects, named(b[i], "shop.orders.0")[0]).mode;
    assert_eq!((on(0), on(1)), (Mode::EnforceKnown, Mode::Strict));
    assert_eq!(
        named(b[0], "shop.open.0")[0].policy,
        RoutePolicyIr::NoPolicy
    );
    assert!(named(b[1], "shop.open.0").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn listeners_on_one_port_keep_their_policies() {
    let mut w = world_with(ISTIO);
    let gw = w
        .gateways
        .get_mut(&("infra".to_owned(), "public".to_owned()))
        .unwrap();
    gw.listeners = vec![
        ListenerView::open("a", 443, "HTTPS"),
        ListenerView::open("b", 443, "HTTPS"),
    ];
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    w.policies = vec![
        policy(
            "infra",
            "a",
            1,
            vec![target("Gateway", "public", Some("a"))],
            mode(ModeSpec::Monitor),
        ),
        policy(
            "infra",
            "b",
            2,
            vec![target("Gateway", "public", Some("b"))],
            mode(ModeSpec::Strict),
        ),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let b = bindings(&plan);
    assert_eq!(b.len(), 1);
    assert_eq!(ir(&objects, &b[0].policy.unwrap()).mode, Mode::Monitor);
    let r = named(b[0], "shop.orders.0");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].listeners, ["b"]);
    assert_eq!(policy_of(&objects, r[0]).mode, Mode::Strict);
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_routes_are_known_as_such() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "calls", &[None], true, ISTIO);
    as_grpc(&mut w);
    w.policies = vec![edge(mode(ModeSpec::Strict))];
    let (plan, _) = run(&w, RouteAttachment::Manual).await;
    let r = named(bindings(&plan)[0], "shop.calls.0");
    assert_eq!(r[0].policy, RoutePolicyIr::Binding);
    assert_eq!(r[0].route.as_ref().unwrap().kind, RouteKind::GrpcRoute);

    w.policies.push(policy(
        "shop",
        "calls",
        2,
        vec![target("GRPCRoute", "calls", None)],
        mode(ModeSpec::Monitor),
    ));
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    let r = named(bindings(&plan)[0], "shop.calls.0");
    assert_eq!(policy_of(&objects, r[0]).mode, Mode::Monitor);
}

/// The route also has an Envoy Gateway parent, whose table entry must not mix with Istio's.
#[tokio::test(flavor = "multi_thread")]
async fn istio_parents_stay_out_of_the_route_wide_binding() {
    let mut w = tenant_gateway_world(EG);
    w.classes.insert(
        "istio".into(),
        ClassView {
            name: "istio".into(),
            controller_name: ISTIO.into(),
        },
    );
    w.gateways
        .get_mut(&("app".to_owned(), "gw".to_owned()))
        .unwrap()
        .class = "istio".into();
    for r in w.routes.values_mut() {
        r.parents_status[1].controller_name = ISTIO.into();
    }
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert_eq!(
        ir(&objects, &plan.bindings.routes[0].policy).mode,
        Mode::Strict
    );
    let own = policy_of(&objects, named(bindings(&plan)[0], "app.orders.0")[0]);
    assert_eq!(own.mode, Mode::Monitor, "the tenant's own Gateway");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_gateways_bind_grpc_routes_too() {
    for (controller, extension) in [(EG, "EnvoyExtensionPolicy"), (KG, "TrafficPolicy")] {
        let mut w = world_with(controller);
        add_route(&mut w, "shop", "calls", &[None], true, controller);
        as_grpc(&mut w);
        w.policies = vec![policy(
            "shop",
            "calls",
            1,
            vec![target("GRPCRoute", "calls", None)],
            mode(ModeSpec::Strict),
        )];
        let (plan, objects) = run(&w, RouteAttachment::Manual).await;
        assert!(
            plan.issues.values().all(BTreeMap::is_empty),
            "{:?}",
            plan.issues
        );
        let r = &plan.bindings.routes[0];
        assert_eq!((r.kind, r.name.as_str()), (RouteKind::GrpcRoute, "calls"));
        assert_eq!(ir(&objects, &r.policy).mode, Mode::Strict);
        let glue = plan
            .glue_objects
            .iter()
            .find(|o| o.types.as_ref().unwrap().kind == extension)
            .unwrap();
        assert_eq!(glue.data["spec"]["targetRefs"][0]["kind"], "GRPCRoute");
        if controller == KG {
            let b = plan
                .bindings
                .glue
                .iter()
                .find(|g| g.gateway_kind == GatewayKind::Kgateway)
                .unwrap();
            assert_eq!(b.route_kind, Some(RouteKind::GrpcRoute));
        }
    }
}

/// Two listeners whose policies contradict each other do not refuse a route: every request is
/// known to come through one of them.
#[tokio::test(flavor = "multi_thread")]
async fn contradicting_listener_overrides_apply_per_listener() {
    let mut w = world_with(ISTIO);
    add_route(&mut w, "shop", "orders", &[None], true, ISTIO);
    let on = |listener: &str, m| {
        overrides_only(
            "infra",
            listener,
            1,
            vec![target("Gateway", "public", Some(listener))],
            mode(m),
        )
    };
    w.policies = vec![
        on("http", ModeSpec::Monitor),
        on("https", ModeSpec::Strict),
        route_policy("shop", "orders", None, body("2Mi")),
    ];
    let (plan, objects) = run(&w, RouteAttachment::Manual).await;
    assert!(
        plan.issues.values().all(BTreeMap::is_empty),
        "{:?}",
        plan.issues
    );
    assert!(plan.merge_errors.is_empty(), "{:?}", plan.merge_errors);
    let modes: Vec<Mode> = bindings(&plan)
        .iter()
        .map(|b| policy_of(&objects, named(b, "shop.orders.0")[0]).mode)
        .collect();
    assert_eq!(modes, [Mode::Monitor, Mode::Strict]);
}
