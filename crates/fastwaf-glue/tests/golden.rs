//! Golden YAML of every generator for representative inputs (`UPDATE_GOLDEN=1` rewrites).

mod common;

use common::*;
use fastwaf_core::{BindingKey, RouteKind};
use fastwaf_glue::envoy_gateway::EnvoyGatewayGlue;
use fastwaf_glue::istio::IstioGlue;
use fastwaf_glue::kgateway::KgatewayGlue;
use fastwaf_glue::traefik::{TraefikGlue, attachment_patch};
use fastwaf_glue::{
    DataPlaneEndpoint, GatewayGlueInput, GlueGenerator, GlueInput, GlueOutput, GlueSettings,
    GlueTarget, IstioTlsMode, TargetRef, codes, reference_grants,
};
use kube::core::DynamicObject;
use serde_json::json;

fn objects_with_grants(dp: &DataPlaneEndpoint, out: &GlueOutput) -> Vec<DynamicObject> {
    let mut objects = out.objects.clone();
    objects.extend(reference_grants(dp, out.reference_grants.clone()));
    objects
}

fn generate(g: &dyn GlueGenerator, input: &GlueInput) -> GlueOutput {
    g.generate(input).expect("glue generates")
}

fn public_gateway_input(max_body_bytes: u64) -> GatewayGlueInput {
    GatewayGlueInput {
        namespace: "infra".into(),
        name: "public".into(),
        max_body_bytes,
        user_listener_policy: None,
        user_backend_traffic_policy: false,
    }
}

fn route(ns: &str, name: &str, rule: Option<u32>) -> BindingKey {
    BindingKey::Route {
        kind: RouteKind::HttpRoute,
        namespace: ns.into(),
        name: name.into(),
        rule,
    }
}

fn glue(ns: &str, name: &str) -> BindingKey {
    BindingKey::Glue {
        namespace: ns.into(),
        name: name.into(),
    }
}

fn has_warning(out: &GlueOutput, code: &str) -> bool {
    out.warnings.iter().any(|w| w.code == code)
}

#[test]
fn envoy_gateway() {
    let g = EnvoyGatewayGlue::default();
    let dp = DataPlaneEndpoint::default();

    let input = route_level_input(settings_2mi());
    let out = generate(&g, &input);
    assert_eq!(
        out.binding_keys,
        vec![
            route("shop", "orders", None),
            route("shop", "orders-admin", Some(2))
        ]
    );
    assert_eq!(out.reference_grants.len(), 1);
    assert!(out.warnings.is_empty());
    check_golden(
        "envoy-gateway/route-level.yaml",
        &objects_with_grants(&dp, &out),
    );

    let input = gateway_level_input(settings_2mi());
    let out = generate(&g, &input);
    assert_eq!(
        out.binding_keys,
        vec![
            route("infra", "status", None),
            route("shop", "catalog", None),
            route("shop", "orders", None)
        ]
    );
    let gw = g
        .generate_gateway(&public_gateway_input(2 * 1024 * 1024))
        .unwrap();
    assert!(gw.warnings.is_empty());
    let mut objects = objects_with_grants(&dp, &out);
    objects.extend(gw.objects);
    check_golden("envoy-gateway/gateway-level.yaml", &objects);

    let out = generate(&g, &route_level_input(fail_open()));
    check_golden(
        "envoy-gateway/fail-open.yaml",
        &objects_with_grants(&dp, &out),
    );

    let out = generate(&g, &route_level_input(shadow()));
    assert!(has_warning(&out, codes::SHADOW_STREAMED));
    check_golden("envoy-gateway/shadow.yaml", &objects_with_grants(&dp, &out));

    let out = generate(&g, &route_level_input(large_body()));
    let gw = g
        .generate_gateway(&public_gateway_input(16 * 1024 * 1024))
        .unwrap();
    let mut objects = objects_with_grants(&dp, &out);
    objects.extend(gw.objects);
    check_golden("envoy-gateway/large-body.yaml", &objects);

    let out = generate(&g, &same_namespace_input());
    assert!(out.reference_grants.is_empty());
    check_golden("envoy-gateway/same-namespace.yaml", &out.objects);
}

#[test]
fn kgateway() {
    let g = KgatewayGlue {
        cross_namespace_backend: true,
    };
    let dp = DataPlaneEndpoint::default();

    let out = generate(&g, &route_level_input(settings_2mi()));
    assert_eq!(out.binding_keys, vec![glue("shop", "fastwaf-orders-api")]);
    assert!(!has_warning(&out, codes::SECTION_NAME_WIDENED));
    check_golden("kgateway/route-level.yaml", &objects_with_grants(&dp, &out));

    let out = generate(&g, &gateway_level_input(settings_2mi()));
    assert_eq!(out.binding_keys, vec![glue("infra", "fastwaf-edge-policy")]);
    let gw = g
        .generate_gateway(&public_gateway_input(2 * 1024 * 1024))
        .unwrap();
    let mut objects = objects_with_grants(&dp, &out);
    objects.extend(gw.objects);
    check_golden("kgateway/gateway-level.yaml", &objects);

    let out = generate(&g, &route_level_input(fail_open()));
    check_golden("kgateway/fail-open.yaml", &objects_with_grants(&dp, &out));

    let out = generate(&g, &route_level_input(shadow()));
    assert!(has_warning(&out, codes::SHADOW_UNSUPPORTED));
    check_golden("kgateway/shadow.yaml", &objects_with_grants(&dp, &out));

    let out = generate(&g, &route_level_input(large_body()));
    let gw = g
        .generate_gateway(&public_gateway_input(16 * 1024 * 1024))
        .unwrap();
    let mut objects = objects_with_grants(&dp, &out);
    objects.extend(gw.objects);
    check_golden("kgateway/large-body.yaml", &objects);

    let out = generate(&KgatewayGlue::default(), &same_namespace_input());
    assert!(out.reference_grants.is_empty());
    check_golden("kgateway/same-namespace.yaml", &out.objects);

    let out = g.generate_data_plane(&dp);
    assert!(has_warning(&out, codes::ACTIVE_HEALTH_UNSUPPORTED));
    check_golden("kgateway/data-plane.yaml", &out.objects);
}

#[test]
fn istio() {
    let g = IstioGlue;
    let dp = DataPlaneEndpoint::default();

    let out = generate(&g, &gateway_level_input(settings_2mi()));
    assert_eq!(out.binding_keys, vec![glue("infra", "fastwaf-edge-policy")]);
    assert!(out.reference_grants.is_empty());
    check_golden("istio/gateway-level.yaml", &out.objects);

    let listener = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![public_https_listener()],
        },
        settings_2mi(),
        dp.clone(),
    );
    check_golden(
        "istio/listener-level.yaml",
        &generate(&g, &listener).objects,
    );

    let multi = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![
                public_gateway(),
                TargetRef::gateway("internal", vec![attached("infra", "status")]),
            ],
        },
        settings_2mi(),
        dp.clone(),
    );
    let out = generate(&g, &multi);
    assert_eq!(
        out.binding_keys,
        vec![
            glue("infra", "fastwaf-edge-policy-internal"),
            glue("infra", "fastwaf-edge-policy-public")
        ]
    );
    check_golden("istio/multi-gateway.yaml", &out.objects);

    let out = generate(&g, &gateway_level_input(fail_open()));
    check_golden("istio/fail-open.yaml", &out.objects);

    let out = generate(&g, &gateway_level_input(shadow()));
    assert!(has_warning(&out, codes::SHADOW_STREAMED));
    check_golden("istio/shadow.yaml", &out.objects);

    let out = generate(&g, &gateway_level_input(large_body()));
    check_golden("istio/large-body.yaml", &out.objects);

    check_golden("istio/data-plane.yaml", &g.generate_data_plane(&dp).objects);
}

#[test]
fn traefik() {
    let g = TraefikGlue::default();

    let out = generate(&g, &route_level_input(settings_2mi()));
    assert_eq!(out.binding_keys, vec![glue("shop", "fastwaf-orders-api")]);
    assert!(out.reference_grants.is_empty());
    check_golden("traefik/route-level-body.yaml", &out.objects);

    let headers_only = GlueSettings {
        request_body: false,
        ..settings_2mi()
    };
    let out = generate(&g, &route_level_input(headers_only));
    let fa = &out.objects[0].data["spec"]["forwardAuth"];
    assert!(fa.get("forwardBody").is_none() && fa.get("maxBodySize").is_none());
    check_golden("traefik/route-level-headers-only.yaml", &out.objects);

    let out = generate(&g, &gateway_level_input(settings_2mi()));
    assert_eq!(
        out.binding_keys,
        vec![
            glue("infra", "fastwaf-edge-policy"),
            glue("shop", "fastwaf-edge-policy")
        ]
    );
    let shop = &out.objects[1];
    assert_eq!(shop.metadata.namespace.as_deref(), Some("shop"));
    assert!(shop.metadata.owner_references.is_none());
    assert!(out.objects[0].metadata.owner_references.is_some());
    check_golden("traefik/gateway-level.yaml", &out.objects);

    let out = generate(&g, &route_level_input(large_body()));
    check_golden("traefik/large-body.yaml", &out.objects);

    let route: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "orders-admin", "namespace": "shop", "resourceVersion": "4711"},
        "spec": {
            "parentRefs": [{"name": "public", "namespace": "infra"}],
            "hostnames": ["shop.example.com"],
            "rules": [
                {"matches": [{"path": {"type": "PathPrefix", "value": "/admin"}}],
                 "backendRefs": [{"name": "orders-admin", "port": 8080}]},
                {"name": "reports",
                 "matches": [{"path": {"type": "PathPrefix", "value": "/admin/reports"}}],
                 "filters": [{"type": "RequestHeaderModifier",
                              "requestHeaderModifier": {"set": [{"name": "x-team", "value": "orders"}]}}],
                 "backendRefs": [{"name": "orders-admin", "port": 8080}]},
                {"name": "bulk-import",
                 "matches": [{"path": {"type": "PathPrefix", "value": "/admin/import"}}],
                 "backendRefs": [{"name": "orders-import", "port": 8080}]}
            ]
        }
    }))
    .unwrap();
    let patch = attachment_patch(&route, "fastwaf-orders-api", Some(&[1, 2]))
        .unwrap()
        .expect("filter added");
    let applied: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "orders-admin", "namespace": "shop"},
        "spec": patch.data["spec"].clone(),
    }))
    .unwrap();
    assert!(
        attachment_patch(&applied, "fastwaf-orders-api", Some(&[1, 2]))
            .unwrap()
            .is_none()
    );
    check_golden("traefik/httproute-patch.yaml", &[patch]);
}

#[test]
fn envoy_gateway_tls() {
    let g = EnvoyGatewayGlue::default();

    let dp = tls_data_plane(true, true, IstioTlsMode::Mutual);
    let out = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), dp.clone()),
    );
    assert!(has_warning(&out, codes::TLS_ACTIVE_HEALTH_DROPPED));
    assert!(!has_warning(&out, codes::TLS_SERVICE_BACKEND));
    assert!(has_warning(&out, codes::TLS_EG_CLIENT_CERT_UNDELIVERED));
    let entry = &out.objects[0].data["spec"]["extProc"][0];
    assert_eq!(
        entry["backendRefs"][0],
        json!({"group": "gateway.envoyproxy.io", "kind": "Backend", "name": "fastwaf-dataplane", "namespace": "fastwaf-system"})
    );
    let hc = &entry["backendSettings"]["healthCheck"];
    assert!(hc.get("active").is_none() && hc.get("passive").is_some());
    let objects = objects_with_grants(&dp, &out);
    let grant = objects.last().unwrap();
    assert_eq!(
        grant.data["spec"]["to"],
        json!([
            {"group": "", "kind": "Service", "name": "fastwaf-dataplane"},
            {"group": "gateway.envoyproxy.io", "kind": "Backend", "name": "fastwaf-dataplane"}
        ])
    );
    check_golden("envoy-gateway/tls-backend.yaml", &objects);

    let server_only = tls_data_plane(true, false, IstioTlsMode::Mutual);
    let out = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), server_only),
    );
    assert!(!has_warning(&out, codes::TLS_EG_CLIENT_CERT_UNDELIVERED));

    let dp = tls_data_plane(false, true, IstioTlsMode::Mutual);
    let out = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), dp.clone()),
    );
    assert!(has_warning(&out, codes::TLS_SERVICE_BACKEND));
    assert!(has_warning(&out, codes::TLS_ACTIVE_HEALTH_DROPPED));
    assert_eq!(
        out.objects[0].data["spec"]["extProc"][0]["backendRefs"][0]["port"],
        9002
    );
    check_golden(
        "envoy-gateway/tls-service.yaml",
        &objects_with_grants(&dp, &out),
    );

    let no_health = EnvoyGatewayGlue {
        health_checks: false,
        ..EnvoyGatewayGlue::default()
    };
    let out = generate(
        &no_health,
        &with_data_plane(route_level_input(settings_2mi()), dp),
    );
    assert!(!has_warning(&out, codes::TLS_ACTIVE_HEALTH_DROPPED));
}

#[test]
fn kgateway_tls() {
    let g = KgatewayGlue {
        cross_namespace_backend: true,
    };
    let dp = tls_data_plane(true, true, IstioTlsMode::Mutual);
    let plain = generate(&g, &route_level_input(settings_2mi()));
    let tls = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), dp.clone()),
    );
    assert_eq!(
        plain.objects, tls.objects,
        "per-policy glue does not change"
    );
    assert!(tls.warnings.is_empty());

    let out = g.generate_data_plane(&dp);
    let t = &out.objects[0].data["spec"]["tls"];
    assert_eq!(t["secretRef"]["name"], "fastwaf-gateway-client");
    assert_eq!(t["sni"], "fastwaf-dataplane.fastwaf-system.svc");
    assert!(t.get("simpleTLS").is_none());
    check_golden("kgateway/tls-data-plane.yaml", &out.objects);

    let out = g.generate_data_plane(&tls_data_plane(true, false, IstioTlsMode::Mutual));
    assert_eq!(out.objects[0].data["spec"]["tls"]["simpleTLS"], true);
    check_golden("kgateway/tls-simple-data-plane.yaml", &out.objects);
}

#[test]
fn istio_tls() {
    let g = IstioGlue;
    let dp = tls_data_plane(true, true, IstioTlsMode::Mutual);
    let plain = generate(&g, &gateway_level_input(settings_2mi()));
    let tls = generate(
        &g,
        &with_data_plane(gateway_level_input(settings_2mi()), dp.clone()),
    );
    assert_eq!(
        plain.objects, tls.objects,
        "the EnvoyFilter does not change"
    );

    let tls_of = |dp: &DataPlaneEndpoint| {
        g.generate_data_plane(dp).objects[0].data["spec"]["trafficPolicy"]["tls"].clone()
    };
    assert_eq!(tls_of(&dp)["mode"], "MUTUAL");
    assert_eq!(tls_of(&dp)["credentialName"], "fastwaf-gateway-client");
    check_golden(
        "istio/tls-mutual-data-plane.yaml",
        &g.generate_data_plane(&dp).objects,
    );

    let simple = tls_data_plane(true, false, IstioTlsMode::Mutual);
    assert_eq!(tls_of(&simple)["mode"], "SIMPLE");
    check_golden(
        "istio/tls-simple-data-plane.yaml",
        &g.generate_data_plane(&simple).objects,
    );

    let mesh = tls_data_plane(true, true, IstioTlsMode::IstioMutual);
    assert_eq!(tls_of(&mesh), json!({"mode": "ISTIO_MUTUAL"}));
    check_golden(
        "istio/tls-istio-mutual-data-plane.yaml",
        &g.generate_data_plane(&mesh).objects,
    );
}

#[test]
fn traefik_tls() {
    let g = TraefikGlue::default();
    let dp = tls_data_plane(true, true, IstioTlsMode::Mutual);
    let out = generate(
        &g,
        &with_data_plane(gateway_level_input(settings_2mi()), dp.clone()),
    );
    assert!(out.warnings.is_empty());
    for o in &out.objects {
        let fa = &o.data["spec"]["forwardAuth"];
        let ns = o.metadata.namespace.as_deref().unwrap();
        assert_eq!(
            fa["address"],
            format!(
                "https://fastwaf-dataplane.fastwaf-system.svc:8081/v1/check/{ns}/fastwaf-edge-policy"
            )
        );
        assert_eq!(
            fa["tls"],
            json!({"caSecret": "fastwaf-gateway-client", "certSecret": "fastwaf-gateway-client"})
        );
    }
    check_golden("traefik/tls-gateway-level.yaml", &out.objects);

    let mut no_cert = tls_data_plane(true, false, IstioTlsMode::Mutual);
    let out = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), no_cert.clone()),
    );
    assert_eq!(
        out.objects[0].data["spec"]["forwardAuth"]["tls"],
        json!({"caSecret": "fastwaf-gateway-client"})
    );
    check_golden("traefik/tls-no-client-certificate.yaml", &out.objects);

    if let Some(t) = no_cert.tls.as_mut() {
        t.server_name = "waf.example.com".into();
    }
    let out = generate(
        &g,
        &with_data_plane(route_level_input(settings_2mi()), no_cert),
    );
    assert!(has_warning(&out, codes::TLS_SERVER_NAME_IGNORED));
}

#[test]
fn no_stale_golden_files() {
    let root = golden_dir();
    let mut found = Vec::new();
    for gw in std::fs::read_dir(&root).unwrap() {
        let gw = gw.unwrap().path();
        for f in std::fs::read_dir(&gw).unwrap() {
            let f = f.unwrap().path();
            found.push(
                f.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    found.sort();
    let mut expected: Vec<String> = GOLDEN_CASES.iter().map(|s| s.to_string()).collect();
    expected.sort();
    assert_eq!(found, expected);
}
