//! Generator behaviour beyond the golden files: §12 fallbacks, user-owned policies, input
//! validation, explicit defaults and the Traefik attachment patch.

mod common;

use std::time::Duration;

use common::*;
use fastwaf_core::{GatewayKind, RouteKind};
use fastwaf_glue::envoy_gateway::EnvoyGatewayGlue;
use fastwaf_glue::istio::IstioGlue;
use fastwaf_glue::kgateway::KgatewayGlue;
use fastwaf_glue::traefik::{STRIP_REGEX, TraefikGlue, attachment_patch, extension_ref_filter};
use fastwaf_glue::{
    DataPlaneEndpoint, GatewayGlueInput, GlueError, GlueGenerator, GlueInput, GlueSettings,
    GlueTarget, TargetRef, UserListenerPolicy, codes, community_generators,
};
use fastwaf_ir::BodyMode;
use kube::core::DynamicObject;
use serde_json::json;

fn gateway_input(user: Option<UserListenerPolicy>, user_btp: bool) -> GatewayGlueInput {
    GatewayGlueInput {
        namespace: "infra".into(),
        name: "public".into(),
        max_body_bytes: 2 * 1024 * 1024,
        user_listener_policy: user,
        user_backend_traffic_policy: user_btp,
    }
}

fn codes_of(w: &[fastwaf_core::Diagnostic]) -> Vec<&'static str> {
    w.iter().map(|d| d.code).collect()
}

#[test]
fn registry_covers_every_gateway() {
    let gens = community_generators();
    let kinds: Vec<GatewayKind> = gens.iter().map(|g| g.gateway_kind()).collect();
    assert_eq!(
        kinds,
        vec![
            GatewayKind::EnvoyGateway,
            GatewayKind::Kgateway,
            GatewayKind::Istio,
            GatewayKind::Traefik
        ]
    );
    for g in &gens {
        assert!(!g.controller_names().is_empty());
        assert!(!g.required_crds().is_empty());
        for crd in g.required_crds() {
            assert!(crd.api_version().contains('/'));
        }
    }
}

#[test]
fn eg_grpcroute_targets_bind_by_route_name_after_e4() {
    let input = GlueInput::new(
        GlueTarget {
            policy: shop_policy(),
            targets: vec![TargetRef::route(RouteKind::GrpcRoute, "orders-grpc")],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    let out = EnvoyGatewayGlue::default().generate(&input).unwrap();
    assert_eq!(
        out.binding_keys,
        vec![fastwaf_core::BindingKey::Route {
            kind: RouteKind::GrpcRoute,
            namespace: "shop".into(),
            name: "orders-grpc".into(),
            rule: None,
        }]
    );
    assert_eq!(
        out.objects[0].data["spec"]["targetRefs"][0]["kind"],
        "GRPCRoute"
    );
    assert_eq!(out.reference_grants.len(), 1);
}

#[test]
fn eg_writes_fail_mode_timeout_and_skips_response_explicitly() {
    let out = EnvoyGatewayGlue::default()
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap();
    let ep = &out.objects[0].data["spec"]["extProc"][0];
    assert_eq!(ep["failOpen"], false);
    assert_eq!(ep["messageTimeout"], "200ms");
    assert_eq!(ep["processingMode"]["allowModeOverride"], true);
    assert!(ep["processingMode"].get("response").is_none());
    assert!(ep.get("shadowMode").is_none());
    let targets = out.objects[0].data["spec"]["targetRefs"]
        .as_array()
        .unwrap();
    assert_eq!(targets[1]["sectionName"], "bulk-import");

    let resp = GlueSettings {
        response_headers: true,
        response_body: true,
        ..GlueSettings::default()
    };
    let out = EnvoyGatewayGlue::default()
        .generate(&route_level_input(resp))
        .unwrap();
    let pm = &out.objects[0].data["spec"]["extProc"][0]["processingMode"];
    assert_eq!(pm["response"]["body"], "BufferedPartial");

    let no_health = EnvoyGatewayGlue {
        health_checks: false,
        ..EnvoyGatewayGlue::default()
    };
    let out = no_health
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap();
    assert!(
        out.objects[0].data["spec"]["extProc"][0]
            .get("backendSettings")
            .is_none()
    );
}

#[test]
fn eg_shadow_streams_bodies() {
    let s = GlueSettings {
        shadow: true,
        response_body: true,
        ..GlueSettings::default()
    };
    let out = EnvoyGatewayGlue::default()
        .generate(&route_level_input(s))
        .unwrap();
    let ep = &out.objects[0].data["spec"]["extProc"][0];
    assert_eq!(ep["shadowMode"], true);
    assert_eq!(ep["processingMode"]["request"]["body"], "Streamed");
    assert_eq!(ep["processingMode"]["response"]["body"], "Streamed");
    assert_eq!(codes_of(&out.warnings), vec![codes::SHADOW_STREAMED]);

    let streamed = GlueSettings {
        shadow: true,
        body_mode: BodyMode::Streamed,
        ..GlueSettings::default()
    };
    let out = EnvoyGatewayGlue::default()
        .generate(&route_level_input(streamed))
        .unwrap();
    assert!(out.warnings.is_empty());
}

#[test]
fn eg_user_policies_replace_gateway_objects() {
    let g = EnvoyGatewayGlue::default();
    let small = UserListenerPolicy {
        namespace: "infra".into(),
        name: "tuning".into(),
        buffer_limit_bytes: Some(1024 * 1024),
    };
    let out = g
        .generate_gateway(&gateway_input(Some(small), true))
        .unwrap();
    assert!(out.objects.is_empty());
    assert_eq!(
        codes_of(&out.warnings),
        vec![
            codes::USER_POLICY_PRESENT,
            codes::BUFFER_LIMIT_TOO_SMALL,
            codes::USER_POLICY_PRESENT
        ]
    );

    let unset = UserListenerPolicy {
        namespace: "infra".into(),
        name: "tuning".into(),
        buffer_limit_bytes: None,
    };
    let out = g
        .generate_gateway(&gateway_input(Some(unset), false))
        .unwrap();
    assert!(codes_of(&out.warnings).contains(&codes::BUFFER_LIMIT_TOO_SMALL));
    assert_eq!(out.objects.len(), 1);
    assert_eq!(
        out.objects[0].types.as_ref().unwrap().kind,
        "BackendTrafficPolicy"
    );

    let big = UserListenerPolicy {
        namespace: "infra".into(),
        name: "tuning".into(),
        buffer_limit_bytes: Some(4 * 1024 * 1024),
    };
    let out = g
        .generate_gateway(&gateway_input(Some(big), false))
        .unwrap();
    assert_eq!(codes_of(&out.warnings), vec![codes::USER_POLICY_PRESENT]);

    let off = EnvoyGatewayGlue {
        request_id_headers: false,
        local_error_override: false,
        health_checks: true,
    };
    let out = off.generate_gateway(&gateway_input(None, false)).unwrap();
    assert_eq!(out.objects.len(), 1);
    assert!(out.objects[0].data["spec"].get("headers").is_none());
    assert_eq!(
        out.objects[0].data["spec"]["connection"]["bufferLimit"],
        "3Mi"
    );
}

#[test]
fn kgateway_cross_namespace_is_unsupported_until_k2() {
    let err = KgatewayGlue::default()
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap_err();
    assert!(matches!(err, GlueError::Unsupported { .. }));
    let out = KgatewayGlue {
        cross_namespace_backend: true,
    }
    .generate(&route_level_input(GlueSettings::default()))
    .unwrap();
    assert_eq!(out.reference_grants.len(), 1);
    assert_eq!(out.reference_grants[0].kind, "GatewayExtension");
}

#[test]
fn kgateway_writes_explicit_modes_and_widens_rule_targets() {
    let g = KgatewayGlue {
        cross_namespace_backend: true,
    };
    let out = g
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap();
    let ep = &out.objects[0].data["spec"]["extProc"];
    assert_eq!(ep["failOpen"], false);
    assert_eq!(ep["messageTimeout"], "200ms");
    assert_eq!(ep["processingMode"]["responseHeaderMode"], "SKIP");
    assert_eq!(ep["processingMode"]["requestBodyMode"], "BUFFERED_PARTIAL");
    assert_eq!(ep["processingMode"]["responseBodyMode"], "NONE");
    assert_eq!(ep["allowProcessingModeOverride"], true);
    let targets = out.objects[1].data["spec"]["targetRefs"]
        .as_array()
        .unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets.iter().any(|t| t.get("sectionName").is_some()));
    assert!(codes_of(&out.warnings).is_empty());

    let dup = GlueInput::new(
        GlueTarget {
            policy: shop_policy(),
            targets: vec![route_rule("orders", "a", 0), route_rule("orders", "b", 1)],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    let out = g.generate(&dup).unwrap();
    let sections: Vec<&str> = out.objects[1].data["spec"]["targetRefs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["sectionName"].as_str())
        .collect();
    assert_eq!(sections, vec!["a", "b"]);

    let listener = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![public_https_listener()],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    let out = g.generate(&listener).unwrap();
    assert_eq!(
        out.objects[1].data["spec"]["targetRefs"][0]["sectionName"],
        "https"
    );
    assert!(out.warnings.is_empty());
}

#[test]
fn kgateway_user_listener_policy() {
    let small = UserListenerPolicy {
        namespace: "infra".into(),
        name: "tuning".into(),
        buffer_limit_bytes: None,
    };
    let out = KgatewayGlue::default()
        .generate_gateway(&gateway_input(Some(small), false))
        .unwrap();
    assert!(out.objects.is_empty());
    assert_eq!(
        codes_of(&out.warnings),
        vec![codes::USER_POLICY_PRESENT, codes::BUFFER_LIMIT_TOO_SMALL]
    );
}

#[test]
fn istio_has_no_filter_of_its_own_for_a_route() {
    let err = IstioGlue
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap_err();
    assert!(matches!(err, GlueError::Unsupported { .. }));
}

#[test]
fn istio_grpc_authority_is_a_valid_host() {
    let out = IstioGlue
        .generate(&gateway_level_input(GlueSettings::default()))
        .unwrap();
    let grpc = &out.objects[0].data["spec"]["configPatches"][0]["patch"]["value"]["typed_config"]["grpc_service"]
        ["envoy_grpc"];
    assert!(grpc["cluster_name"].as_str().unwrap().contains('|'));
    let authority = grpc["authority"].as_str().unwrap();
    assert_eq!(authority, DataPlaneEndpoint::default().fqdn());
    assert!(
        authority
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'),
        "{authority}"
    );
}

#[test]
fn istio_listener_targets_need_a_port() {
    let mut l = public_https_listener();
    l.listener_port = None;
    let input = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![l],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    assert!(matches!(
        IstioGlue.generate(&input),
        Err(GlueError::Invalid(_))
    ));
}

#[test]
fn istio_whole_gateway_wins_over_listener_targets() {
    let input = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![public_https_listener(), public_gateway()],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    let out = IstioGlue.generate(&input).unwrap();
    assert_eq!(out.objects.len(), 1);
    let patches = out.objects[0].data["spec"]["configPatches"]
        .as_array()
        .unwrap();
    assert_eq!(patches.len(), 2);
    assert!(patches[0]["match"]["listener"].get("portNumber").is_none());
    let cfg = &patches[0]["patch"]["value"]["typed_config"];
    assert_eq!(cfg["failure_mode_allow"], false);
    assert_eq!(cfg["message_timeout"], "0.2s");
    assert_eq!(cfg["processing_mode"]["response_header_mode"], "SKIP");
    assert_eq!(
        patches[1]["patch"]["value"]["per_connection_buffer_limit_bytes"],
        2 * 1024 * 1024
    );
}

#[test]
fn traefik_warns_about_what_forward_auth_cannot_do() {
    let s = GlueSettings {
        fail_open: true,
        shadow: true,
        response_headers: true,
        body_mode: BodyMode::Streamed,
        ..GlueSettings::default()
    };
    let out = TraefikGlue::default()
        .generate(&route_level_input(s))
        .unwrap();
    assert_eq!(
        codes_of(&out.warnings),
        vec![
            codes::FAIL_OPEN_UNSUPPORTED,
            codes::SHADOW_UNSUPPORTED,
            codes::RESPONSE_UNSUPPORTED,
            codes::BODY_MODE_UNSUPPORTED
        ]
    );
    let fa = &out.objects[0].data["spec"]["forwardAuth"];
    assert_eq!(fa["trustForwardHeader"], false);
    assert_eq!(
        fa["authResponseHeaders"],
        json!(["X-Request-Id", "X-Fastwaf-Tags"])
    );
    assert_eq!(fa["authResponseHeadersRegex"], STRIP_REGEX);
}

#[test]
fn traefik_strips_client_fastwaf_headers_in_every_middleware() {
    let strip = regex::Regex::new(STRIP_REGEX).unwrap();
    for settings in [
        GlueSettings::default(),
        GlueSettings {
            request_body: false,
            ..GlueSettings::default()
        },
    ] {
        let out = TraefikGlue::default()
            .generate(&route_level_input(settings))
            .unwrap();
        for o in &out.objects {
            let fa = &o.data["spec"]["forwardAuth"];
            let listed: Vec<&str> = fa["authResponseHeaders"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert!(listed.contains(&"X-Fastwaf-Tags"), "{listed:?}");
            assert_eq!(fa["authResponseHeadersRegex"], STRIP_REGEX);
            for (name, stripped) in [
                ("X-Fastwaf-Tags", true),
                ("X-Fastwaf-Binding", true),
                ("X_fastwaf_tags", true),
                ("X-Fastwaf_tags", true),
                ("X-Original-Url", true),
                ("X_original_url", true),
                ("X-Original-Uri", true),
                ("X-Rewrite-Url", true),
                ("X-Host", true),
                ("X_script_name", true),
                ("Script_name", true),
                ("Path-Info", true),
                ("X-Hostname", false),
                ("My-Script-Name", false),
                ("X-Original-Urls", false),
                ("X-Http-Method-Override", false),
                ("X-Request-Id", false),
                ("X-Forwarded-For", false),
            ] {
                assert_eq!(strip.is_match(name), stripped, "{name}");
            }
        }
    }
}

#[test]
fn traefik_gateway_without_routes_generates_nothing() {
    let input = GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![TargetRef::gateway("public", Vec::new())],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    let out = TraefikGlue::default().generate(&input).unwrap();
    assert!(out.objects.is_empty() && out.binding_keys.is_empty());
}

fn route_with_rules(rules: serde_json::Value) -> DynamicObject {
    serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "orders", "namespace": "shop"},
        "spec": {"rules": rules},
    }))
    .unwrap()
}

#[test]
fn attachment_patch_edge_cases() {
    let route = route_with_rules(json!([{"backendRefs": [{"name": "orders", "port": 8080}]}]));
    let patch = attachment_patch(&route, "fastwaf-orders-api", None)
        .unwrap()
        .unwrap();
    assert_eq!(
        patch.data["spec"]["rules"][0]["filters"][0],
        extension_ref_filter("fastwaf-orders-api")
    );
    assert!(patch.metadata.labels.is_none());
    assert!(attachment_patch(&route, "fastwaf-orders-api", Some(&[1])).is_err());

    let full: Vec<serde_json::Value> = (0..16)
        .map(|i| json!({"type": "RequestHeaderModifier", "requestHeaderModifier": {"add": [{"name": format!("x-{i}"), "value": "1"}]}}))
        .collect();
    let route = route_with_rules(json!([{"filters": full}]));
    assert!(matches!(
        attachment_patch(&route, "fastwaf-orders-api", None),
        Err(GlueError::Invalid(_))
    ));

    let mut no_ns = route_with_rules(json!([]));
    no_ns.metadata.namespace = None;
    assert!(attachment_patch(&no_ns, "fastwaf-orders-api", None).is_err());
}

#[test]
fn invalid_inputs_are_rejected() {
    let g = EnvoyGatewayGlue::default();
    let mut input = route_level_input(GlueSettings::default());
    input.target.targets.clear();
    assert!(matches!(g.generate(&input), Err(GlueError::Invalid(_))));

    let mut input = route_level_input(GlueSettings::default());
    input.glue_name = "Fastwaf_Bad".into();
    assert!(matches!(g.generate(&input), Err(GlueError::Invalid(_))));

    let input = route_level_input(GlueSettings {
        message_timeout: Duration::ZERO,
        ..GlueSettings::default()
    });
    assert!(matches!(g.generate(&input), Err(GlueError::Invalid(_))));

    let input = route_level_input(GlueSettings {
        max_body_bytes: 0,
        ..GlueSettings::default()
    });
    assert!(matches!(g.generate(&input), Err(GlueError::Invalid(_))));

    let mut input = route_level_input(GlueSettings::default());
    input.target.targets[1].rule_index = None;
    assert!(matches!(g.generate(&input), Err(GlueError::Invalid(_))));

    let mut gw = gateway_input(None, false);
    gw.max_body_bytes = u64::MAX;
    assert!(g.generate_gateway(&gw).is_err());
}
