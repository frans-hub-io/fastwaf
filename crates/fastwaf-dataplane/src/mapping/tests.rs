use std::collections::HashMap;

use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::google::protobuf::{ListValue, Struct, Value, value::Kind};
use fastwaf_core::{BindingKey, BindingResolution, GatewayKind, RouteKind, UnmappedReason};
use fastwaf_ir::{
    EnvoyRouteIr, FailureMode, ForwardSource, RoutePolicyIr, RouteRefIr, UnmappedAction,
};
use proptest::prelude::*;
use tonic::metadata::{MetadataMap, MetadataValue};

use super::*;
use crate::testutil::snapshot_with;

fn sv(s: &str) -> Value {
    Value {
        kind: Some(Kind::StringValue(s.to_owned())),
    }
}

fn attrs(pairs: &[(&str, Value)]) -> HashMap<String, Struct> {
    let mut st = Struct::default();
    for (k, v) in pairs {
        st.fields.insert((*k).to_owned(), v.clone());
    }
    HashMap::from([(EXT_PROC_ATTRIBUTES_KEY.to_owned(), st)])
}

fn kg_text(refs: &[&str]) -> String {
    let values: String = refs
        .iter()
        .map(|r| format!("values {{ string_value: \"{r}\" }} "))
        .collect();
    format!(
        "filter_metadata {{ key: \"merge.TrafficPolicy.gateway.kgateway.dev\" value {{ fields {{ key: \"extProc\" value {{ list_value {{ {values}}} }} }} }} }} "
    )
}

fn candidates(
    adapter: &dyn GatewayAdapter,
    attributes: &HashMap<String, Struct>,
    md: Option<&Metadata>,
    grpc: &MetadataMap,
) -> Result<Vec<BindingKey>, MappingError> {
    adapter.binding_candidates(&MappingInput::ExtProc(ExtProcContext {
        attributes,
        metadata_context: md,
        grpc_metadata: grpc,
    }))
}

fn route(name: &str, rule: Option<u32>) -> BindingKey {
    BindingKey::Route {
        kind: RouteKind::HttpRoute,
        namespace: "demo".into(),
        name: name.into(),
        rule,
    }
}

fn glue(name: &str) -> BindingKey {
    BindingKey::Glue {
        namespace: "demo".into(),
        name: name.into(),
    }
}

#[test]
fn eg_route_names() {
    let ok = parse_route_name("httproute/demo/backend/rule/0/match/0/www_example_com").unwrap();
    assert_eq!(
        ok,
        Some((RouteKind::HttpRoute, "demo".into(), "backend".into(), 0))
    );
    let grpc = parse_route_name("grpcroute/shop/api.v1/rule/12/match/3/*").unwrap();
    assert_eq!(
        grpc,
        Some((RouteKind::GrpcRoute, "shop".into(), "api.v1".into(), 12))
    );
    let no_match =
        parse_route_name("grpcroute/shop/grpc/rule/0/match/-1/grpc_example_com").unwrap();
    assert_eq!(
        no_match,
        Some((RouteKind::GrpcRoute, "shop".into(), "grpc".into(), 0))
    );
    let preflight = "httproute/demo/backend/rule/1/match/0/cors-preflight/www_example_com";
    assert_eq!(
        parse_route_name(preflight).unwrap(),
        Some((RouteKind::HttpRoute, "demo".into(), "backend".into(), 1))
    );
    assert_eq!(
        parse_route_name(
            "listener~10030~www_example_com-route-0-httproute-backend-demo-0-0-matcher-0"
        )
        .unwrap(),
        None
    );
    assert_eq!(parse_route_name("tcproute/a/b").unwrap(), None);
    assert_eq!(parse_route_name("").unwrap(), None);
    for bad in [
        "httproute/demo/backend/rule/0/match/0",
        "httproute/demo/backend/rule/0/match/0/host/extra",
        "httproute/demo/backend/rule/0/match/0/cors-preflight/host/extra",
        "httproute/Demo/backend/rule/0/match/0/h",
        "httproute/demo/-x/rule/0/match/0/h",
        "httproute/demo/backend/rules/0/match/0/h",
        "httproute/demo/backend/rule/01/match/0/h",
        "httproute/demo/backend/rule/-1/match/0/h",
        "httproute/demo/backend/rule/9999999999/match/0/h",
        "httproute/demo/backend/rule/0/match/x/h",
        "httproute/demo/backend/rule/0/match/-2/h",
        "httproute/demo/backend/rule/0/match/-01/h",
        "httproute/demo/backend/rule/0/match/0/",
        "httproute/demo/backend/rule/0/match/0/a b",
        "httproute//backend/rule/0/match/0/h",
        "httproute/demo/backend/rule/0/match/0/h%2f",
    ] {
        assert!(parse_route_name(bad).is_err(), "{bad}");
    }
    let long = format!("httproute/demo/{}/rule/0/match/0/h", "a".repeat(2000));
    assert!(parse_route_name(&long).is_err());
}

#[test]
fn eg_adapter_candidates_and_fallback() {
    let grpc = MetadataMap::new();
    let a = attrs(&[(
        "xds.route_name",
        sv("httproute/demo/orders/rule/2/match/0/www_example_com"),
    )]);
    assert_eq!(
        candidates(&EnvoyGatewayAdapter, &a, None, &grpc).unwrap(),
        vec![route("orders", Some(2)), route("orders", None)]
    );
    let md = "filter_metadata { key: \"envoy-gateway\" value { fields { key: \"resources\" value { list_value { values { struct_value { fields { key: \"kind\" value { string_value: \"HTTPRoute\" } } fields { key: \"name\" value { string_value: \"orders\" } } fields { key: \"namespace\" value { string_value: \"demo\" } } } } } } } } }";
    let a = attrs(&[("xds.route_metadata", sv(md))]);
    assert_eq!(
        candidates(&EnvoyGatewayAdapter, &a, None, &grpc).unwrap(),
        vec![route("orders", None)]
    );
    let res = |name: &str| {
        format!(
            "values {{ struct_value {{ fields {{ key: \"kind\" value {{ string_value: \"HTTPRoute\" }} }} fields {{ key: \"name\" value {{ string_value: \"{name}\" }} }} fields {{ key: \"namespace\" value {{ string_value: \"demo\" }} }} }} }} "
        )
    };
    let two = format!(
        "filter_metadata {{ key: \"envoy-gateway\" value {{ fields {{ key: \"resources\" value {{ list_value {{ {}{} }} }} }} }} }}",
        res("orders"),
        res("other")
    );
    let a = attrs(&[("xds.route_metadata", sv(&two))]);
    assert_eq!(
        candidates(&EnvoyGatewayAdapter, &a, None, &grpc),
        Err(MappingError::Ambiguous)
    );
    let same = format!(
        "filter_metadata {{ key: \"envoy-gateway\" value {{ fields {{ key: \"resources\" value {{ list_value {{ {}{} }} }} }} }} }}",
        res("orders"),
        res("orders")
    );
    let a = attrs(&[("xds.route_metadata", sv(&same))]);
    assert_eq!(
        candidates(&EnvoyGatewayAdapter, &a, None, &grpc).unwrap(),
        vec![route("orders", None)]
    );
    let a = attrs(&[(
        "xds.route_name",
        Value {
            kind: Some(Kind::NumberValue(1.0)),
        },
    )]);
    assert!(candidates(&EnvoyGatewayAdapter, &a, None, &grpc).is_err());
    let a = attrs(&[]);
    assert!(
        candidates(&EnvoyGatewayAdapter, &a, None, &grpc)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn kgateway_refs() {
    assert_eq!(
        parse_traffic_policy_ref("gateway.kgateway.dev/TrafficPolicy/demo/fastwaf-spike").unwrap(),
        ("demo".into(), "fastwaf-spike".into())
    );
    for bad in [
        "gateway.kgateway.dev/TrafficPolicy/demo",
        "gateway.kgateway.dev/TrafficPolicy/demo/x/y",
        "other.dev/TrafficPolicy/demo/x",
        "gateway.kgateway.dev/GatewayExtension/demo/x",
        "gateway.kgateway.dev/TrafficPolicy/DEMO/x",
        "gateway.kgateway.dev/TrafficPolicy/demo/",
        "",
    ] {
        assert!(parse_traffic_policy_ref(bad).is_err(), "{bad}");
    }
}

#[test]
fn kgateway_adapter_attribute_then_metadata_context() {
    let grpc = MetadataMap::new();
    let a = attrs(&[(
        "xds.route_metadata",
        sv(&kg_text(&[
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-gw",
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-route",
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-gw",
        ])),
    )]);
    assert_eq!(
        candidates(&KgatewayAdapter, &a, None, &grpc).unwrap(),
        vec![glue("kg-gw"), glue("kg-route")]
    );
    let bad = attrs(&[(
        "xds.route_metadata",
        sv(&kg_text(&[
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-gw",
            "nonsense",
        ])),
    )]);
    assert!(candidates(&KgatewayAdapter, &bad, None, &grpc).is_err());

    let mut st = Struct::default();
    st.fields.insert(
        "extProc".into(),
        Value {
            kind: Some(Kind::ListValue(ListValue {
                values: vec![sv("gateway.kgateway.dev/TrafficPolicy/demo/kg-route")],
            })),
        },
    );
    let mut md = Metadata::default();
    md.filter_metadata.insert(KGATEWAY_FILTER_KEY.into(), st);
    let empty = attrs(&[]);
    assert_eq!(
        candidates(&KgatewayAdapter, &empty, Some(&md), &grpc).unwrap(),
        vec![glue("kg-route")]
    );
    assert!(
        candidates(&KgatewayAdapter, &empty, Some(&Metadata::default()), &grpc)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn istio_metadata() {
    let a = attrs(&[]);
    let mut grpc = MetadataMap::new();
    assert!(
        candidates(&IstioAdapter, &a, None, &grpc)
            .unwrap()
            .is_empty()
    );
    grpc.insert(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/edge"),
    );
    assert_eq!(
        candidates(&IstioAdapter, &a, None, &grpc).unwrap(),
        vec![glue("edge")]
    );
    grpc.append(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/other"),
    );
    assert_eq!(
        candidates(&IstioAdapter, &a, None, &grpc),
        Err(MappingError::Ambiguous)
    );
    for bad in ["demo", "demo/", "/x", "a/b/c", "Demo/x", "demo/x y"] {
        let mut g = MetadataMap::new();
        if let Ok(v) = MetadataValue::try_from(bad) {
            g.insert(BINDING_METADATA_KEY, v);
            assert!(candidates(&IstioAdapter, &a, None, &g).is_err(), "{bad}");
        }
    }
}

#[test]
fn forward_and_ext_authz_inputs() {
    let fa = ForwardAuthAdapter;
    assert_eq!(
        fa.binding_key(&MappingInput::ForwardAuth {
            namespace: "demo",
            name: "mw",
        })
        .unwrap(),
        Some(glue("mw"))
    );
    assert!(
        fa.binding_key(&MappingInput::ForwardAuth {
            namespace: "..",
            name: "mw",
        })
        .is_err()
    );
    let ext = HashMap::from([(EXT_AUTHZ_BINDING_KEY.to_owned(), "demo/ea".to_owned())]);
    assert_eq!(
        ExtAuthzAdapter
            .binding_key(&MappingInput::ExtAuthz {
                context_extensions: &ext,
            })
            .unwrap(),
        Some(glue("ea"))
    );
    let none = HashMap::new();
    assert_eq!(
        ExtAuthzAdapter
            .binding_key(&MappingInput::ExtAuthz {
                context_extensions: &none,
            })
            .unwrap(),
        None
    );
}

#[test]
fn resolution_against_the_binding_table() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let adapters: Vec<Arc<dyn GatewayAdapter>> = vec![
        Arc::new(EnvoyGatewayAdapter),
        Arc::new(KgatewayAdapter),
        Arc::new(IstioAdapter),
    ];
    let grpc = MetadataMap::new();
    let run = |a: &HashMap<String, Struct>, g: &MetadataMap| {
        resolve(
            &adapters,
            &MappingInput::ExtProc(ExtProcContext {
                attributes: a,
                metadata_context: None,
                grpc_metadata: g,
            }),
            &snap,
        )
    };
    let bound = |r: &Resolved| match &r.resolution {
        BindingResolution::Bound { policy, .. } => Some(*policy),
        _ => None,
    };

    let r = run(
        &attrs(&[(
            "xds.route_name",
            sv("httproute/demo/orders/rule/2/match/0/h"),
        )]),
        &grpc,
    );
    assert_eq!(bound(&r), Some(p.specific), "rule-specific entry first");
    let r = run(
        &attrs(&[(
            "xds.route_name",
            sv("httproute/demo/orders/rule/5/match/0/h"),
        )]),
        &grpc,
    );
    assert_eq!(bound(&r), Some(p.policy), "route-wide entry second");
    assert_eq!(r.named, Some(route("orders", Some(5))));
    assert_eq!(r.gateway, GatewayKind::EnvoyGateway);

    let r = run(
        &attrs(&[(
            "xds.route_name",
            sv("httproute/demo/unknown/rule/0/match/0/h"),
        )]),
        &grpc,
    );
    assert!(matches!(
        r.resolution,
        BindingResolution::Unmapped {
            reason: UnmappedReason::NotBound
        }
    ));
    let r = run(
        &attrs(&[(
            "xds.route_name",
            sv("httproute/demo/orders/rule/x/match/0/h"),
        )]),
        &grpc,
    );
    assert!(matches!(
        r.resolution,
        BindingResolution::Unmapped {
            reason: UnmappedReason::MappingError
        }
    ));
    assert!(r.error.is_some());

    let kg = attrs(&[(
        "xds.route_metadata",
        sv(&kg_text(&[
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-gw",
            "gateway.kgateway.dev/TrafficPolicy/demo/kg-route",
            "gateway.kgateway.dev/TrafficPolicy/demo/not-bound",
        ])),
    )]);
    let r = run(&kg, &grpc);
    assert_eq!(bound(&r), Some(p.specific), "most specific level wins");
    assert_eq!(r.gateway, GatewayKind::Kgateway);
    assert_eq!(r.glue_kind.as_deref(), Some("TrafficPolicy"));

    let mut g = MetadataMap::new();
    g.insert(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/edge"),
    );
    let r = run(&attrs(&[]), &g);
    assert_eq!(bound(&r), Some(p.policy));
    assert_eq!(r.gateway, GatewayKind::Istio);
    let mut g = MetadataMap::new();
    g.insert(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/kg-gw"),
    );
    let r = run(&attrs(&[]), &g);
    assert!(
        bound(&r).is_none(),
        "glue of another gateway kind never matches"
    );

    let r = run(&attrs(&[]), &grpc);
    assert!(matches!(
        r.resolution,
        BindingResolution::Unmapped {
            reason: UnmappedReason::NoAdapter
        }
    ));

    let fa = |prefer_suffix| {
        lookup(
            &snap,
            &[glue("mw")],
            GlueFilter::ForwardAuth { prefer_suffix },
            GatewayKind::Unknown,
        )
    };
    let r = fa(false);
    assert_eq!(bound(&r), Some(p.policy));
    assert_eq!(r.gateway, GatewayKind::Traefik);
    assert_eq!(r.forward_source, Some(ForwardSource::XForwardedHeaders));
    let r = fa(true);
    assert_eq!(bound(&r), Some(p.specific));
    assert_eq!(r.gateway, GatewayKind::ExternalAuth);
    assert_eq!(r.forward_source, Some(ForwardSource::PathSuffix));
    let r = lookup(
        &snap,
        &[glue("kg-gw")],
        GlueFilter::ForwardAuth {
            prefer_suffix: false,
        },
        GatewayKind::Unknown,
    );
    assert!(
        bound(&r).is_none(),
        "forward-auth never binds to kgateway glue"
    );
    let _ = p.baseline;
}

fn route_name_strategy() -> impl Strategy<Value = String> {
    let seg = "[a-z0-9.*_%A-Z-]{0,12}";
    prop_oneof![
        (seg, seg, seg, seg, seg, seg)
            .prop_map(|(a, b, c, d, e, f)| format!("httproute/{a}/{b}/rule/{c}/match/{d}/{e}{f}")),
        proptest::collection::vec(seg, 0..10).prop_map(|v| format!("httproute/{}", v.join("/"))),
        "\\PC{0,64}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn route_name_parser_is_strict(s in route_name_strategy()) {
        if let Ok(Some((_, ns, name, rule))) = parse_route_name(&s) {
            prop_assert!(is_dns_label(&ns));
            prop_assert!(is_dns_subdomain(&name));
            let parts: Vec<&str> = s.split('/').collect();
            prop_assert_eq!(parts.len(), 8);
            prop_assert_eq!(parts[4].parse::<u32>().ok(), Some(rule));
            prop_assert_eq!(parts[4], rule.to_string());
        }
    }

    #[test]
    fn text_format_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = textproto::parse(&bytes);
        let _ = metadata::RouteMetadata::from_text(&bytes);
    }

    #[test]
    fn text_format_structured_noise(s in "[a-z_{}:\\[\\]<>\", '#0-9.-]{0,256}") {
        let _ = textproto::parse(s.as_bytes());
        let _ = metadata::RouteMetadata::from_text(s.as_bytes());
    }

    #[test]
    fn kgateway_only_accepts_wellformed_refs(r in "[a-zA-Z0-9./_-]{0,80}") {
        let text = kg_text(&[r.as_str()]);
        let a = attrs(&[("xds.route_metadata", sv(&text))]);
        let grpc = MetadataMap::new();
        match candidates(&KgatewayAdapter, &a, None, &grpc) {
            Ok(keys) => {
                prop_assert_eq!(keys.len(), 1);
                prop_assert!(parse_traffic_policy_ref(&r).is_ok());
            }
            Err(_) => prop_assert!(parse_traffic_policy_ref(&r).is_err()),
        }
    }

    #[test]
    fn mutated_kgateway_metadata_never_panics(cut in 0usize..400, insert in "[{}\"\\\\: a-z]{0,4}") {
        let mut text = kg_text(&["gateway.kgateway.dev/TrafficPolicy/demo/kg-route"]);
        let at = cut.min(text.len());
        if text.is_char_boundary(at) {
            text.insert_str(at, &insert);
        }
        let a = attrs(&[("xds.route_metadata", sv(&text))]);
        let grpc = MetadataMap::new();
        if let Ok(keys) = candidates(&KgatewayAdapter, &a, None, &grpc) {
            for k in keys {
                match k {
                    BindingKey::Glue { namespace, name } => {
                        prop_assert!(is_dns_label(&namespace));
                        prop_assert!(is_dns_subdomain(&name));
                    }
                    BindingKey::Route { .. } => prop_assert!(false),
                }
            }
        }
    }

    #[test]
    fn ns_name_parser(s in "\\PC{0,80}") {
        if let Ok((ns, name)) = parse_ns_name(&s) {
            prop_assert_eq!(format!("{ns}/{name}"), s);
            prop_assert!(is_dns_label(&ns) && is_dns_subdomain(&name));
        }
    }
}

#[test]
fn oversized_inputs_rejected() {
    let big = "a".repeat(MAX_MAPPING_INPUT + 1);
    let a = attrs(&[("xds.route_metadata", sv(&big))]);
    let grpc = MetadataMap::new();
    assert_eq!(
        candidates(&KgatewayAdapter, &a, None, &grpc),
        Err(MappingError::TooLarge)
    );
    let deep = format!(
        "filter_metadata {{ key: \"{KGATEWAY_FILTER_KEY}\" value {{ fields {{ key: \"extProc\" value {}{} }} }} }}",
        "{ struct_value { fields { key: \"a\" value ".repeat(8),
        "} } } ".repeat(8)
    );
    let a = attrs(&[("xds.route_metadata", sv(&deep))]);
    assert!(candidates(&KgatewayAdapter, &a, None, &grpc).is_err());
}

fn envoy_route(
    name: &str,
    listener: &str,
    host: &str,
    route: Option<(RouteKind, &str, &str)>,
    policy: RoutePolicyIr,
) -> EnvoyRouteIr {
    EnvoyRouteIr {
        name: name.into(),
        listeners: vec![listener.into()],
        hosts: vec![host.into()],
        route: route.map(|(kind, namespace, name)| RouteRefIr {
            kind,
            namespace: namespace.into(),
            name: name.into(),
            rule: Some(0),
        }),
        policy,
    }
}

fn istio_config(config: &str) -> Value {
    sv(&format!(
        "filter_metadata {{ key: \"istio\" value {{ fields {{ key: \"config\" value {{ string_value: \"{config}\" }} }} }} }}"
    ))
}

fn generated(gateway: &str, listener: &str, host: &str) -> Value {
    istio_config(&format!(
        "/apis/networking.istio.io/v1/namespaces/shop/virtual-service/{gateway}~istio-autogenerated-k8s-gateway~{listener}~{host}"
    ))
}

#[test]
fn istio_routes_come_from_the_table_of_their_gateway() {
    let (mut snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let mut table = snap.bindings.clone();
    let edge = table.glue.iter_mut().find(|g| g.name == "edge").unwrap();
    edge.gateway = Some("public".into());
    let shop = |name| Some((RouteKind::HttpRoute, "shop", name));
    edge.envoy_routes = vec![
        envoy_route(
            "shop.orders.0",
            "https",
            "shop.example.com",
            shop("orders"),
            RoutePolicyIr::Policy(p.specific),
        ),
        envoy_route(
            "api",
            "https",
            "shop.example.com",
            shop("api"),
            RoutePolicyIr::Policy(p.specific),
        ),
        envoy_route(
            "api",
            "https",
            "other.example.com",
            Some((RouteKind::HttpRoute, "other", "api")),
            RoutePolicyIr::NoPolicy,
        ),
        envoy_route(
            "twin",
            "https",
            "*",
            None,
            RoutePolicyIr::Policy(p.specific),
        ),
        envoy_route(
            "shop.calls.0",
            "https",
            "*",
            Some((RouteKind::GrpcRoute, "shop", "calls")),
            RoutePolicyIr::Binding,
        ),
    ];
    snap.bindings = table;
    let adapters: Vec<Arc<dyn GatewayAdapter>> = vec![Arc::new(IstioAdapter)];
    let mut grpc = MetadataMap::new();
    grpc.insert(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/edge"),
    );
    let run = |name: Option<&str>, metadata: Option<Value>| {
        let mut pairs = Vec::new();
        if let Some(n) = name {
            pairs.push(("xds.route_name", sv(n)));
        }
        if let Some(m) = metadata {
            pairs.push(("xds.route_metadata", m));
        }
        resolve(
            &adapters,
            &MappingInput::ExtProc(ExtProcContext {
                attributes: &attrs(&pairs),
                metadata_context: None,
                grpc_metadata: &grpc,
            }),
            &snap,
        )
    };
    let bound = |r: &Resolved| match &r.resolution {
        BindingResolution::Bound { policy, .. } => Some(*policy),
        _ => None,
    };
    let refused = |r: &Resolved| matches!(r.resolution, BindingResolution::Refused { .. });
    let here = |host: &str| Some(generated("demo~public", "https", host));

    let r = run(Some("shop.orders.0"), here("shop.example.com"));
    assert_eq!(bound(&r), Some(p.specific));
    assert_eq!(r.route_kind, Some(RouteKind::HttpRoute));
    assert_eq!(r.gateway_ref, Some(("demo".into(), "public".into())));
    assert_eq!(
        crate::exchange::binding_ref(&r).reference.as_deref(),
        Some("httproute/shop/orders/rule/0")
    );

    let r = run(Some("api"), here("shop.example.com"));
    assert_eq!(bound(&r), Some(p.specific), "a rule name counts per host");
    let r = run(Some("api"), here("other.example.com"));
    assert!(matches!(r.resolution, BindingResolution::NoPolicy { .. }));

    let r = run(Some("twin"), here("*"));
    assert_eq!(bound(&r), Some(p.specific));
    assert_eq!(
        r.named,
        Some(glue("edge")),
        "shared names have no one route"
    );

    let r = run(Some("shop.calls.0"), here("*"));
    assert_eq!(bound(&r), Some(p.policy));
    assert_eq!(r.route_kind, Some(RouteKind::GrpcRoute));

    for (name, metadata, why) in [
        (Some("shop.new.0"), here("*"), "a name nobody listed"),
        (Some("shop.new.0"), None, "nothing to verify"),
        (None, here("*"), "no name"),
        (
            Some("api"),
            here("third.example.com"),
            "the name on another host",
        ),
        (
            Some("api"),
            Some(generated("demo~public", "http", "other.example.com")),
            "the name on another listener",
        ),
        (
            Some("api"),
            Some(generated("demo~private", "https", "other.example.com")),
            "another Gateway",
        ),
        (
            Some("api"),
            Some(istio_config(
                "/apis/networking.istio.io/v1/namespaces/other/virtual-service/mine",
            )),
            "a VirtualService a user wrote",
        ),
    ] {
        let r = run(name, metadata);
        assert_eq!(bound(&r), Some(p.policy), "{why}");
        assert_eq!(r.route_kind, None, "{why}");
    }

    for bad in [
        None,
        Some(sv("filter_metadata {")),
        Some(sv("")),
        Some(istio_config("api")),
        Some(istio_config("/apis/x/virtual-service/demo~public")),
    ] {
        let r = run(Some("api"), bad.clone());
        assert!(refused(&r), "{bad:?}");
        assert!(r.error.is_some());
    }
}

#[test]
fn an_istio_gateway_without_a_policy_of_its_own_runs_the_unmapped_action() {
    let (mut snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let mut table = snap.bindings.clone();
    let edge = table.glue.iter_mut().find(|g| g.name == "edge").unwrap();
    edge.gateway = Some("public".into());
    edge.policy = None;
    edge.envoy_routes = vec![envoy_route(
        "shop.orders.0",
        "https",
        "*",
        Some((RouteKind::HttpRoute, "shop", "orders")),
        RoutePolicyIr::Policy(p.specific),
    )];
    snap.bindings = table;
    let adapters: Vec<Arc<dyn GatewayAdapter>> = vec![Arc::new(IstioAdapter)];
    let mut grpc = MetadataMap::new();
    grpc.insert(
        BINDING_METADATA_KEY,
        MetadataValue::from_static("demo/edge"),
    );
    let a = attrs(&[("xds.route_name", sv("shop.new.0"))]);
    let r = resolve(
        &adapters,
        &MappingInput::ExtProc(ExtProcContext {
            attributes: &a,
            metadata_context: None,
            grpc_metadata: &grpc,
        }),
        &snap,
    );
    assert!(matches!(
        r.resolution,
        BindingResolution::Unmapped {
            reason: UnmappedReason::NotBound
        }
    ));
}
