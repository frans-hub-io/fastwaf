//! Binding keys of the generated glue against the data-plane mapping parsers: what the gateway
//! will send for traffic through the glue must map to exactly the keys the generator reports.

mod common;

use std::collections::HashMap;

use common::*;
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::{BindingKey, RouteKind};
use fastwaf_dataplane::forward_auth::parse_check_path;
use fastwaf_dataplane::mapping::{
    BINDING_METADATA_KEY, EXT_PROC_ATTRIBUTES_KEY, EnvoyGatewayAdapter, ExtProcContext,
    ForwardAuthAdapter, GatewayAdapter, IstioAdapter, KgatewayAdapter, MappingInput,
};
use fastwaf_glue::envoy_gateway::EnvoyGatewayGlue;
use fastwaf_glue::istio::IstioGlue;
use fastwaf_glue::kgateway::KgatewayGlue;
use fastwaf_glue::traefik::TraefikGlue;
use fastwaf_glue::{
    DataPlaneEndpoint, GlueGenerator, GlueInput, GlueSettings, GlueTarget, PolicyRef, TargetRef,
    glue_name,
};
use tonic::metadata::{MetadataMap, MetadataValue};

fn attrs(pairs: &[(&str, &str)]) -> HashMap<String, Struct> {
    let mut st = Struct::default();
    for (k, v) in pairs {
        st.fields.insert(
            (*k).to_owned(),
            Value {
                kind: Some(Kind::StringValue((*v).to_owned())),
            },
        );
    }
    HashMap::from([(EXT_PROC_ATTRIBUTES_KEY.to_owned(), st)])
}

fn ext_proc_candidates(
    adapter: &dyn GatewayAdapter,
    attributes: &HashMap<String, Struct>,
    grpc: &MetadataMap,
) -> Vec<BindingKey> {
    adapter
        .binding_candidates(&MappingInput::ExtProc(ExtProcContext {
            attributes,
            metadata_context: None,
            grpc_metadata: grpc,
        }))
        .expect("gateway data parses")
}

fn long_policy() -> PolicyRef {
    PolicyRef {
        namespace: "shop".into(),
        name: "orders-api-with-a-very-long-name-that-does-not-fit-into-sixty-three-characters"
            .into(),
        uid: "6f1d2c3b-4a59-4e8f-9d7c-1b2a3c4d5e6f".into(),
    }
}

fn long_input(targets: Vec<TargetRef>) -> GlueInput {
    let input = GlueInput::new(
        GlueTarget {
            policy: long_policy(),
            targets,
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    );
    assert_eq!(input.glue_name.len(), 63);
    assert_eq!(input.glue_name, glue_name(&long_policy().name));
    input
}

#[test]
fn envoy_gateway_route_names_map_to_generated_keys() {
    let out = EnvoyGatewayGlue::default()
        .generate(&route_level_input(GlueSettings::default()))
        .unwrap();
    let grpc = MetadataMap::new();
    let adapter = EnvoyGatewayAdapter;
    for key in &out.binding_keys {
        let BindingKey::Route {
            kind,
            namespace,
            name,
            rule,
        } = key
        else {
            panic!("EG keys are routes: {key:?}");
        };
        assert_eq!(*kind, RouteKind::HttpRoute);
        let route_name = format!(
            "httproute/{namespace}/{name}/rule/{}/match/0/shop_example_com",
            rule.unwrap_or(0)
        );
        let found =
            ext_proc_candidates(&adapter, &attrs(&[("xds.route_name", &route_name)]), &grpc);
        assert!(
            found.contains(key),
            "{route_name} -> {found:?}, want {key:?}"
        );
        if rule.is_some() {
            assert_eq!(&found[0], key, "rule key is preferred");
        }
    }

    let out = EnvoyGatewayGlue::default()
        .generate(&gateway_level_input(GlueSettings::default()))
        .unwrap();
    for key in &out.binding_keys {
        let BindingKey::Route {
            namespace, name, ..
        } = key
        else {
            panic!("EG keys are routes: {key:?}");
        };
        let route_name = format!("httproute/{namespace}/{name}/rule/3/match/1/example_com");
        let found =
            ext_proc_candidates(&adapter, &attrs(&[("xds.route_name", &route_name)]), &grpc);
        assert!(found.contains(key));
    }
}

fn kgateway_metadata(refs: &[String]) -> String {
    let values: String = refs
        .iter()
        .map(|r| format!("values {{ string_value: \"{r}\" }} "))
        .collect();
    format!(
        "filter_metadata {{ key: \"merge.TrafficPolicy.gateway.kgateway.dev\" value {{ fields {{ key: \"extProc\" value {{ list_value {{ {values}}} }} }} }} }} "
    )
}

#[test]
fn kgateway_route_metadata_maps_to_generated_keys() {
    let glue = KgatewayGlue {
        cross_namespace_backend: true,
    };
    let grpc = MetadataMap::new();
    for input in [
        route_level_input(GlueSettings::default()),
        gateway_level_input(GlueSettings::default()),
        long_input(vec![TargetRef::route(RouteKind::HttpRoute, "orders")]),
    ] {
        let out = glue.generate(&input).unwrap();
        let tp = out
            .objects
            .iter()
            .find(|o| o.types.as_ref().unwrap().kind == "TrafficPolicy")
            .unwrap();
        let ns = tp.metadata.namespace.clone().unwrap();
        let name = tp.metadata.name.clone().unwrap();
        let reference = format!("gateway.kgateway.dev/TrafficPolicy/{ns}/{name}");
        let found = ext_proc_candidates(
            &KgatewayAdapter,
            &attrs(&[("xds.route_metadata", &kgateway_metadata(&[reference]))]),
            &grpc,
        );
        assert_eq!(found, out.binding_keys);
    }
}

#[test]
fn istio_initial_metadata_maps_to_generated_keys() {
    for input in [
        gateway_level_input(GlueSettings::default()),
        long_input(vec![public_gateway()]),
        GlueInput::new(
            GlueTarget {
                policy: edge_policy(),
                targets: vec![public_gateway(), TargetRef::gateway("internal", Vec::new())],
            },
            GlueSettings::default(),
            DataPlaneEndpoint::default(),
        ),
    ] {
        let out = IstioGlue.generate(&input).unwrap();
        assert_eq!(out.objects.len(), out.binding_keys.len());
        for (obj, key) in out.objects.iter().zip(&out.binding_keys) {
            let patches = obj.data["spec"]["configPatches"].as_array().unwrap();
            let md = &patches[0]["patch"]["value"]["typed_config"]["grpc_service"]["initial_metadata"]
                [0];
            assert_eq!(md["key"], BINDING_METADATA_KEY);
            let mut grpc = MetadataMap::new();
            grpc.insert(
                BINDING_METADATA_KEY,
                MetadataValue::try_from(md["value"].as_str().unwrap()).unwrap(),
            );
            let found = ext_proc_candidates(&IstioAdapter, &HashMap::new(), &grpc);
            assert_eq!(&found, &vec![key.clone()]);
            assert_eq!(
                key,
                &BindingKey::Glue {
                    namespace: obj.metadata.namespace.clone().unwrap(),
                    name: obj.metadata.name.clone().unwrap(),
                }
            );
        }
    }
}

#[test]
fn traefik_forward_auth_path_maps_to_generated_keys() {
    for input in [
        route_level_input(GlueSettings::default()),
        gateway_level_input(GlueSettings::default()),
        long_input(vec![TargetRef::route(RouteKind::HttpRoute, "orders")]),
    ] {
        let out = TraefikGlue::default().generate(&input).unwrap();
        assert_eq!(out.objects.len(), out.binding_keys.len());
        for (obj, key) in out.objects.iter().zip(&out.binding_keys) {
            let address = obj.data["spec"]["forwardAuth"]["address"].as_str().unwrap();
            let path = address
                .strip_prefix("http://fastwaf-dataplane.fastwaf-system.svc:8081")
                .unwrap();
            let cp = parse_check_path(path).expect("check path parses");
            assert!(cp.suffix.is_none());
            let found = ForwardAuthAdapter
                .binding_candidates(&MappingInput::ForwardAuth {
                    namespace: cp.namespace,
                    name: cp.name,
                })
                .unwrap();
            assert_eq!(&found, &vec![key.clone()]);
            assert_eq!(cp.namespace, obj.metadata.namespace.as_deref().unwrap());
            assert_eq!(cp.name, obj.metadata.name.as_deref().unwrap());
        }
    }
}
