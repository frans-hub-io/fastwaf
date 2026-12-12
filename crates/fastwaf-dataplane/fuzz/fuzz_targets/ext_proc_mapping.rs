//! Fuzzes the ext_proc mapping parsers (EG route names, protobuf text-format route metadata,
//! kgateway references, Istio binding metadata): no panics, and every accepted key names a
//! valid namespace and object name.

#![no_main]

use std::collections::HashMap;

use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::BindingKey;
use fastwaf_dataplane::mapping::{
    BINDING_METADATA_KEY, EXT_PROC_ATTRIBUTES_KEY, EnvoyGatewayAdapter, ExtProcContext,
    GatewayAdapter, IstioAdapter, KgatewayAdapter, MappingInput, is_dns_label, is_dns_subdomain,
    metadata::RouteMetadata, parse_route_name, parse_traffic_policy_ref, textproto,
};
use libfuzzer_sys::fuzz_target;
use tonic::metadata::{MetadataMap, MetadataValue};

fn check(keys: &[BindingKey]) {
    for k in keys {
        let (ns, name) = match k {
            BindingKey::Route { namespace, name, .. } | BindingKey::Glue { namespace, name } => {
                (namespace, name)
            }
        };
        assert!(is_dns_label(ns) && is_dns_subdomain(name));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let _ = textproto::parse(rest);
    let _ = RouteMetadata::from_text(rest);
    if let Ok(Some((_, ns, name, _))) = parse_route_name(&text) {
        assert!(is_dns_label(&ns) && is_dns_subdomain(&name));
    }
    if let Ok((ns, name)) = parse_traffic_policy_ref(&text) {
        assert!(is_dns_label(&ns) && is_dns_subdomain(&name));
    }
    let attribute = match selector % 3 {
        0 => "xds.route_name",
        1 => "xds.route_metadata",
        _ => "source.address",
    };
    let mut st = Struct::default();
    st.fields.insert(
        attribute.to_owned(),
        Value {
            kind: Some(Kind::StringValue(text.clone().into_owned())),
        },
    );
    let attrs = HashMap::from([(EXT_PROC_ATTRIBUTES_KEY.to_owned(), st)]);
    let mut grpc = MetadataMap::new();
    if selector & 4 != 0
        && let Ok(v) = MetadataValue::try_from(text.as_ref())
    {
        grpc.insert(BINDING_METADATA_KEY, v);
    }
    let input = MappingInput::ExtProc(ExtProcContext {
        attributes: &attrs,
        metadata_context: None,
        grpc_metadata: &grpc,
    });
    for adapter in [
        &EnvoyGatewayAdapter as &dyn GatewayAdapter,
        &KgatewayAdapter,
        &IstioAdapter,
    ] {
        if let Ok(keys) = adapter.binding_candidates(&input) {
            check(&keys);
        }
    }
});
