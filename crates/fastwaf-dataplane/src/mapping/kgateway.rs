//! kgateway mapping: the TrafficPolicy references kgateway merges into route metadata
//! (contract §7.1, spike Q1, §12 K1: the attribute first, `metadata_context` as fallback).

use fastwaf_core::{BindingKey, GatewayKind};

use super::metadata::{RouteMetadata, string_list};
use super::{
    GatewayAdapter, MappingError, MappingInput, attribute_str, is_dns_label, is_dns_subdomain,
};

/// `filter_metadata` namespace kgateway writes merged policy references into.
pub const KGATEWAY_FILTER_KEY: &str = "merge.TrafficPolicy.gateway.kgateway.dev";
const EXT_PROC_FIELD: &str = "extProc";
const REF_GROUP: &str = "gateway.kgateway.dev";
const REF_KIND: &str = "TrafficPolicy";

/// kgateway adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct KgatewayAdapter;

/// Parses `gateway.kgateway.dev/TrafficPolicy/<ns>/<name>`.
pub fn parse_traffic_policy_ref(s: &str) -> Result<(String, String), MappingError> {
    if s.len() > 512 {
        return Err(MappingError::Reference("too long"));
    }
    let mut parts = s.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some(REF_GROUP), Some(REF_KIND), Some(ns), Some(name), None)
            if is_dns_label(ns) && is_dns_subdomain(name) =>
        {
            Ok((ns.to_owned(), name.to_owned()))
        }
        _ => Err(MappingError::Reference(
            "expected gateway.kgateway.dev/TrafficPolicy/<namespace>/<name>",
        )),
    }
}

fn candidates(md: &RouteMetadata) -> Result<Vec<BindingKey>, MappingError> {
    let Some(st) = md.filter(KGATEWAY_FILTER_KEY) else {
        return Ok(Vec::new());
    };
    let Some(v) = st.get(EXT_PROC_FIELD) else {
        return Ok(Vec::new());
    };
    let mut out: Vec<BindingKey> = Vec::new();
    for r in string_list(v)? {
        let (namespace, name) = parse_traffic_policy_ref(r)?;
        let key = BindingKey::Glue { namespace, name };
        if !out.contains(&key) {
            out.push(key);
        }
    }
    Ok(out)
}

impl GatewayAdapter for KgatewayAdapter {
    fn kind(&self) -> GatewayKind {
        GatewayKind::Kgateway
    }

    fn binding_candidates(
        &self,
        input: &MappingInput<'_>,
    ) -> Result<Vec<BindingKey>, MappingError> {
        let MappingInput::ExtProc(ctx) = input else {
            return Ok(Vec::new());
        };
        if let Some(text) = attribute_str(ctx.attributes, "xds.route_metadata")? {
            let found = candidates(&RouteMetadata::from_text(text.as_bytes())?)?;
            if !found.is_empty() {
                return Ok(found);
            }
        }
        if let Some(md) = ctx.metadata_context {
            return candidates(&RouteMetadata::from_proto(md)?);
        }
        Ok(Vec::new())
    }
}
