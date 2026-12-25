//! Envoy Gateway mapping: `xds.route_name`, with `xds.route_metadata` `envoy-gateway` resources as
//! the fallback (contract §7.1, spike Q1).

use fastwaf_core::{BindingKey, GatewayKind, RouteKind};

use super::metadata::{MdValue, RouteMetadata};
use super::{
    GatewayAdapter, MappingError, MappingInput, attribute_str, is_dns_label, is_dns_subdomain,
    route_kind,
};

/// Envoy Gateway adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvoyGatewayAdapter;

/// Largest route name accepted (EG names are far shorter; the bound keeps parsing cheap).
const MAX_ROUTE_NAME: usize = 1024;

/// Match segment EG writes for a rule without `matches` (seen on kind for a GRPCRoute rule
/// without matches: `grpcroute/<ns>/<name>/rule/0/match/-1/<host>`, §12 E4).
const NO_MATCH: &str = "-1";

/// Segment EG adds before the host in the route it generates for CORS preflight requests.
const CORS_PREFLIGHT: &str = "cors-preflight";

/// Parses an EG route name `httproute/<ns>/<name>/rule/<i>/match/<j>/<host>` (or `grpcroute/…`).
///
/// Returns `Ok(None)` when the name does not start with an EG route prefix (another gateway's
/// route name), and an error when it starts with one but is malformed.
pub fn parse_route_name(s: &str) -> Result<Option<(RouteKind, String, String, u32)>, MappingError> {
    let Some((prefix, _)) = s.split_once('/') else {
        return Ok(None);
    };
    let Some(kind) = route_kind(prefix) else {
        return Ok(None);
    };
    if s.len() > MAX_ROUTE_NAME {
        return Err(MappingError::RouteName("too long"));
    }
    let mut parts: Vec<&str> = s.split('/').collect();
    if parts.len() == 9 && parts[7] == CORS_PREFLIGHT {
        parts.remove(7);
    }
    let [_, ns, name, rule_kw, rule, match_kw, m, host] = parts.as_slice() else {
        return Err(MappingError::RouteName("expected 8 segments"));
    };
    if *rule_kw != "rule" || *match_kw != "match" {
        return Err(MappingError::RouteName("expected rule and match segments"));
    }
    if !is_dns_label(ns) || !is_dns_subdomain(name) {
        return Err(MappingError::RouteName("invalid namespace or name"));
    }
    let rule = index(rule)?;
    if *m != NO_MATCH {
        index(m)?;
    }
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'*'));
    if !host_ok {
        return Err(MappingError::RouteName("invalid host segment"));
    }
    Ok(Some((kind, (*ns).to_owned(), (*name).to_owned(), rule)))
}

fn index(s: &str) -> Result<u32, MappingError> {
    let ok = !s.is_empty()
        && s.len() <= 9
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(MappingError::RouteName("invalid index"));
    }
    s.parse()
        .map_err(|_| MappingError::RouteName("invalid index"))
}

/// The single route named by the `envoy-gateway` resources of route metadata, if any.
fn metadata_route(md: &RouteMetadata) -> Result<Option<BindingKey>, MappingError> {
    let Some(st) = md.filter("envoy-gateway") else {
        return Ok(None);
    };
    let Some(resources) = st.get("resources") else {
        return Ok(None);
    };
    let MdValue::List(items) = resources else {
        return Err(MappingError::Metadata("resources is not a list"));
    };
    let mut found: Option<BindingKey> = None;
    for item in items {
        let MdValue::Struct(r) = item else {
            return Err(MappingError::Metadata("resource is not a struct"));
        };
        let text = |k: &str| match r.get(k) {
            Some(MdValue::Str(s)) => Ok(Some(s.as_str())),
            None => Ok(None),
            Some(_) => Err(MappingError::Metadata("resource field is not a string")),
        };
        let kind = match text("kind")? {
            Some("HTTPRoute") => RouteKind::HttpRoute,
            Some("GRPCRoute") => RouteKind::GrpcRoute,
            _ => continue,
        };
        let (Some(ns), Some(name)) = (text("namespace")?, text("name")?) else {
            return Err(MappingError::Metadata(
                "route resource without namespace or name",
            ));
        };
        if !is_dns_label(ns) || !is_dns_subdomain(name) {
            return Err(MappingError::Metadata("invalid namespace or name"));
        }
        let key = BindingKey::Route {
            kind,
            namespace: ns.to_owned(),
            name: name.to_owned(),
            rule: None,
        };
        match &found {
            Some(prev) if *prev != key => return Err(MappingError::Ambiguous),
            _ => found = Some(key),
        }
    }
    Ok(found)
}

impl GatewayAdapter for EnvoyGatewayAdapter {
    fn kind(&self) -> GatewayKind {
        GatewayKind::EnvoyGateway
    }

    fn binding_candidates(
        &self,
        input: &MappingInput<'_>,
    ) -> Result<Vec<BindingKey>, MappingError> {
        let MappingInput::ExtProc(ctx) = input else {
            return Ok(Vec::new());
        };
        if let Some(name) = attribute_str(ctx.attributes, "xds.route_name")?
            && let Some((kind, namespace, name, rule)) = parse_route_name(name)?
        {
            return Ok(vec![
                BindingKey::Route {
                    kind,
                    namespace: namespace.clone(),
                    name: name.clone(),
                    rule: Some(rule),
                },
                BindingKey::Route {
                    kind,
                    namespace,
                    name,
                    rule: None,
                },
            ]);
        }
        if let Some(text) = attribute_str(ctx.attributes, "xds.route_metadata")? {
            let md = RouteMetadata::from_text(text.as_bytes())?;
            if let Some(key) = metadata_route(&md)? {
                return Ok(vec![key]);
            }
        }
        Ok(Vec::new())
    }
}
