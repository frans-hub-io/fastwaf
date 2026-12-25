//! Request → policy mapping (contract §7.1, ADR-06, ADR-07).
//!
//! One [`GatewayAdapter`] per gateway kind turns gateway-provided data into [`BindingKey`]
//! candidates; [`resolve`] looks them up in the snapshot's binding table. Client headers are
//! never consulted. Every parser here is strict: at most 16 KiB of input, at most 16 levels of
//! nesting, malformed input is an error ([`MappingError`]), never a partial match.
//!
//! | Gateway | Input | Key |
//! |---|---|---|
//! | Envoy Gateway | attribute `xds.route_name` `httproute/<ns>/<name>/rule/<i>/match/<j>/<host>` (or `grpcroute/…`); fallback `xds.route_metadata` `envoy-gateway.resources` | `Route{kind, ns, name, rule: i}`, then without the rule |
//! | kgateway | attribute `xds.route_metadata` (protobuf text format), else `metadata_context`: `merge.TrafficPolicy.gateway.kgateway.dev.extProc[]` = `gateway.kgateway.dev/TrafficPolicy/<ns>/<name>` | `Glue{ns, name}` (bound ones only; most specific level wins) |
//! | Istio | gRPC initial metadata `x-fastwaf-binding: <ns>/<name>`; then `xds.route_name` in the binding's own route table, for the listener and host of `xds.route_metadata` | `Glue{ns, name}`, or the route of the table |
//! | Traefik, `ExternalAuth` | path `/v1/check/<ns>/<name>` | `Glue{ns, name}` |
//! | ext_authz | `context_extensions["fastwaf.franshub.io/binding"]` = `<ns>/<name>` | `Glue{ns, name}` |

mod envoy_gateway;
mod istio;
mod kgateway;
pub mod metadata;
pub mod textproto;

use std::collections::HashMap;
use std::sync::Arc;

use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::{BindingKey, BindingResolution, Digest, GatewayKind, RouteKind, UnmappedReason};
use fastwaf_ir::{BindingTableIr, ForwardSource, GlueBindingIr, Level};
use fastwaf_snapshot::EngineSnapshot;

pub use envoy_gateway::{EnvoyGatewayAdapter, parse_route_name};
pub use istio::{BINDING_METADATA_KEY, IstioAdapter};
pub use kgateway::{KGATEWAY_FILTER_KEY, KgatewayAdapter, parse_traffic_policy_ref};

/// ext_proc attribute map key Envoy uses for `request_attributes` (measured on Envoy 1.40).
pub const EXT_PROC_ATTRIBUTES_KEY: &str = "envoy.filters.http.ext_proc";
/// ext_authz `context_extensions` key carrying `<ns>/<name>`.
pub const EXT_AUTHZ_BINDING_KEY: &str = "fastwaf.franshub.io/binding";
/// Largest mapping input any parser accepts.
pub const MAX_MAPPING_INPUT: usize = textproto::MAX_INPUT_BYTES;

/// ext_proc mapping data: attributes, metadata context and the stream's gRPC initial metadata.
#[derive(Clone, Copy, Debug)]
pub struct ExtProcContext<'a> {
    /// `ProcessingRequest.attributes`.
    pub attributes: &'a HashMap<String, Struct>,
    /// `ProcessingRequest.metadata_context`.
    pub metadata_context: Option<&'a Metadata>,
    /// Initial metadata of the gRPC stream (set by glue, e.g. Istio `initial_metadata`).
    pub grpc_metadata: &'a tonic::metadata::MetadataMap,
}

/// What an adapter maps from.
#[derive(Clone, Copy, Debug)]
pub enum MappingInput<'a> {
    /// An ext_proc stream.
    ExtProc(ExtProcContext<'a>),
    /// A forward-auth call `/v1/check/{namespace}/{name}`.
    ForwardAuth {
        /// Path namespace.
        namespace: &'a str,
        /// Path name.
        name: &'a str,
    },
    /// An ext_authz check.
    ExtAuthz {
        /// `AttributeContext.context_extensions`.
        context_extensions: &'a HashMap<String, String>,
    },
}

/// Gateway-provided mapping data failed strict parsing (`fastwaf_parse_errors_total{parser="route_metadata"}`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MappingError {
    /// The input is larger than [`MAX_MAPPING_INPUT`].
    #[error("mapping input too large")]
    TooLarge,
    /// The text format does not parse.
    #[error("route metadata: {0}")]
    Text(textproto::TextError),
    /// The metadata structure is not the expected shape.
    #[error("route metadata: {0}")]
    Metadata(&'static str),
    /// The route name does not follow the gateway's format.
    #[error("route name: {0}")]
    RouteName(&'static str),
    /// A glue reference does not follow the expected format.
    #[error("glue reference: {0}")]
    Reference(&'static str),
    /// The input names more than one route.
    #[error("ambiguous mapping")]
    Ambiguous,
}

impl MappingError {
    /// Bounded `reason` label value.
    pub fn reason(&self) -> &'static str {
        match self {
            MappingError::TooLarge | MappingError::Text(textproto::TextError::TooLarge) => {
                "too_large"
            }
            MappingError::Text(textproto::TextError::TooDeep) => "too_deep",
            MappingError::Text(textproto::TextError::Syntax { .. }) => "syntax",
            MappingError::Metadata(_) => "shape",
            MappingError::RouteName(_) => "route_name",
            MappingError::Reference(_) => "reference",
            MappingError::Ambiguous => "ambiguous",
        }
    }
}

/// Maps a request to binding keys for one gateway kind (contract §7.1).
pub trait GatewayAdapter: Send + Sync + 'static {
    /// The gateway kind.
    fn kind(&self) -> GatewayKind;

    /// Candidate keys in preference order. Empty = the input does not belong to this gateway
    /// kind (adapters are tried in configured order).
    fn binding_candidates(&self, input: &MappingInput<'_>)
    -> Result<Vec<BindingKey>, MappingError>;

    /// Ok(None) = input does not belong to this gateway kind; adapters are tried in configured order.
    fn binding_key(&self, input: &MappingInput<'_>) -> Result<Option<BindingKey>, MappingError> {
        Ok(self.binding_candidates(input)?.into_iter().next())
    }

    /// Narrows a resolution to a glue binding down to one route of it.
    fn narrow(
        &self,
        _input: &MappingInput<'_>,
        _table: &BindingTableIr,
        resolved: Resolved,
    ) -> Resolved {
        resolved
    }
}

/// The adapter for a configured gateway kind (ext_proc adapters only).
pub fn ext_proc_adapter(kind: GatewayKind) -> Option<Arc<dyn GatewayAdapter>> {
    match kind {
        GatewayKind::EnvoyGateway => Some(Arc::new(EnvoyGatewayAdapter)),
        GatewayKind::Kgateway => Some(Arc::new(KgatewayAdapter)),
        GatewayKind::Istio => Some(Arc::new(IstioAdapter)),
        _ => None,
    }
}

/// The string value of an ext_proc attribute. The canonical attributes entry is preferred; other
/// entries (gateways that name the filter differently) are searched in key order.
pub fn attribute<'a>(attrs: &'a HashMap<String, Struct>, name: &str) -> Option<&'a Value> {
    if let Some(v) = attrs
        .get(EXT_PROC_ATTRIBUTES_KEY)
        .and_then(|s| s.fields.get(name))
    {
        return Some(v);
    }
    let mut keys: Vec<&String> = attrs.keys().collect();
    keys.sort();
    keys.into_iter()
        .filter_map(|k| attrs.get(k))
        .find_map(|s| s.fields.get(name))
}

/// The string of a string-valued attribute; other kinds are errors.
pub fn attribute_str<'a>(
    attrs: &'a HashMap<String, Struct>,
    name: &str,
) -> Result<Option<&'a str>, MappingError> {
    match attribute(attrs, name).map(|v| &v.kind) {
        None | Some(None) => Ok(None),
        Some(Some(Kind::StringValue(s))) => {
            if s.len() > MAX_MAPPING_INPUT {
                Err(MappingError::TooLarge)
            } else {
                Ok(Some(s.as_str()))
            }
        }
        Some(Some(_)) => Err(MappingError::Metadata("attribute is not a string")),
    }
}

/// A Kubernetes namespace: DNS-1123 label.
pub fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// A Kubernetes object name: DNS-1123 subdomain.
pub fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

/// Parses `<ns>/<name>` (Istio metadata, ext_authz context extension).
pub fn parse_ns_name(s: &str) -> Result<(String, String), MappingError> {
    if s.len() > 64 + 253 {
        return Err(MappingError::Reference("too long"));
    }
    let mut parts = s.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(ns), Some(name), None) if is_dns_label(ns) && is_dns_subdomain(name) => {
            Ok((ns.to_owned(), name.to_owned()))
        }
        _ => Err(MappingError::Reference("expected <namespace>/<name>")),
    }
}

/// Forward-auth path mapping (Traefik `Middleware` and `ExternalAuth`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ForwardAuthAdapter;

impl GatewayAdapter for ForwardAuthAdapter {
    fn kind(&self) -> GatewayKind {
        GatewayKind::Traefik
    }

    fn binding_candidates(
        &self,
        input: &MappingInput<'_>,
    ) -> Result<Vec<BindingKey>, MappingError> {
        let MappingInput::ForwardAuth { namespace, name } = input else {
            return Ok(Vec::new());
        };
        if !is_dns_label(namespace) || !is_dns_subdomain(name) {
            return Err(MappingError::Reference("invalid namespace or name"));
        }
        Ok(vec![BindingKey::Glue {
            namespace: (*namespace).to_owned(),
            name: (*name).to_owned(),
        }])
    }
}

/// ext_authz `context_extensions` mapping.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExtAuthzAdapter;

impl GatewayAdapter for ExtAuthzAdapter {
    fn kind(&self) -> GatewayKind {
        GatewayKind::Unknown
    }

    fn binding_candidates(
        &self,
        input: &MappingInput<'_>,
    ) -> Result<Vec<BindingKey>, MappingError> {
        let MappingInput::ExtAuthz { context_extensions } = input else {
            return Ok(Vec::new());
        };
        let Some(v) = context_extensions.get(EXT_AUTHZ_BINDING_KEY) else {
            return Ok(Vec::new());
        };
        let (namespace, name) = parse_ns_name(v)?;
        Ok(vec![BindingKey::Glue { namespace, name }])
    }
}

/// How a request was resolved.
#[derive(Clone, Debug)]
pub struct Resolved {
    /// The resolution passed to the engine.
    pub resolution: BindingResolution,
    /// The gateway kind (from the adapter or the glue entry).
    pub gateway: GatewayKind,
    /// The glue entry's `forwardSource` (forward-auth only).
    pub forward_source: Option<ForwardSource>,
    /// The glue entry's kind (`TrafficPolicy`, `Middleware`, ...), for the audit reference.
    pub glue_kind: Option<String>,
    /// The mapping error, when strict parsing failed.
    pub error: Option<MappingError>,
    /// The most specific key the gateway named (the audit reference), e.g. the route with its
    /// rule index even when the route-wide binding matched.
    pub named: Option<BindingKey>,
    /// Kind of the route, when the gateway's data proves it.
    pub route_kind: Option<RouteKind>,
    /// Namespace and name of the Gateway, when the glue binding belongs to exactly one.
    pub gateway_ref: Option<(String, String)>,
}

impl Resolved {
    fn unmapped(gateway: GatewayKind, reason: UnmappedReason, error: Option<MappingError>) -> Self {
        Resolved {
            resolution: BindingResolution::Unmapped { reason },
            gateway,
            forward_source: None,
            glue_kind: None,
            error,
            named: None,
            route_kind: None,
            gateway_ref: None,
        }
    }
}

/// Which glue entries a key may match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlueFilter {
    /// Entries of exactly this gateway kind.
    Gateway(GatewayKind),
    /// Forward-auth entries (`traefik`, `external-auth`); `prefer_suffix` prefers `external-auth`.
    ForwardAuth {
        /// The call used the path-suffix route.
        prefer_suffix: bool,
    },
    /// Any gateway kind.
    Any,
}

fn route_policy(table: &BindingTableIr, key: &BindingKey) -> Option<Digest> {
    let BindingKey::Route {
        kind,
        namespace,
        name,
        rule,
    } = key
    else {
        return None;
    };
    table
        .routes
        .iter()
        .find(|r| {
            r.kind == *kind && r.namespace == *namespace && r.name == *name && r.rule == *rule
        })
        .map(|r| r.policy)
}

fn glue_entry<'a>(
    table: &'a BindingTableIr,
    key: &BindingKey,
    filter: GlueFilter,
) -> Option<&'a GlueBindingIr> {
    let BindingKey::Glue { namespace, name } = key else {
        return None;
    };
    let matches = |g: &&GlueBindingIr| g.namespace == *namespace && g.name == *name;
    match filter {
        GlueFilter::Gateway(kind) => table
            .glue
            .iter()
            .filter(matches)
            .find(|g| g.gateway_kind == kind),
        GlueFilter::Any => table.glue.iter().find(matches),
        GlueFilter::ForwardAuth { prefer_suffix } => {
            let (first, second) = if prefer_suffix {
                (GatewayKind::ExternalAuth, GatewayKind::Traefik)
            } else {
                (GatewayKind::Traefik, GatewayKind::ExternalAuth)
            };
            let pick = |k: GatewayKind| {
                table
                    .glue
                    .iter()
                    .filter(matches)
                    .find(|g| g.gateway_kind == k)
            };
            pick(first).or_else(|| pick(second))
        }
    }
}

fn level_rank(snapshot: &EngineSnapshot, digest: &Digest) -> u8 {
    snapshot
        .policy(digest)
        .and_then(|p| p.ir.origins.first().map(|o| o.level))
        .map_or(0, |l| match l {
            Level::Gateway => 1,
            Level::Listener => 2,
            Level::Route => 3,
            Level::RouteRule => 4,
        })
}

/// Looks candidate keys up in the binding table. Route candidates: the first bound one wins
/// (rule-specific before route-wide). Glue candidates: among the bound ones the most specific
/// policy level wins, ties keep candidate order.
pub fn lookup(
    snapshot: &EngineSnapshot,
    candidates: &[BindingKey],
    filter: GlueFilter,
    gateway: GatewayKind,
) -> Resolved {
    let table = &snapshot.bindings;
    let mut best: Option<(u8, &BindingKey, &GlueBindingIr)> = None;
    for key in candidates {
        match key {
            BindingKey::Route { kind, .. } => {
                if let Some(policy) = route_policy(table, key) {
                    return Resolved {
                        resolution: BindingResolution::Bound {
                            key: key.clone(),
                            policy,
                        },
                        gateway,
                        forward_source: None,
                        glue_kind: None,
                        error: None,
                        named: candidates.first().cloned(),
                        route_kind: Some(*kind),
                        gateway_ref: None,
                    };
                }
            }
            BindingKey::Glue { .. } => {
                if let Some(entry) = glue_entry(table, key, filter) {
                    let rank = entry.policy.map_or(0, |d| level_rank(snapshot, &d));
                    if best.is_none_or(|(r, _, _)| rank > r) {
                        best = Some((rank, key, entry));
                    }
                }
            }
        }
    }
    match best {
        Some((_, key, entry)) => Resolved {
            resolution: match entry.policy {
                Some(policy) => BindingResolution::Bound {
                    key: key.clone(),
                    policy,
                },
                None => BindingResolution::Unmapped {
                    reason: UnmappedReason::NotBound,
                },
            },
            gateway: if gateway == GatewayKind::Unknown {
                entry.gateway_kind
            } else {
                gateway
            },
            forward_source: entry.forward_source,
            glue_kind: Some(entry.glue_kind.clone()),
            error: None,
            named: Some(key.clone()),
            route_kind: entry.route_kind,
            gateway_ref: entry
                .gateway
                .as_ref()
                .map(|g| (entry.namespace.clone(), g.clone())),
        },
        None => Resolved {
            named: candidates.first().cloned(),
            route_kind: match candidates.first() {
                Some(BindingKey::Route { kind, .. }) => Some(*kind),
                _ => None,
            },
            ..Resolved::unmapped(gateway, UnmappedReason::NotBound, None)
        },
    }
}

/// Resolves an ext_proc request through the configured adapters in order.
pub fn resolve(
    adapters: &[Arc<dyn GatewayAdapter>],
    input: &MappingInput<'_>,
    snapshot: &EngineSnapshot,
) -> Resolved {
    // Istio's binding is part of the filter configuration. It goes first: on such a gateway the
    // route names other adapters read may be free text.
    let (istio, others): (Vec<_>, Vec<_>) = adapters
        .iter()
        .partition(|a| a.kind() == GatewayKind::Istio);
    for adapter in istio.into_iter().chain(others) {
        match adapter.binding_candidates(input) {
            Err(e) => {
                return Resolved::unmapped(adapter.kind(), UnmappedReason::MappingError, Some(e));
            }
            Ok(c) if c.is_empty() => continue,
            Ok(c) => {
                let filter = match adapter.kind() {
                    GatewayKind::Unknown => GlueFilter::Any,
                    k => GlueFilter::Gateway(k),
                };
                let resolved = lookup(snapshot, &c, filter, adapter.kind());
                return adapter.narrow(input, &snapshot.bindings, resolved);
            }
        }
    }
    Resolved::unmapped(GatewayKind::Unknown, UnmappedReason::NoAdapter, None)
}

/// The route kind for an EG route-name prefix.
pub(crate) fn route_kind(prefix: &str) -> Option<RouteKind> {
    match prefix {
        "httproute" => Some(RouteKind::HttpRoute),
        "grpcroute" => Some(RouteKind::GrpcRoute),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
