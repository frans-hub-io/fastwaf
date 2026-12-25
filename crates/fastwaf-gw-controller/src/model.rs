//! Typed views of the watched objects, read from their JSON form (only the fields the
//! controller reads). Kubernetes-free: the runtime converts watched objects to JSON, tests
//! write them as JSON.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use fastwaf_gw_model::ir::RouteKindIr;
use serde_json::Value;

use crate::plan::NsName;

/// Gateway API group.
pub const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";
/// FastWAF API group.
pub const FASTWAF_GROUP: &str = "fastwaf.franshub.io";
/// The label the API server sets on every Namespace to its name.
pub const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";

fn str_at<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

fn string_at(v: &Value, pointer: &str) -> Option<String> {
    str_at(v, pointer).map(str::to_owned)
}

fn time_at(v: &Value, pointer: &str) -> DateTime<Utc> {
    str_at(v, pointer)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_default()
}

fn array_at<'a>(v: &'a Value, pointer: &str) -> &'a [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn labels_at(v: &Value, pointer: &str) -> BTreeMap<String, String> {
    v.pointer(pointer)
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// Common metadata of a namespaced object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Namespace and name.
    pub key: NsName,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.generation`.
    pub generation: i64,
    /// `metadata.creationTimestamp`.
    pub created: DateTime<Utc>,
}

impl Meta {
    fn from_value(v: &Value) -> Option<Meta> {
        if v.pointer("/metadata/deletionTimestamp")
            .is_some_and(|d| !d.is_null())
        {
            return None;
        }
        Some(Meta {
            key: NsName {
                namespace: string_at(v, "/metadata/namespace").unwrap_or_default(),
                name: string_at(v, "/metadata/name")?,
            },
            uid: string_at(v, "/metadata/uid").unwrap_or_default(),
            generation: v
                .pointer("/metadata/generation")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            created: time_at(v, "/metadata/creationTimestamp"),
        })
    }

    /// The conflict order of Gateway API: oldest first, ties by namespace/name.
    pub fn age_key(&self) -> (DateTime<Utc>, &str, &str) {
        (self.created, &self.key.namespace, &self.key.name)
    }
}

/// A `parametersRef`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametersRef {
    /// Group.
    pub group: String,
    /// Kind.
    pub kind: String,
    /// Namespace; `None` when not written (a Gateway's reference has no such field).
    pub namespace: Option<String>,
    /// Name.
    pub name: String,
}

impl ParametersRef {
    fn from_value(v: &Value) -> Option<ParametersRef> {
        (!v.is_null()).then(|| ParametersRef {
            group: string_at(v, "/group").unwrap_or_default(),
            kind: string_at(v, "/kind").unwrap_or_default(),
            namespace: string_at(v, "/namespace"),
            name: string_at(v, "/name").unwrap_or_default(),
        })
    }
}

/// A GatewayClass.
#[derive(Clone, Debug, PartialEq)]
pub struct ClassView {
    /// Name.
    pub name: String,
    /// `metadata.generation`.
    pub generation: i64,
    /// `spec.controllerName`.
    pub controller_name: String,
    /// `spec.parametersRef`.
    pub parameters: Option<ParametersRef>,
    /// Current `status`.
    pub status: Value,
}

impl ClassView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<ClassView> {
        let meta = Meta::from_value(v)?;
        Some(ClassView {
            name: meta.key.name,
            generation: meta.generation,
            controller_name: string_at(v, "/spec/controllerName")?,
            parameters: v
                .pointer("/spec/parametersRef")
                .and_then(ParametersRef::from_value),
            status: v.get("status").cloned().unwrap_or(Value::Null),
        })
    }
}

/// A `group`/`kind` pair.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupKind {
    /// Group (`""` is core).
    pub group: String,
    /// Kind.
    pub kind: String,
}

/// A label selector (`matchLabels`, `matchExpressions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelSelector {
    /// `matchLabels`.
    pub match_labels: BTreeMap<String, String>,
    /// `matchExpressions`: key, operator, values.
    pub match_expressions: Vec<(String, String, Vec<String>)>,
}

impl LabelSelector {
    /// From a `metav1.LabelSelector` in JSON.
    pub fn from_json(v: &Value) -> LabelSelector {
        Self::from_value(v)
    }

    fn from_value(v: &Value) -> LabelSelector {
        LabelSelector {
            match_labels: labels_at(v, "/matchLabels"),
            match_expressions: array_at(v, "/matchExpressions")
                .iter()
                .filter_map(|e| {
                    Some((
                        string_at(e, "/key")?,
                        string_at(e, "/operator")?,
                        array_at(e, "/values")
                            .iter()
                            .filter_map(|s| s.as_str().map(str::to_owned))
                            .collect(),
                    ))
                })
                .collect(),
        }
    }

    /// True when `labels` match. An unknown operator never matches.
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        self.match_labels
            .iter()
            .all(|(k, v)| labels.get(k) == Some(v))
            && self.match_expressions.iter().all(|(k, op, values)| {
                let have = labels.get(k);
                match op.as_str() {
                    "In" => have.is_some_and(|h| values.contains(h)),
                    "NotIn" => have.is_none_or(|h| !values.contains(h)),
                    "Exists" => have.is_some(),
                    "DoesNotExist" => have.is_none(),
                    _ => false,
                }
            })
    }
}

/// `allowedRoutes.namespaces.from`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FromNamespaces {
    /// The Gateway's namespace (default).
    #[default]
    Same,
    /// Every namespace.
    All,
    /// Namespaces matching the selector.
    Selector(LabelSelector),
    /// Anything else: matches nothing.
    Unknown(String),
}

/// A `SecretObjectReference`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertRef {
    /// Group.
    pub group: String,
    /// Kind.
    pub kind: String,
    /// Namespace (defaulted to the Gateway's).
    pub namespace: String,
    /// Name.
    pub name: String,
}

/// `listeners[].tls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerTlsSpec {
    /// `mode` (default `Terminate`).
    pub mode: String,
    /// `certificateRefs`.
    pub certificate_refs: Vec<CertRef>,
}

/// One `spec.listeners[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerSpec {
    /// Name.
    pub name: String,
    /// Port.
    pub port: i64,
    /// Protocol as written.
    pub protocol: String,
    /// Hostname.
    pub hostname: Option<String>,
    /// TLS.
    pub tls: Option<ListenerTlsSpec>,
    /// `allowedRoutes.namespaces`.
    pub from: FromNamespaces,
    /// `allowedRoutes.kinds`, when set.
    pub kinds: Option<Vec<GroupKind>>,
}

/// `validation` of `spec.tls.frontend`: how client certificates are checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontendValidation {
    /// `caCertificateRefs`, every entry kept as written.
    pub ca_refs: Vec<CertRef>,
    /// `mode` (default `AllowValidOnly`).
    pub mode: String,
}

/// `spec.tls.frontend`: client certificate validation of a Gateway's listeners.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrontendTls {
    /// `default.validation`.
    pub default: Option<FrontendValidation>,
    /// `perPort[]`: port and its `tls.validation`. An entry replaces the default for its port,
    /// also when it has no validation.
    pub per_port: Vec<(i64, Option<FrontendValidation>)>,
}

impl FrontendTls {
    fn from_value(v: &Value, ns: &str) -> FrontendTls {
        let validation = |v: Option<&Value>| {
            v.filter(|v| !v.is_null()).map(|v| FrontendValidation {
                ca_refs: array_at(v, "/caCertificateRefs")
                    .iter()
                    .map(|r| CertRef {
                        group: string_at(r, "/group").unwrap_or_default(),
                        kind: string_at(r, "/kind").unwrap_or_default(),
                        namespace: string_at(r, "/namespace").unwrap_or_else(|| ns.to_owned()),
                        name: string_at(r, "/name").unwrap_or_default(),
                    })
                    .collect(),
                mode: string_at(v, "/mode").unwrap_or_else(|| "AllowValidOnly".to_owned()),
            })
        };
        FrontendTls {
            default: validation(v.pointer("/spec/tls/frontend/default/validation")),
            per_port: array_at(v, "/spec/tls/frontend/perPort")
                .iter()
                .map(|p| {
                    (
                        p.get("port").and_then(Value::as_i64).unwrap_or(0),
                        validation(p.pointer("/tls/validation")),
                    )
                })
                .collect(),
        }
    }

    /// The validation that applies to listeners on `port`.
    pub fn for_port(&self, port: i64) -> Option<&FrontendValidation> {
        match self.per_port.iter().find(|(p, _)| *p == port) {
            Some((_, own)) => own.as_ref(),
            None => self.default.as_ref(),
        }
    }
}

/// A Gateway.
#[derive(Clone, Debug, PartialEq)]
pub struct GatewayView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.gatewayClassName`.
    pub class: String,
    /// Listeners in spec order.
    pub listeners: Vec<ListenerSpec>,
    /// `spec.tls.frontend`.
    pub frontend: FrontendTls,
    /// `spec.addresses` is non-empty.
    pub has_addresses: bool,
    /// `spec.infrastructure.parametersRef`.
    pub parameters: Option<ParametersRef>,
    /// Current `status`.
    pub status: Value,
}

impl GatewayView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<GatewayView> {
        let meta = Meta::from_value(v)?;
        let ns = meta.key.namespace.clone();
        let listeners = array_at(v, "/spec/listeners")
            .iter()
            .filter_map(|l| {
                let from = match str_at(l, "/allowedRoutes/namespaces/from").unwrap_or("Same") {
                    "Same" => FromNamespaces::Same,
                    "All" => FromNamespaces::All,
                    "Selector" => FromNamespaces::Selector(
                        l.pointer("/allowedRoutes/namespaces/selector")
                            .map(LabelSelector::from_value)
                            .unwrap_or_default(),
                    ),
                    other => FromNamespaces::Unknown(other.to_owned()),
                };
                let kinds = l
                    .pointer("/allowedRoutes/kinds")
                    .and_then(Value::as_array)
                    .map(|ks| {
                        ks.iter()
                            .filter_map(|k| {
                                Some(GroupKind {
                                    group: string_at(k, "/group")
                                        .unwrap_or_else(|| GATEWAY_GROUP.to_owned()),
                                    kind: string_at(k, "/kind")?,
                                })
                            })
                            .collect()
                    });
                let tls = l
                    .get("tls")
                    .filter(|t| !t.is_null())
                    .map(|t| ListenerTlsSpec {
                        mode: string_at(t, "/mode").unwrap_or_else(|| "Terminate".to_owned()),
                        certificate_refs: array_at(t, "/certificateRefs")
                            .iter()
                            .filter_map(|r| {
                                Some(CertRef {
                                    group: string_at(r, "/group").unwrap_or_default(),
                                    kind: string_at(r, "/kind").unwrap_or_else(|| "Secret".into()),
                                    namespace: string_at(r, "/namespace")
                                        .unwrap_or_else(|| ns.clone()),
                                    name: string_at(r, "/name")?,
                                })
                            })
                            .collect(),
                    });
                Some(ListenerSpec {
                    name: string_at(l, "/name")?,
                    port: l.get("port").and_then(Value::as_i64).unwrap_or(0),
                    protocol: string_at(l, "/protocol").unwrap_or_default(),
                    hostname: string_at(l, "/hostname"),
                    tls,
                    from,
                    kinds,
                })
            })
            .collect();
        Some(GatewayView {
            class: string_at(v, "/spec/gatewayClassName")?,
            listeners,
            frontend: FrontendTls::from_value(v, &ns),
            has_addresses: !array_at(v, "/spec/addresses").is_empty(),
            parameters: v
                .pointer("/spec/infrastructure/parametersRef")
                .and_then(ParametersRef::from_value),
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

/// A route `parentRef`.
#[derive(Clone, Debug, PartialEq)]
pub struct ParentRef {
    /// Group (default Gateway API).
    pub group: String,
    /// Kind (default `Gateway`).
    pub kind: String,
    /// Namespace (default: the route's).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `sectionName`.
    pub section_name: Option<String>,
    /// `port`.
    pub port: Option<i64>,
    /// The parentRef as written (echoed into `status.parents[].parentRef`).
    pub raw: Value,
}

impl ParentRef {
    /// True when this reference names the Gateway `gateway`.
    pub fn is_gateway(&self, gateway: &NsName) -> bool {
        self.group == GATEWAY_GROUP
            && self.kind == "Gateway"
            && self.namespace == gateway.namespace
            && self.name == gateway.name
    }
}

/// A route `backendRef`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendRef {
    /// Group (default core).
    pub group: String,
    /// Kind (default `Service`).
    pub kind: String,
    /// Namespace (default: the route's).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Port.
    pub port: Option<i64>,
    /// Weight (default 1).
    pub weight: u32,
}

impl BackendRef {
    /// From a `backendRefs[]` entry of a route in `ns`.
    pub fn from_value(b: &Value, ns: &str) -> Option<BackendRef> {
        Some(BackendRef {
            group: string_at(b, "/group").unwrap_or_default(),
            kind: string_at(b, "/kind").unwrap_or_else(|| "Service".into()),
            namespace: string_at(b, "/namespace").unwrap_or_else(|| ns.to_owned()),
            name: string_at(b, "/name")?,
            port: b.get("port").and_then(Value::as_i64),
            weight: b
                .get("weight")
                .and_then(Value::as_u64)
                .map(|w| u32::try_from(w).unwrap_or(u32::MAX))
                .unwrap_or(1),
        })
    }
}

/// A route of any of the five kinds.
#[derive(Clone, Debug, PartialEq)]
pub struct RouteView {
    /// Kind.
    pub kind: RouteKindIr,
    /// Metadata.
    pub meta: Meta,
    /// `spec.parentRefs`.
    pub parent_refs: Vec<ParentRef>,
    /// `spec.hostnames` (TLSRoute, HTTPRoute and GRPCRoute).
    pub hostnames: Vec<String>,
    /// Every `rules[].backendRefs[]`, and the backends of the `RequestMirror` filters.
    pub backends: Vec<BackendRef>,
    /// `spec.rules` of an HTTPRoute or GRPCRoute as written, so that a field this controller
    /// does not know is seen and not skipped; empty for the other kinds.
    pub rules: Vec<Value>,
    /// Current `status`.
    pub status: Value,
}

/// The Gateway API kind name of a route kind.
pub fn route_kind_name(kind: RouteKindIr) -> &'static str {
    match kind {
        RouteKindIr::Tls => "TLSRoute",
        RouteKindIr::Tcp => "TCPRoute",
        RouteKindIr::Udp => "UDPRoute",
        RouteKindIr::Http => "HTTPRoute",
        RouteKindIr::Grpc => "GRPCRoute",
    }
}

/// The route kind of a Gateway API kind name.
pub fn route_kind_of(name: &str) -> Option<RouteKindIr> {
    match name {
        "TLSRoute" => Some(RouteKindIr::Tls),
        "TCPRoute" => Some(RouteKindIr::Tcp),
        "UDPRoute" => Some(RouteKindIr::Udp),
        "HTTPRoute" => Some(RouteKindIr::Http),
        "GRPCRoute" => Some(RouteKindIr::Grpc),
        _ => None,
    }
}

impl RouteView {
    /// From the object's JSON.
    pub fn from_value(kind: RouteKindIr, v: &Value) -> Option<RouteView> {
        let meta = Meta::from_value(v)?;
        let ns = meta.key.namespace.clone();
        let parent_refs = array_at(v, "/spec/parentRefs")
            .iter()
            .filter_map(|p| {
                Some(ParentRef {
                    group: string_at(p, "/group").unwrap_or_else(|| GATEWAY_GROUP.to_owned()),
                    kind: string_at(p, "/kind").unwrap_or_else(|| "Gateway".to_owned()),
                    namespace: string_at(p, "/namespace").unwrap_or_else(|| ns.clone()),
                    name: string_at(p, "/name")?,
                    section_name: string_at(p, "/sectionName"),
                    port: p.get("port").and_then(Value::as_i64),
                    raw: p.clone(),
                })
            })
            .collect();
        let backends = array_at(v, "/spec/rules")
            .iter()
            .flat_map(|r| {
                let mirrors = array_at(r, "/filters")
                    .iter()
                    .filter_map(|f| f.pointer("/requestMirror/backendRef"))
                    .filter(|_| kind.is_http());
                array_at(r, "/backendRefs").iter().chain(mirrors)
            })
            .filter_map(|b| BackendRef::from_value(b, &ns))
            .collect();
        Some(RouteView {
            kind,
            hostnames: array_at(v, "/spec/hostnames")
                .iter()
                .filter_map(|h| h.as_str().map(str::to_ascii_lowercase))
                .collect(),
            parent_refs,
            backends,
            rules: if kind.is_http() {
                array_at(v, "/spec/rules").to_vec()
            } else {
                Vec::new()
            },
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

/// A ReferenceGrant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    /// Namespace (the target namespace).
    pub namespace: String,
    /// `spec.from`: group, kind, namespace.
    pub from: Vec<(String, String, String)>,
    /// `spec.to`: group, kind, optional name.
    pub to: Vec<(String, String, Option<String>)>,
}

impl GrantView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<GrantView> {
        let meta = Meta::from_value(v)?;
        Some(GrantView {
            namespace: meta.key.namespace,
            from: array_at(v, "/spec/from")
                .iter()
                .filter_map(|f| {
                    Some((
                        string_at(f, "/group").unwrap_or_default(),
                        string_at(f, "/kind")?,
                        string_at(f, "/namespace")?,
                    ))
                })
                .collect(),
            to: array_at(v, "/spec/to")
                .iter()
                .filter_map(|t| {
                    Some((
                        string_at(t, "/group").unwrap_or_default(),
                        string_at(t, "/kind")?,
                        string_at(t, "/name"),
                    ))
                })
                .collect(),
        })
    }

    /// True when this grant lets `(from_group, from_kind)` objects in `from_ns` reference the
    /// `(to_group, to_kind)` object `to_name` in this grant's namespace.
    pub fn permits(
        &self,
        from: (&str, &str, &str),
        to_group: &str,
        to_kind: &str,
        to_name: &str,
    ) -> bool {
        self.from
            .iter()
            .any(|(g, k, n)| g == from.0 && k == from.1 && n == from.2)
            && self.to.iter().any(|(g, k, n)| {
                g == to_group && k == to_kind && n.as_deref().is_none_or(|n| n == to_name)
            })
    }
}

/// One Service port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePortView {
    /// Name.
    pub name: Option<String>,
    /// Port.
    pub port: i64,
    /// Protocol (`TCP` default).
    pub protocol: String,
    /// `targetPort` (number or name; defaults to `port`).
    pub target_port: Value,
    /// `appProtocol`.
    pub app_protocol: Option<String>,
}

/// A Service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceView {
    /// Namespace and name.
    pub key: NsName,
    /// `spec.type`.
    pub type_: String,
    /// `spec.clusterIPs` (or `spec.clusterIP`); `["None"]` for a headless Service.
    pub cluster_ips: Vec<String>,
    /// Ports.
    pub ports: Vec<ServicePortView>,
    /// `spec.selector`.
    pub selector: BTreeMap<String, String>,
    /// `status.loadBalancer.ingress[]`: `(IPAddress | Hostname, value)`.
    pub ingress: Vec<(String, String)>,
}

impl ServiceView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<ServiceView> {
        let meta = Meta::from_value(v)?;
        let mut cluster_ips: Vec<String> = array_at(v, "/spec/clusterIPs")
            .iter()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect();
        if cluster_ips.is_empty()
            && let Some(ip) = string_at(v, "/spec/clusterIP")
        {
            cluster_ips.push(ip);
        }
        Some(ServiceView {
            key: meta.key,
            type_: string_at(v, "/spec/type").unwrap_or_else(|| "ClusterIP".into()),
            cluster_ips,
            ports: array_at(v, "/spec/ports")
                .iter()
                .filter_map(|p| {
                    let port = p.get("port").and_then(Value::as_i64)?;
                    Some(ServicePortView {
                        name: string_at(p, "/name"),
                        port,
                        protocol: string_at(p, "/protocol").unwrap_or_else(|| "TCP".into()),
                        target_port: p
                            .get("targetPort")
                            .cloned()
                            .unwrap_or_else(|| Value::from(port)),
                        app_protocol: string_at(p, "/appProtocol"),
                    })
                })
                .collect(),
            selector: labels_at(v, "/spec/selector"),
            ingress: array_at(v, "/status/loadBalancer/ingress")
                .iter()
                .filter_map(|i| {
                    if let Some(ip) = string_at(i, "/ip") {
                        Some(("IPAddress".to_owned(), ip))
                    } else {
                        string_at(i, "/hostname").map(|h| ("Hostname".to_owned(), h))
                    }
                })
                .collect(),
        })
    }

    /// True for a headless Service.
    pub fn headless(&self) -> bool {
        self.cluster_ips.is_empty() || self.cluster_ips.iter().any(|ip| ip == "None")
    }
}

/// A `kubernetes.io/tls` Secret, read by name (contract amendment A27-C). The key stays in
/// memory only and is zeroed when the view is dropped (GW-18).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretView {
    /// Namespace and name.
    pub key: NsName,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.resourceVersion`.
    pub resource_version: String,
    /// `type`.
    pub type_: String,
    /// `data["tls.crt"]`, decoded.
    pub cert_pem: Vec<u8>,
    /// `data["tls.key"]`, decoded.
    pub key_pem: Vec<u8>,
    /// Why the Secret's data was not kept (too large, over the controller's budget); the data
    /// fields are then empty.
    pub problem: Option<String>,
}

impl Drop for SecretView {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key_pem);
    }
}

impl std::fmt::Debug for SecretView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretView")
            .field("key", &self.key)
            .field("type", &self.type_)
            .finish_non_exhaustive()
    }
}

/// A ConfigMap that holds a CA bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaConfigMapView {
    /// Namespace and name.
    pub key: NsName,
    /// `data["ca.crt"]`.
    pub ca_pem: Option<String>,
    /// Why the data was not kept (too large, over the controller's budget); `ca_pem` is then
    /// empty.
    pub problem: Option<String>,
}

/// A `BackendTLSPolicy`.
#[derive(Clone, Debug, PartialEq)]
pub struct BackendTlsPolicyView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.targetRefs`; `sectionName` is a Service port name.
    pub target_refs: Vec<TargetRef>,
    /// `spec.validation.caCertificateRefs`, in the policy's namespace.
    pub ca_refs: Vec<CertRef>,
    /// `spec.validation.wellKnownCACertificates`.
    pub well_known: Option<String>,
    /// `spec.validation.hostname`.
    pub hostname: String,
    /// `spec.validation.subjectAltNames`: type and value.
    pub sans: Vec<(String, String)>,
    /// Keys of `spec.options`.
    pub options: Vec<String>,
    /// Current `status`.
    pub status: Value,
}

impl BackendTlsPolicyView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<BackendTlsPolicyView> {
        let meta = Meta::from_value(v)?;
        Some(BackendTlsPolicyView {
            target_refs: array_at(v, "/spec/targetRefs")
                .iter()
                .filter_map(|t| {
                    Some(TargetRef {
                        group: string_at(t, "/group").unwrap_or_default(),
                        kind: string_at(t, "/kind")?,
                        name: string_at(t, "/name")?,
                        section_name: string_at(t, "/sectionName").filter(|s| !s.is_empty()),
                    })
                })
                .collect(),
            ca_refs: array_at(v, "/spec/validation/caCertificateRefs")
                .iter()
                .map(|r| CertRef {
                    group: string_at(r, "/group").unwrap_or_default(),
                    kind: string_at(r, "/kind").unwrap_or_default(),
                    namespace: meta.key.namespace.clone(),
                    name: string_at(r, "/name").unwrap_or_default(),
                })
                .collect(),
            well_known: string_at(v, "/spec/validation/wellKnownCACertificates")
                .filter(|s| !s.is_empty()),
            hostname: string_at(v, "/spec/validation/hostname").unwrap_or_default(),
            sans: array_at(v, "/spec/validation/subjectAltNames")
                .iter()
                .map(|s| {
                    let type_ = string_at(s, "/type").unwrap_or_default();
                    let field = if type_ == "URI" { "/uri" } else { "/hostname" };
                    let value = string_at(s, field).unwrap_or_default();
                    (type_, value)
                })
                .collect(),
            options: labels_at(v, "/spec/options").into_keys().collect(),
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

/// A `FastWafRoutePolicy`: optional features and the authentication of routes.
#[derive(Clone, Debug, PartialEq)]
pub struct RoutePolicyView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.targetRefs`; `sectionName` is the name of a rule.
    pub target_refs: Vec<TargetRef>,
    /// `spec`.
    pub spec: Value,
    /// Current `status`.
    pub status: Value,
}

impl RoutePolicyView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<RoutePolicyView> {
        Some(RoutePolicyView {
            meta: Meta::from_value(v)?,
            target_refs: array_at(v, "/spec/targetRefs")
                .iter()
                .filter_map(TargetRef::from_value)
                .collect(),
            spec: v.get("spec").cloned().unwrap_or(Value::Null),
            status: v.get("status").cloned().unwrap_or(Value::Null),
        })
    }
}

/// A `FastWafProxyConfig`: how many proxies a Gateway gets and how they are exposed.
#[derive(Clone, Debug, PartialEq)]
pub struct ProxyConfigView {
    /// Metadata.
    pub meta: Meta,
    /// `spec`.
    pub spec: Value,
}

impl ProxyConfigView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<ProxyConfigView> {
        Some(ProxyConfigView {
            meta: Meta::from_value(v)?,
            spec: v.get("spec").cloned().unwrap_or(Value::Null),
        })
    }
}

/// A `FastWafBrokerPolicy` (spike name, `fastwaf.franshub.io/v1alpha1`).
#[derive(Clone, Debug, PartialEq)]
pub struct BrokerPolicyView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.targetRefs`: group, kind, name.
    pub target_refs: Vec<(String, String, String)>,
    /// `spec.mqtt`.
    pub mqtt: Value,
    /// Current `status`.
    pub status: Value,
}

/// A policy target in the policy's namespace, with an optional `sectionName`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRef {
    /// Group (default Gateway API).
    pub group: String,
    /// Kind.
    pub kind: String,
    /// Name.
    pub name: String,
    /// `sectionName` (a listener name of a Gateway).
    pub section_name: Option<String>,
}

impl TargetRef {
    fn from_value(v: &Value) -> Option<TargetRef> {
        Some(TargetRef {
            group: string_at(v, "/group").unwrap_or_else(|| GATEWAY_GROUP.to_owned()),
            kind: string_at(v, "/kind")?,
            name: string_at(v, "/name")?,
            section_name: string_at(v, "/sectionName"),
        })
    }

    /// True when this reference names the Gateway `gateway` (same namespace as the policy).
    pub fn is_gateway(&self, policy_ns: &str, gateway: &NsName) -> bool {
        self.group == GATEWAY_GROUP
            && self.kind == "Gateway"
            && policy_ns == gateway.namespace
            && self.name == gateway.name
    }
}

/// A `FastWafListenerOverride`: a temporary `Observe` or `Passthrough` mode for one listener
/// (GW-15).
#[derive(Clone, Debug, PartialEq)]
pub struct ListenerOverrideView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.targetRef`.
    pub target: Option<TargetRef>,
    /// `spec.mode` as written.
    pub mode: String,
    /// `spec.expiresAt`, when it parses.
    pub expires_at: Option<DateTime<Utc>>,
    /// `spec.reason`.
    pub reason: String,
    /// Current `status`.
    pub status: Value,
}

impl ListenerOverrideView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<ListenerOverrideView> {
        let meta = Meta::from_value(v)?;
        Some(ListenerOverrideView {
            target: v.pointer("/spec/targetRef").and_then(TargetRef::from_value),
            mode: string_at(v, "/spec/mode").unwrap_or_default(),
            expires_at: str_at(v, "/spec/expiresAt")
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc)),
            reason: string_at(v, "/spec/reason").unwrap_or_default(),
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

/// A `FastWafListenerPolicy`: L4 limits and HTTP settings for the listeners of a Gateway, or for one listener.
#[derive(Clone, Debug, PartialEq)]
pub struct ListenerPolicyView {
    /// Metadata.
    pub meta: Meta,
    /// `spec.targetRefs`.
    pub target_refs: Vec<TargetRef>,
    /// `spec.limits`.
    pub limits: Value,
    /// `spec.udp`.
    pub udp: Value,
    /// `spec.http`.
    pub http: Value,
    /// Current `status`.
    pub status: Value,
}

impl ListenerPolicyView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<ListenerPolicyView> {
        let meta = Meta::from_value(v)?;
        Some(ListenerPolicyView {
            target_refs: array_at(v, "/spec/targetRefs")
                .iter()
                .filter_map(TargetRef::from_value)
                .collect(),
            limits: v.pointer("/spec/limits").cloned().unwrap_or(Value::Null),
            udp: v.pointer("/spec/udp").cloned().unwrap_or(Value::Null),
            http: v.pointer("/spec/http").cloned().unwrap_or(Value::Null),
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

impl BrokerPolicyView {
    /// From the object's JSON.
    pub fn from_value(v: &Value) -> Option<BrokerPolicyView> {
        let meta = Meta::from_value(v)?;
        Some(BrokerPolicyView {
            target_refs: array_at(v, "/spec/targetRefs")
                .iter()
                .filter_map(|t| {
                    Some((
                        string_at(t, "/group").unwrap_or_else(|| GATEWAY_GROUP.to_owned()),
                        string_at(t, "/kind")?,
                        string_at(t, "/name")?,
                    ))
                })
                .collect(),
            mqtt: v.pointer("/spec/mqtt").cloned().unwrap_or(Value::Null),
            status: v.get("status").cloned().unwrap_or(Value::Null),
            meta,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn selectors_match_labels_and_expressions() {
        let s = LabelSelector::from_value(&json!({
            "matchLabels": {"a": "1"},
            "matchExpressions": [
                {"key": "b", "operator": "In", "values": ["x", "y"]},
                {"key": "c", "operator": "DoesNotExist"}
            ]
        }));
        let l = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>()
        };
        assert!(s.matches(&l(&[("a", "1"), ("b", "y")])));
        assert!(!s.matches(&l(&[("a", "1"), ("b", "z")])));
        assert!(!s.matches(&l(&[("a", "1"), ("b", "x"), ("c", "")])));
        assert!(!s.matches(&l(&[("b", "x")])));
    }

    #[test]
    fn defaults_are_applied_to_refs() {
        let r = RouteView::from_value(
            RouteKindIr::Tcp,
            &json!({
                "metadata": {"namespace": "app", "name": "r", "generation": 3},
                "spec": {
                    "parentRefs": [{"name": "gw"}],
                    "rules": [{"backendRefs": [{"name": "svc", "port": 80}, {"name": "b", "port": 81, "weight": 0}]}]
                }
            }),
        )
        .unwrap();
        assert_eq!(r.parent_refs[0].namespace, "app");
        assert_eq!(r.parent_refs[0].kind, "Gateway");
        assert_eq!(r.parent_refs[0].group, GATEWAY_GROUP);
        assert_eq!(r.backends[0].kind, "Service");
        assert_eq!(r.backends[0].weight, 1);
        assert_eq!(r.backends[1].weight, 0);
        assert_eq!(r.meta.generation, 3);
        let deleting = json!({"metadata": {"namespace": "a", "name": "b", "deletionTimestamp": "2026-01-01T00:00:00Z"}, "spec": {}});
        assert!(RouteView::from_value(RouteKindIr::Tcp, &deleting).is_none());
    }

    #[test]
    fn grants_need_matching_from_and_to() {
        let g = GrantView::from_value(&json!({
            "metadata": {"namespace": "backend", "name": "g"},
            "spec": {
                "from": [{"group": GATEWAY_GROUP, "kind": "TCPRoute", "namespace": "app"}],
                "to": [{"group": "", "kind": "Service", "name": "svc"}]
            }
        }))
        .unwrap();
        assert!(g.permits((GATEWAY_GROUP, "TCPRoute", "app"), "", "Service", "svc"));
        assert!(!g.permits((GATEWAY_GROUP, "TCPRoute", "app"), "", "Service", "other"));
        assert!(!g.permits((GATEWAY_GROUP, "UDPRoute", "app"), "", "Service", "svc"));
        assert!(!g.permits((GATEWAY_GROUP, "TCPRoute", "other"), "", "Service", "svc"));
    }
}
