//! Typed views of the watched objects (only the fields the controller reads).

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use fastwaf_core::{PolicyKey, RouteKind};
use kube::api::ApiResource;
use kube::core::DynamicObject;
use serde_json::Value;

use crate::crd::{FastWafPolicy, FastWafPolicySpec, FastWafPolicyStatus};
use crate::plugin::ReferenceGrantIndex;

/// Gateway API group.
pub const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";

/// `(namespace, name)`.
pub type NsName = (String, String);

/// A route key: kind, namespace, name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteKey {
    /// Kind.
    pub kind: RouteKind,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
}

impl RouteKey {
    /// `HTTPRoute/shop/orders`.
    pub fn display(&self) -> String {
        format!("{}/{}/{}", kind_str(self.kind), self.namespace, self.name)
    }
}

/// The Gateway API kind name of a route kind.
pub fn kind_str(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::HttpRoute => "HTTPRoute",
        RouteKind::GrpcRoute => "GRPCRoute",
    }
}

/// API resources of the watched Gateway API kinds.
pub fn gateway_api_resource(kind: &str) -> ApiResource {
    let (version, plural) = match kind {
        "GatewayClass" => ("v1", "gatewayclasses"),
        "Gateway" => ("v1", "gateways"),
        "HTTPRoute" => ("v1", "httproutes"),
        "GRPCRoute" => ("v1", "grpcroutes"),
        "ReferenceGrant" => ("v1beta1", "referencegrants"),
        _ => ("v1", "unknown"),
    };
    ApiResource {
        group: GATEWAY_GROUP.into(),
        version: version.into(),
        api_version: format!("{GATEWAY_GROUP}/{version}"),
        kind: kind.into(),
        plural: plural.into(),
    }
}

/// A FastWafPolicy.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyView {
    /// Namespace and name.
    pub key: PolicyKey,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.generation`.
    pub generation: i64,
    /// `metadata.creationTimestamp`.
    pub created: DateTime<Utc>,
    /// Spec.
    pub spec: FastWafPolicySpec,
    /// Current status.
    pub status: Option<FastWafPolicyStatus>,
}

impl PolicyView {
    /// From the object; `None` for objects without name, namespace or uid, or being deleted.
    pub fn from_object(p: &FastWafPolicy) -> Option<Self> {
        if p.metadata.deletion_timestamp.is_some() {
            return None;
        }
        let created = p
            .metadata
            .creation_timestamp
            .as_ref()
            .and_then(|t| DateTime::<Utc>::from_timestamp_micros(t.0.as_microsecond()))
            .unwrap_or_default();
        Some(PolicyView {
            key: PolicyKey::new(p.metadata.namespace.clone()?, p.metadata.name.clone()?),
            uid: p.metadata.uid.clone()?,
            generation: p.metadata.generation.unwrap_or(0),
            created,
            spec: p.spec.clone(),
            status: p.status.clone(),
        })
    }

    /// The GEP-713 conflict order: oldest first, ties by namespace/name.
    pub fn conflict_order(&self) -> (DateTime<Utc>, String, String) {
        (
            self.created,
            self.key.namespace.clone(),
            self.key.name.clone(),
        )
    }
}

/// A GatewayClass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassView {
    /// Name.
    pub name: String,
    /// `spec.controllerName`.
    pub controller_name: String,
}

impl ClassView {
    /// From the object.
    pub fn from_object(o: &DynamicObject) -> Option<Self> {
        Some(ClassView {
            name: o.metadata.name.clone()?,
            controller_name: o.data.pointer("/spec/controllerName")?.as_str()?.to_owned(),
        })
    }
}

/// The label key the API server sets on every Namespace to its name.
pub const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";

/// A label selector (`matchLabels`, `matchExpressions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelSelectorView {
    /// `matchLabels`.
    pub match_labels: BTreeMap<String, String>,
    /// `matchExpressions`: key, operator, values.
    pub match_expressions: Vec<(String, String, Vec<String>)>,
}

impl LabelSelectorView {
    fn parse(v: &Value) -> Self {
        let match_labels = v
            .get("matchLabels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        let match_expressions = v
            .get("matchExpressions")
            .and_then(Value::as_array)
            .map(|es| {
                es.iter()
                    .map(|e| {
                        let s = |k: &str| {
                            e.get(k)
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned()
                        };
                        let values = e
                            .get("values")
                            .and_then(Value::as_array)
                            .map(|vs| {
                                vs.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        (s("key"), s("operator"), values)
                    })
                    .collect()
            })
            .unwrap_or_default();
        LabelSelectorView {
            match_labels,
            match_expressions,
        }
    }

    /// True when `labels` satisfy the selector (an empty selector matches everything; an
    /// unknown operator matches nothing).
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        self.match_labels
            .iter()
            .all(|(k, v)| labels.get(k) == Some(v))
            && self.match_expressions.iter().all(|(k, op, values)| {
                let value = labels.get(k);
                match op.as_str() {
                    "In" => value.is_some_and(|v| values.contains(v)),
                    "NotIn" => value.is_none_or(|v| !values.contains(v)),
                    "Exists" => value.is_some(),
                    "DoesNotExist" => value.is_none(),
                    _ => false,
                }
            })
    }
}

/// `allowedRoutes.namespaces.from` of a listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteNamespaces {
    /// `Same` (the default): routes in the Gateway's namespace.
    Same,
    /// `All`.
    All,
    /// `Selector`: routes in namespaces whose labels match (`None`: no selector given, matches
    /// nothing).
    Selector(Option<LabelSelectorView>),
    /// A value this controller does not know: matches nothing.
    Other(String),
}

/// `allowedRoutes` of a listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedRoutesView {
    /// `namespaces.from` (and `namespaces.selector`).
    pub namespaces: RouteNamespaces,
    /// `kinds`: group and kind (empty: the kinds of the listener protocol).
    pub kinds: Vec<(String, String)>,
}

impl Default for AllowedRoutesView {
    fn default() -> Self {
        AllowedRoutesView {
            namespaces: RouteNamespaces::Same,
            kinds: Vec::new(),
        }
    }
}

impl AllowedRoutesView {
    /// Routes of every namespace, kinds by protocol.
    pub fn all() -> Self {
        AllowedRoutesView {
            namespaces: RouteNamespaces::All,
            kinds: Vec::new(),
        }
    }

    fn parse(v: Option<&Value>) -> Self {
        let Some(v) = v else {
            return AllowedRoutesView::default();
        };
        let ns = v.get("namespaces");
        let namespaces = match ns.and_then(|n| n.get("from")).and_then(Value::as_str) {
            None | Some("Same") => RouteNamespaces::Same,
            Some("All") => RouteNamespaces::All,
            Some("Selector") => RouteNamespaces::Selector(
                ns.and_then(|n| n.get("selector"))
                    .filter(|s| s.is_object())
                    .map(LabelSelectorView::parse),
            ),
            Some(other) => RouteNamespaces::Other(other.to_owned()),
        };
        let kinds = v
            .get("kinds")
            .and_then(Value::as_array)
            .map(|ks| {
                ks.iter()
                    .filter_map(|k| {
                        let group = match k.get("group").and_then(Value::as_str) {
                            None => GATEWAY_GROUP,
                            Some(g) => g,
                        };
                        Some((group.to_owned(), k.get("kind")?.as_str()?.to_owned()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        AllowedRoutesView { namespaces, kinds }
    }
}

/// A Gateway listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerView {
    /// Name.
    pub name: String,
    /// Port.
    pub port: u16,
    /// Protocol.
    pub protocol: String,
    /// `hostname` (lowercase); `None` matches every host.
    pub hostname: Option<String>,
    /// `allowedRoutes`.
    pub allowed_routes: AllowedRoutesView,
}

impl ListenerView {
    /// A listener without hostname that admits routes of every namespace.
    pub fn open(name: &str, port: u16, protocol: &str) -> Self {
        ListenerView {
            name: name.to_owned(),
            port,
            protocol: protocol.to_owned(),
            hostname: None,
            allowed_routes: AllowedRoutesView::all(),
        }
    }

    fn parse(l: &Value) -> Option<Self> {
        Some(ListenerView {
            name: l.get("name")?.as_str()?.to_owned(),
            port: u16::try_from(l.get("port")?.as_u64()?).ok()?,
            protocol: l
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            hostname: l
                .get("hostname")
                .and_then(Value::as_str)
                .filter(|h| !h.is_empty())
                .map(str::to_ascii_lowercase),
            allowed_routes: AllowedRoutesView::parse(l.get("allowedRoutes")),
        })
    }
}

/// A Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayView {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `spec.gatewayClassName`.
    pub class: String,
    /// Listeners.
    pub listeners: Vec<ListenerView>,
}

impl GatewayView {
    /// From the object.
    pub fn from_object(o: &DynamicObject) -> Option<Self> {
        if o.metadata.deletion_timestamp.is_some() {
            return None;
        }
        let listeners = o
            .data
            .pointer("/spec/listeners")
            .and_then(Value::as_array)
            .map(|ls| ls.iter().filter_map(ListenerView::parse).collect())
            .unwrap_or_default();
        Some(GatewayView {
            namespace: o.metadata.namespace.clone()?,
            name: o.metadata.name.clone()?,
            uid: o.metadata.uid.clone().unwrap_or_default(),
            class: o
                .data
                .pointer("/spec/gatewayClassName")?
                .as_str()?
                .to_owned(),
            listeners,
        })
    }

    /// `(namespace, name)`.
    pub fn key(&self) -> NsName {
        (self.namespace.clone(), self.name.clone())
    }
}

/// A route `parentRefs[]` entry (namespace defaulted to the route's).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ParentRefView {
    /// Group (default Gateway API).
    pub group: String,
    /// Kind (default Gateway).
    pub kind: String,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Listener name.
    pub section_name: Option<String>,
    /// Port.
    pub port: Option<u16>,
}

impl ParentRefView {
    fn parse(v: &Value, route_ns: &str) -> Option<Self> {
        Some(ParentRefView {
            group: v
                .get("group")
                .and_then(Value::as_str)
                .unwrap_or(GATEWAY_GROUP)
                .to_owned(),
            kind: v
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("Gateway")
                .to_owned(),
            namespace: v
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or(route_ns)
                .to_owned(),
            name: v.get("name")?.as_str()?.to_owned(),
            section_name: v
                .get("sectionName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            port: v
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok()),
        })
    }

    /// True for a Gateway parent.
    pub fn is_gateway(&self) -> bool {
        self.group == GATEWAY_GROUP && self.kind == "Gateway"
    }
}

/// One `status.parents[]` entry of a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteParentStatusView {
    /// The parent.
    pub parent: ParentRefView,
    /// `controllerName`.
    pub controller_name: String,
    /// `Accepted=True`.
    pub accepted: bool,
}

/// An `ExtensionRef` filter on a route rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionRefView {
    /// Group.
    pub group: String,
    /// Kind.
    pub kind: String,
    /// Name.
    pub name: String,
}

/// An HTTPRoute or GRPCRoute.
#[derive(Clone, Debug, PartialEq)]
pub struct RouteView {
    /// Key.
    pub key: RouteKey,
    /// `metadata.uid`.
    pub uid: String,
    /// Parent references.
    pub parent_refs: Vec<ParentRefView>,
    /// `spec.hostnames` (lowercase; empty matches every listener hostname).
    pub hostnames: Vec<String>,
    /// `spec.rules[].name`.
    pub rule_names: Vec<Option<String>>,
    /// `ExtensionRef` filters per rule.
    pub extension_refs: Vec<Vec<ExtensionRefView>>,
    /// `status.parents[]`.
    pub parents_status: Vec<RouteParentStatusView>,
    /// The object (Traefik patch mode).
    pub raw: Arc<DynamicObject>,
}

impl RouteView {
    /// From the object.
    pub fn from_object(kind: RouteKind, o: &DynamicObject) -> Option<Self> {
        if o.metadata.deletion_timestamp.is_some() {
            return None;
        }
        let ns = o.metadata.namespace.clone()?;
        let parent_refs = o
            .data
            .pointer("/spec/parentRefs")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|p| ParentRefView::parse(p, &ns))
                    .collect()
            })
            .unwrap_or_default();
        let hostnames = o
            .data
            .pointer("/spec/hostnames")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        let rules = o
            .data
            .pointer("/spec/rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let rule_names = rules
            .iter()
            .map(|r| r.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let extension_refs = rules
            .iter()
            .map(|r| {
                r.get("filters")
                    .and_then(Value::as_array)
                    .map(|fs| {
                        fs.iter()
                            .filter(|f| {
                                f.get("type").and_then(Value::as_str) == Some("ExtensionRef")
                            })
                            .filter_map(|f| {
                                let e = f.get("extensionRef")?;
                                Some(ExtensionRefView {
                                    group: e
                                        .get("group")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned(),
                                    kind: e
                                        .get("kind")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned(),
                                    name: e
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect();
        let parents_status = o
            .data
            .pointer("/status/parents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|p| {
                        let parent = ParentRefView::parse(p.get("parentRef")?, &ns)?;
                        let accepted =
                            p.get("conditions")
                                .and_then(Value::as_array)
                                .is_some_and(|cs| {
                                    cs.iter().any(|c| {
                                        c.get("type").and_then(Value::as_str) == Some("Accepted")
                                            && c.get("status").and_then(Value::as_str)
                                                == Some("True")
                                    })
                                });
                        Some(RouteParentStatusView {
                            parent,
                            controller_name: p
                                .get("controllerName")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            accepted,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(RouteView {
            key: RouteKey {
                kind,
                namespace: ns,
                name: o.metadata.name.clone()?,
            },
            uid: o.metadata.uid.clone().unwrap_or_default(),
            parent_refs,
            hostnames,
            rule_names,
            extension_refs,
            parents_status,
            raw: Arc::new(o.clone()),
        })
    }

    /// Index of the rule named `section`.
    pub fn rule_index(&self, section: &str) -> Option<u32> {
        self.rule_names
            .iter()
            .position(|n| n.as_deref() == Some(section))
            .and_then(|i| u32::try_from(i).ok())
    }
}

/// Everything one reconcile reads.
#[derive(Clone, Debug, Default)]
pub struct World {
    /// Policies.
    pub policies: Vec<PolicyView>,
    /// GatewayClasses by name.
    pub classes: BTreeMap<String, ClassView>,
    /// Gateways.
    pub gateways: BTreeMap<NsName, GatewayView>,
    /// Routes.
    pub routes: BTreeMap<RouteKey, RouteView>,
    /// ReferenceGrants.
    pub grants: ReferenceGrantIndex,
    /// Namespace labels by namespace name (for `allowedRoutes` selectors).
    pub namespace_labels: BTreeMap<String, BTreeMap<String, String>>,
}

impl World {
    /// The controller name of a Gateway's class.
    pub fn controller_of(&self, gw: &NsName) -> Option<&str> {
        let g = self.gateways.get(gw)?;
        self.classes
            .get(&g.class)
            .map(|c| c.controller_name.as_str())
    }

    /// The Gateways FastWAF serves with its own proxy.
    pub fn own_gateways(&self) -> std::collections::BTreeSet<NsName> {
        self.gateways
            .keys()
            .filter(|g| self.controller_of(g) == Some(crate::gateway_waf::GATEWAY_CONTROLLER_NAME))
            .cloned()
            .collect()
    }

    /// The labels of a namespace, with the `kubernetes.io/metadata.name` label the API server
    /// sets on every Namespace.
    pub fn labels_of(&self, namespace: &str) -> BTreeMap<String, String> {
        let mut labels = self
            .namespace_labels
            .get(namespace)
            .cloned()
            .unwrap_or_default();
        labels.insert(NAMESPACE_NAME_LABEL.to_owned(), namespace.to_owned());
        labels
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dyn_obj(v: Value) -> DynamicObject {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn parses_routes() {
        let o = dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "orders", "namespace": "shop", "uid": "u1"},
            "spec": {
                "parentRefs": [{"name": "public", "namespace": "infra", "sectionName": "https"}],
                "rules": [
                    {"name": "a", "filters": [{"type": "ExtensionRef", "extensionRef": {"group": "traefik.io", "kind": "Middleware", "name": "fastwaf-p"}}]},
                    {}
                ]
            },
            "status": {"parents": [{"parentRef": {"name": "public", "namespace": "infra", "sectionName": "https"},
                                    "controllerName": "x", "conditions": [{"type": "Accepted", "status": "True"}]}]}
        }));
        let r = RouteView::from_object(RouteKind::HttpRoute, &o).unwrap();
        assert_eq!(r.parent_refs[0].namespace, "infra");
        assert!(r.parent_refs[0].is_gateway());
        assert_eq!(r.rule_index("a"), Some(0));
        assert_eq!(r.rule_index("b"), None);
        assert_eq!(r.extension_refs[0][0].name, "fastwaf-p");
        assert!(r.extension_refs[1].is_empty());
        assert!(r.parents_status[0].accepted);
    }

    #[test]
    fn parses_gateways() {
        let o = dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "public", "namespace": "infra"},
            "spec": {"gatewayClassName": "eg", "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]}
        }));
        let g = GatewayView::from_object(&o).unwrap();
        assert_eq!(g.listeners[0].port, 80);
        assert_eq!(g.class, "eg");
    }
}
