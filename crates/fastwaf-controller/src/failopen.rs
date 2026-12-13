//! kgateway `GatewayExtension`s the controller did not write that send traffic to the FastWAF
//! data plane fail-open (contract ADR-10, FW-R14).
//!
//! kgateway's `extProc.failOpen` defaults to `true`. A user-written extension that calls the
//! data plane without `failOpen: false` lets requests through uninspected while the data plane
//! is unreachable, or while a data-plane pod has no snapshot (`noSnapshotAction: gateway`).
//!
//! The controller reads `GatewayExtension` and `TrafficPolicy` objects where it may read glue
//! (the glue namespaces, or every namespace for a cluster-wide controller), skipping objects
//! labelled with its own installation id. An extension is reported when its gRPC
//! `backendRef` is the data-plane Service ([`ExtensionBackend::is_data_plane`]) and it fails
//! open, and
//!
//! - `failOpen` is omitted (only seen offline: the API server applies the CRD default, so in a
//!   cluster an omitted field reads as `true`), or
//! - `failOpen: true` while an effective policy on the traffic of a `TrafficPolicy` that attaches
//!   the extension is `failClosed`, or no FastWafPolicy covers that traffic.
//!
//! Affected policies get the [`crate::status::GATEWAY_FAIL_MODE`] condition (reason
//! [`REASON`]) on the Gateways concerned and a warning; the controller also records an Event on
//! the extension and sets `fastwaf_controller_fail_open_extensions`.

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_core::{PolicyKey, RouteKind};
use fastwaf_glue::kgateway::{
    ExtensionBackend, UserGatewayExtension, UserTrafficPolicy, UserTrafficPolicyTarget,
};
use fastwaf_glue::names::LABEL_INSTALLATION;
use kube::core::DynamicObject;

use crate::analyze::{Analysis, Anchor, AttachKey};
use crate::model::{NsName, RouteKey, World};

/// Condition reason (and Event reason) of a fail-open user extension.
pub const REASON: &str = "GatewayFailOpen";
/// Largest number of policies named in one message.
const MAX_NAMED: usize = 5;

/// Label selector of objects that are not this installation's glue.
pub fn not_own_selector(installation: &str) -> String {
    format!("{LABEL_INSTALLATION}!={installation}")
}

/// True for glue written by the installation `installation`.
pub fn is_own(o: &DynamicObject, installation: &str) -> bool {
    o.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL_INSTALLATION))
        .is_some_and(|v| v == installation)
}

/// User-owned kgateway objects read for the check.
#[derive(Clone, Debug, Default)]
pub struct UserExtensions {
    /// `GatewayExtension`s with a gRPC `extProc` or `extAuth` backend.
    pub extensions: Vec<UserGatewayExtension>,
    /// `TrafficPolicy` objects that attach an extension.
    pub traffic_policies: Vec<UserTrafficPolicy>,
}

impl UserExtensions {
    /// Records `GatewayExtension`s, skipping the installation's own glue.
    pub fn scan_extensions(
        &mut self,
        list: impl IntoIterator<Item = DynamicObject>,
        installation: &str,
    ) {
        self.extensions.extend(
            list.into_iter()
                .filter(|o| !is_own(o, installation))
                .filter_map(|o| UserGatewayExtension::from_object(&o)),
        );
    }

    /// Records `TrafficPolicy` objects, skipping the installation's own glue.
    pub fn scan_traffic_policies(
        &mut self,
        list: impl IntoIterator<Item = DynamicObject>,
        installation: &str,
    ) {
        self.traffic_policies.extend(
            list.into_iter()
                .filter(|o| !is_own(o, installation))
                .filter_map(|o| UserTrafficPolicy::from_object(&o)),
        );
    }
}

/// What one anchor reached through a user `TrafficPolicy` target binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The Gateway.
    pub gateway: NsName,
    /// The policies of the effective policy's chain.
    pub policies: Vec<PolicyKey>,
    /// The effective policy is `failOpen`.
    pub fail_open: bool,
}

/// The policies to report for a fail-open extension, with the Gateways where; `None` when the
/// extension needs no report (it does not fail open, or it sets `failOpen: true` and every
/// effective policy on its traffic is `failOpen` too). An empty map means: report, but no
/// FastWafPolicy is concerned.
pub fn affected(
    ext: &UserGatewayExtension,
    bound: &[Bound],
) -> Option<BTreeMap<PolicyKey, BTreeSet<NsName>>> {
    if !ext.fails_open() {
        return None;
    }
    let explicit = ext.fail_open.is_some();
    let mut out: BTreeMap<PolicyKey, BTreeSet<NsName>> = BTreeMap::new();
    for b in bound {
        if explicit && b.fail_open {
            continue;
        }
        for p in &b.policies {
            out.entry(p.clone()).or_default().insert(b.gateway.clone());
        }
    }
    if explicit && out.is_empty() && bound.iter().any(|b| !b.policies.is_empty()) {
        return None;
    }
    Some(out)
}

fn route_anchors(
    world: &World,
    a: &Analysis,
    route: &RouteKey,
    gateway: Option<&NsName>,
    listener_ok: &dyn Fn(&str) -> bool,
    only_rule: Option<u32>,
    out: &mut Vec<Anchor>,
) {
    let rules = world.routes.get(route).map_or(0, |r| r.rule_names.len());
    let rule_anchors: Vec<u32> = match only_rule {
        Some(i) => vec![i],
        None => (0..rules)
            .filter_map(|i| u32::try_from(i).ok())
            .filter(|i| a.winners.contains_key(&AttachKey::Rule(route.clone(), *i)))
            .collect(),
    };
    for (g, l) in a.parents(route) {
        if gateway.is_some_and(|x| *x != g) || l.as_deref().is_some_and(|l| !listener_ok(l)) {
            continue;
        }
        if only_rule.is_none() {
            out.push(Anchor {
                gateway: Some(g.clone()),
                listener: l.clone(),
                route: Some(route.clone()),
                rule: None,
            });
        }
        for i in &rule_anchors {
            out.push(Anchor {
                gateway: Some(g.clone()),
                listener: l.clone(),
                route: Some(route.clone()),
                rule: Some(*i),
            });
        }
    }
}

/// The positions whose effective policy applies to traffic that a `TrafficPolicy` target in
/// namespace `ns` covers: for a route (or one of its rules) the route under each accepted
/// Gateway parent; for a Gateway (or listener) the Gateway, its listeners and every route
/// attached to it.
pub fn anchors(
    world: &World,
    a: &Analysis,
    ns: &str,
    target: &UserTrafficPolicyTarget,
) -> Vec<Anchor> {
    let mut out = Vec::new();
    let section = target.section_name.as_deref();
    match target.kind.as_str() {
        "HTTPRoute" | "GRPCRoute" => {
            let key = RouteKey {
                kind: if target.kind == "HTTPRoute" {
                    RouteKind::HttpRoute
                } else {
                    RouteKind::GrpcRoute
                },
                namespace: ns.to_owned(),
                name: target.name.clone(),
            };
            let Some(route) = world.routes.get(&key) else {
                return out;
            };
            let only_rule = match section {
                Some(s) => match route.rule_index(s) {
                    Some(i) => Some(i),
                    None => return out,
                },
                None => None,
            };
            route_anchors(world, a, &key, None, &|_| true, only_rule, &mut out);
        }
        "Gateway" => {
            let g: NsName = (ns.to_owned(), target.name.clone());
            let Some(gw) = world.gateways.get(&g) else {
                return out;
            };
            let listener_ok = |l: &str| section.is_none_or(|s| s == l);
            if section.is_none() {
                out.push(Anchor {
                    gateway: Some(g.clone()),
                    ..Anchor::default()
                });
            }
            for l in gw.listeners.iter().filter(|l| listener_ok(&l.name)) {
                out.push(Anchor {
                    gateway: Some(g.clone()),
                    listener: Some(l.name.clone()),
                    ..Anchor::default()
                });
            }
            for (r, atts) in &a.attachments {
                if atts.iter().any(|x| x.gateway == g) {
                    route_anchors(world, a, r, Some(&g), &listener_ok, None, &mut out);
                }
            }
        }
        _ => {}
    }
    out.sort();
    out.dedup();
    out
}

/// A reported extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailOpenExtension {
    /// The extension.
    pub extension: UserGatewayExtension,
    /// `TrafficPolicy` objects that attach it.
    pub traffic_policies: Vec<NsName>,
    /// One of them selects targets by label (not resolved).
    pub selects_by_label: bool,
    /// Policies whose traffic it handles fail-open, with the Gateways where.
    pub policies: BTreeMap<PolicyKey, BTreeSet<NsName>>,
}

fn names(list: &[String]) -> String {
    let mut out = list
        .iter()
        .take(MAX_NAMED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if list.len() > MAX_NAMED {
        out.push_str(&format!(" and {} more", list.len() - MAX_NAMED));
    }
    out
}

impl FailOpenExtension {
    fn id(&self) -> String {
        format!("{}/{}", self.extension.namespace, self.extension.name)
    }

    fn field(&self) -> &'static str {
        self.extension.filter.field()
    }

    fn fail_open_text(&self) -> String {
        match self.extension.fail_open {
            Some(_) => "failOpen: true".to_owned(),
            None => format!(
                "failOpen omitted (kgateway's default for {} is true)",
                self.field()
            ),
        }
    }

    fn backend(&self) -> &ExtensionBackend {
        &self.extension.backend
    }

    /// The full report (Event on the extension, logs, offline output).
    pub fn message(&self) -> String {
        let b = self.backend();
        let policies: Vec<String> = self.policies.keys().map(ToString::to_string).collect();
        let scope = if !policies.is_empty() {
            if self.extension.fail_open.is_some() {
                format!(
                    "the effective policy is failClosed for FastWafPolicy {}",
                    names(&policies)
                )
            } else {
                format!("it carries traffic of FastWafPolicy {}", names(&policies))
            }
        } else if self.selects_by_label {
            "its TrafficPolicy selects targets by label, which FastWAF does not resolve".to_owned()
        } else if self.traffic_policies.is_empty() {
            "no TrafficPolicy that FastWAF reads attaches it".to_owned()
        } else {
            "no FastWafPolicy covers its TrafficPolicy targets, so the default failClosed is not kept".to_owned()
        };
        format!(
            "GatewayExtension {} sends {} to the FastWAF data plane {}/{} with {}: requests pass uninspected while the data plane is unreachable or a data-plane pod has no snapshot; {scope}. Set {}.failOpen: false, or attach a FastWafPolicy and let FastWAF write the glue",
            self.id(),
            self.field(),
            b.namespace,
            b.name,
            self.fail_open_text(),
            self.field()
        )
    }

    /// The message of the condition on an affected policy's ancestor.
    pub fn policy_message(&self) -> String {
        let tps: Vec<String> = self
            .traffic_policies
            .iter()
            .map(|(n, x)| format!("{n}/{x}"))
            .collect();
        format!(
            "GatewayExtension {} (TrafficPolicy {}) sends this policy's traffic to the data plane with {}: requests pass uninspected while the data plane is unreachable or a data-plane pod has no snapshot; set {}.failOpen: false",
            self.id(),
            names(&tps),
            self.fail_open_text(),
            self.field()
        )
    }

    /// The warning on an affected policy (`status.warnings`).
    pub fn warning(&self) -> String {
        format!(
            "{}: GatewayExtension {} sends this policy's traffic to the data plane fail-open ({}); set {}.failOpen: false",
            fastwaf_glue::codes::USER_EXTENSION_FAIL_OPEN,
            self.id(),
            match self.extension.fail_open {
                Some(_) => "failOpen: true",
                None => "failOpen omitted, kgateway default true",
            },
            self.field()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::analyze;
    use crate::analyze::tests::{add_route, policy, target, world_with};
    use crate::crd::PolicySettings;
    use fastwaf_glue::kgateway::ExtensionFilter;
    use serde_json::json;

    const KG: &str = "kgateway.dev/kgateway";

    fn ext(fail_open: Option<bool>) -> UserGatewayExtension {
        UserGatewayExtension {
            namespace: "shop".into(),
            name: "my-waf".into(),
            uid: String::new(),
            filter: ExtensionFilter::ExtProc,
            fail_open,
            backend: ExtensionBackend {
                group: String::new(),
                kind: "Service".into(),
                namespace: "fastwaf-system".into(),
                name: "fastwaf-dataplane".into(),
                port: Some(9002),
            },
        }
    }

    fn gw() -> NsName {
        ("infra".into(), "public".into())
    }

    fn bound(p: &str, fail_open: bool) -> Bound {
        Bound {
            gateway: gw(),
            policies: vec![PolicyKey::new("shop", p)],
            fail_open,
        }
    }

    #[test]
    fn omitted_fail_open_is_always_reported() {
        let a = affected(&ext(None), &[bound("open", true)]).unwrap();
        assert!(a.contains_key(&PolicyKey::new("shop", "open")));
        assert!(affected(&ext(None), &[]).unwrap().is_empty());
    }

    #[test]
    fn explicit_fail_open_is_reported_against_fail_closed_policies_only() {
        let a = affected(
            &ext(Some(true)),
            &[bound("closed", false), bound("open", true)],
        )
        .unwrap();
        assert_eq!(
            a.keys().cloned().collect::<Vec<_>>(),
            vec![PolicyKey::new("shop", "closed")]
        );
        assert_eq!(a[&PolicyKey::new("shop", "closed")], BTreeSet::from([gw()]));
        assert!(affected(&ext(Some(true)), &[bound("open", true)]).is_none());
        assert!(
            affected(&ext(Some(true)), &[]).unwrap().is_empty(),
            "nothing covers its traffic: still reported"
        );
        assert!(affected(&ext(Some(false)), &[bound("closed", false)]).is_none());
    }

    #[test]
    fn own_glue_is_skipped_by_installation_label() {
        let o = |labels: serde_json::Value| -> DynamicObject {
            serde_json::from_value(json!({
                "apiVersion": "gateway.kgateway.dev/v1alpha1", "kind": "GatewayExtension",
                "metadata": {"name": "x", "namespace": "shop", "labels": labels},
                "spec": {"extProc": {"grpcService": {"backendRef": {"name": "fastwaf-dataplane", "namespace": "fastwaf-system"}}}},
            }))
            .unwrap()
        };
        let mut u = UserExtensions::default();
        u.scan_extensions(
            [
                o(json!({LABEL_INSTALLATION: "fastwaf-system", "app.kubernetes.io/managed-by": "fastwaf"})),
                o(json!({LABEL_INSTALLATION: "edge-b", "app.kubernetes.io/managed-by": "fastwaf"})),
                o(json!({})),
            ],
            "fastwaf-system",
        );
        assert_eq!(u.extensions.len(), 2);
        assert_eq!(
            not_own_selector("edge-a"),
            format!("{LABEL_INSTALLATION}!=edge-a")
        );
    }

    fn tp_target(kind: &str, name: &str, section: Option<&str>) -> UserTrafficPolicyTarget {
        UserTrafficPolicyTarget {
            kind: kind.into(),
            name: name.into(),
            section_name: section.map(str::to_owned),
        }
    }

    #[test]
    fn anchors_follow_routes_rules_and_gateways() {
        let mut w = world_with(KG);
        add_route(
            &mut w,
            "shop",
            "orders",
            &[Some("api"), Some("ui")],
            true,
            KG,
        );
        add_route(&mut w, "shop", "detached", &[None], false, KG);
        w.policies = vec![
            policy(
                "shop",
                "orders",
                1,
                vec![target("HTTPRoute", "orders", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "orders-ui",
                2,
                vec![target("HTTPRoute", "orders", Some("ui"))],
                PolicySettings::default(),
            ),
        ];
        let a = analyze(&w);
        let route = |listener: &str, rule: Option<u32>| Anchor {
            gateway: Some(gw()),
            listener: Some(listener.into()),
            route: Some(RouteKey {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
            }),
            rule,
        };
        let listener = |l: &str| Anchor {
            gateway: Some(gw()),
            listener: Some(l.into()),
            ..Anchor::default()
        };
        let whole = anchors(&w, &a, "shop", &tp_target("HTTPRoute", "orders", None));
        assert_eq!(
            whole,
            vec![
                route("http", None),
                route("http", Some(1)),
                route("https", None),
                route("https", Some(1)),
            ],
            "rule 0 has no policy of its own"
        );
        assert_eq!(
            anchors(
                &w,
                &a,
                "shop",
                &tp_target("HTTPRoute", "orders", Some("api"))
            ),
            vec![route("http", Some(0)), route("https", Some(0))]
        );
        assert!(anchors(&w, &a, "shop", &tp_target("HTTPRoute", "orders", Some("x"))).is_empty());
        assert!(anchors(&w, &a, "shop", &tp_target("HTTPRoute", "detached", None)).is_empty());
        assert!(anchors(&w, &a, "infra", &tp_target("HTTPRoute", "orders", None)).is_empty());
        let gw_all = anchors(&w, &a, "infra", &tp_target("Gateway", "public", None));
        assert!(gw_all.contains(&Anchor {
            gateway: Some(gw()),
            ..Anchor::default()
        }));
        assert!(gw_all.contains(&listener("http")) && gw_all.contains(&route("https", Some(1))));
        assert_eq!(gw_all.len(), 7);
        assert_eq!(
            anchors(
                &w,
                &a,
                "infra",
                &tp_target("Gateway", "public", Some("https"))
            ),
            vec![
                listener("https"),
                route("https", None),
                route("https", Some(1)),
            ]
        );
        assert!(anchors(&w, &a, "infra", &tp_target("Gateway", "other", None)).is_empty());
    }

    #[test]
    fn messages_name_the_extension_and_the_fix() {
        let f = FailOpenExtension {
            extension: ext(None),
            traffic_policies: vec![("shop".into(), "waf".into())],
            selects_by_label: false,
            policies: BTreeMap::from([(PolicyKey::new("shop", "orders"), BTreeSet::from([gw()]))]),
        };
        let m = f.message();
        assert!(m.contains("GatewayExtension shop/my-waf"), "{m}");
        assert!(m.contains("kgateway's default for extProc is true"), "{m}");
        assert!(m.contains("FastWafPolicy shop/orders"), "{m}");
        assert!(f.policy_message().contains("TrafficPolicy shop/waf"));
        let w = f.warning();
        assert!(w.starts_with("glue.userExtensionFailOpen: "), "{w}");
        assert!(w.len() <= 256, "{}", w.len());
        let none = FailOpenExtension {
            traffic_policies: Vec::new(),
            policies: BTreeMap::new(),
            ..f
        };
        assert!(none.message().contains("no TrafficPolicy"));
    }
}
