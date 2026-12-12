//! Target resolution, same-level conflicts and route attachment (contract §6.4, §7.2).

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_core::{PolicyKey, RouteKind};
use fastwaf_ir::Level;

use crate::crd::PolicyTargetRef;
use crate::model::{GATEWAY_GROUP, NsName, RouteKey, World};

/// Where a policy attaches.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AttachKey {
    /// A whole Gateway.
    Gateway(NsName),
    /// One listener of a Gateway.
    Listener(NsName, String),
    /// A whole route.
    Route(RouteKey),
    /// One rule of a route (index).
    Rule(RouteKey, u32),
}

impl AttachKey {
    /// The GEP-713 level.
    pub fn level(&self) -> Level {
        match self {
            AttachKey::Gateway(_) => Level::Gateway,
            AttachKey::Listener(..) => Level::Listener,
            AttachKey::Route(_) => Level::Route,
            AttachKey::Rule(..) => Level::RouteRule,
        }
    }

    /// `Gateway/infra/public`, `HTTPRoute/shop/orders/rule/2`, ...
    pub fn display(&self) -> String {
        match self {
            AttachKey::Gateway((ns, n)) => format!("Gateway/{ns}/{n}"),
            AttachKey::Listener((ns, n), l) => format!("Gateway/{ns}/{n}/{l}"),
            AttachKey::Route(r) => r.display(),
            AttachKey::Rule(r, i) => format!("{}/rule/{i}", r.display()),
        }
    }

    /// The route of a route or rule key.
    pub fn route(&self) -> Option<&RouteKey> {
        match self {
            AttachKey::Route(r) | AttachKey::Rule(r, _) => Some(r),
            _ => None,
        }
    }
}

/// One resolved `targetRefs[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetResult {
    /// The entry.
    pub target: PolicyTargetRef,
    /// Where it attaches, or why it does not.
    pub key: Result<AttachKey, String>,
}

/// A route attached to a Gateway (parent accepted by the Gateway's controller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    /// The Gateway.
    pub gateway: NsName,
    /// Listener names the route attaches to (sorted).
    pub listeners: Vec<String>,
}

/// A position in the hierarchy for which an effective policy is computed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Anchor {
    /// Gateway.
    pub gateway: Option<NsName>,
    /// Listener.
    pub listener: Option<String>,
    /// Route.
    pub route: Option<RouteKey>,
    /// Rule index.
    pub rule: Option<u32>,
}

/// Result of [`analyze`].
#[derive(Clone, Debug, Default)]
pub struct Analysis {
    /// Resolved targets per policy.
    pub targets: BTreeMap<PolicyKey, Vec<TargetResult>>,
    /// The winning policy per attachment point.
    pub winners: BTreeMap<AttachKey, PolicyKey>,
    /// Lost attachment points per policy, with the winner.
    pub conflicts: BTreeMap<PolicyKey, Vec<(AttachKey, PolicyKey)>>,
    /// Accepted Gateway parents per route, sorted by Gateway namespace/name.
    pub attachments: BTreeMap<RouteKey, Vec<Attachment>>,
    /// Gateways with at least one policy at any level.
    pub covered: BTreeSet<NsName>,
}

fn resolve_target(world: &World, ns: &str, t: &PolicyTargetRef) -> Result<AttachKey, String> {
    if t.group != GATEWAY_GROUP {
        return Err(format!("unsupported group {}", t.group));
    }
    let shown = match &t.section_name {
        Some(s) => format!("{}/{ns}/{}/{s}", t.kind, t.name),
        None => format!("{}/{ns}/{}", t.kind, t.name),
    };
    match t.kind.as_str() {
        "Gateway" => {
            let key = (ns.to_owned(), t.name.clone());
            let gw = world
                .gateways
                .get(&key)
                .ok_or_else(|| format!("{shown} not found"))?;
            match &t.section_name {
                None => Ok(AttachKey::Gateway(key)),
                Some(s) if gw.listeners.iter().any(|l| &l.name == s) => {
                    Ok(AttachKey::Listener(key, s.clone()))
                }
                Some(_) => Err(format!("{shown}: listener not found")),
            }
        }
        "HTTPRoute" | "GRPCRoute" => {
            let kind = if t.kind == "HTTPRoute" {
                RouteKind::HttpRoute
            } else {
                RouteKind::GrpcRoute
            };
            let key = RouteKey {
                kind,
                namespace: ns.to_owned(),
                name: t.name.clone(),
            };
            let route = world
                .routes
                .get(&key)
                .ok_or_else(|| format!("{shown} not found"))?;
            match &t.section_name {
                None => Ok(AttachKey::Route(key)),
                Some(s) => route
                    .rule_index(s)
                    .map(|i| AttachKey::Rule(key, i))
                    .ok_or_else(|| format!("{shown}: rule not found")),
            }
        }
        other => Err(format!("unsupported kind {other}")),
    }
}

/// Accepted Gateway parents of every route.
pub fn attachments(world: &World) -> BTreeMap<RouteKey, Vec<Attachment>> {
    let mut out = BTreeMap::new();
    for (key, route) in &world.routes {
        let mut by_gw: BTreeMap<NsName, BTreeSet<String>> = BTreeMap::new();
        for p in route.parent_refs.iter().filter(|p| p.is_gateway()) {
            let gw_key = (p.namespace.clone(), p.name.clone());
            let Some(gw) = world.gateways.get(&gw_key) else {
                continue;
            };
            let Some(controller) = world.controller_of(&gw_key) else {
                continue;
            };
            let accepted = route.parents_status.iter().any(|s| {
                s.accepted
                    && s.controller_name == controller
                    && s.parent.is_gateway()
                    && s.parent.namespace == p.namespace
                    && s.parent.name == p.name
                    && s.parent.section_name == p.section_name
                    && (s.parent.port.is_none() || s.parent.port == p.port)
            });
            if !accepted {
                continue;
            }
            let listeners: Vec<String> = gw
                .listeners
                .iter()
                .filter(|l| match (&p.section_name, p.port) {
                    (Some(s), _) => &l.name == s,
                    (None, Some(port)) => l.port == port,
                    (None, None) => true,
                })
                .map(|l| l.name.clone())
                .collect();
            by_gw.entry(gw_key).or_default().extend(listeners);
        }
        if !by_gw.is_empty() {
            out.insert(
                key.clone(),
                by_gw
                    .into_iter()
                    .map(|(gateway, ls)| Attachment {
                        gateway,
                        listeners: ls.into_iter().collect(),
                    })
                    .collect(),
            );
        }
    }
    out
}

/// Resolves targets, picks the winner per attachment point (oldest `creationTimestamp`, ties by
/// namespace/name) and finds covered Gateways.
pub fn analyze(world: &World) -> Analysis {
    let mut a = Analysis {
        attachments: attachments(world),
        ..Analysis::default()
    };
    let mut order: Vec<&crate::model::PolicyView> = world.policies.iter().collect();
    order.sort_by_key(|p| p.conflict_order());
    for p in &order {
        let mut results = Vec::new();
        let mut seen = BTreeSet::new();
        for t in &p.spec.target_refs {
            let key = resolve_target(world, &p.key.namespace, t);
            if let Ok(k) = &key
                && seen.insert(k.clone())
            {
                match a.winners.get(k) {
                    None => {
                        a.winners.insert(k.clone(), p.key.clone());
                    }
                    Some(w) if *w != p.key => a
                        .conflicts
                        .entry(p.key.clone())
                        .or_default()
                        .push((k.clone(), w.clone())),
                    Some(_) => {}
                }
            }
            results.push(TargetResult {
                target: t.clone(),
                key,
            });
        }
        a.targets.insert(p.key.clone(), results);
    }
    for k in a.winners.keys() {
        match k {
            AttachKey::Gateway(g) | AttachKey::Listener(g, _) => {
                a.covered.insert(g.clone());
            }
            AttachKey::Route(r) | AttachKey::Rule(r, _) => {
                for att in a.attachments.get(r).into_iter().flatten() {
                    a.covered.insert(att.gateway.clone());
                }
            }
        }
    }
    a
}

impl Analysis {
    /// The contributing policies for an anchor, least specific first.
    pub fn chain(&self, anchor: &Anchor) -> Vec<(Level, PolicyKey)> {
        let mut out = Vec::new();
        if let Some(g) = &anchor.gateway {
            if let Some(p) = self.winners.get(&AttachKey::Gateway(g.clone())) {
                out.push((Level::Gateway, p.clone()));
            }
            if let Some(l) = &anchor.listener
                && let Some(p) = self.winners.get(&AttachKey::Listener(g.clone(), l.clone()))
            {
                out.push((Level::Listener, p.clone()));
            }
        }
        if let Some(r) = &anchor.route {
            if let Some(p) = self.winners.get(&AttachKey::Route(r.clone())) {
                out.push((Level::Route, p.clone()));
            }
            if let Some(i) = anchor.rule
                && let Some(p) = self.winners.get(&AttachKey::Rule(r.clone(), i))
            {
                out.push((Level::RouteRule, p.clone()));
            }
        }
        out
    }

    /// Every (Gateway, listener) parent of a route in order: Gateways by namespace/name, then
    /// listeners by name (a Gateway without listeners yields one parent without listener).
    pub fn parents(&self, route: &RouteKey) -> Vec<(NsName, Option<String>)> {
        let mut out = Vec::new();
        for att in self.attachments.get(route).into_iter().flatten() {
            if att.listeners.is_empty() {
                out.push((att.gateway.clone(), None));
            }
            for l in &att.listeners {
                out.push((att.gateway.clone(), Some(l.clone())));
            }
        }
        out
    }

    /// True when the policy won at least one attachment point.
    pub fn wins_any(&self, policy: &PolicyKey) -> bool {
        self.winners.values().any(|w| w == policy)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crd::{FastWafPolicySpec, PolicySettings};
    use crate::model::{
        ClassView, GatewayView, ListenerView, ParentRefView, PolicyView, RouteParentStatusView,
        RouteView,
    };
    use chrono::{DateTime, Utc};
    use kube::core::DynamicObject;
    use std::sync::Arc;

    pub(crate) const EG: &str = "gateway.envoyproxy.io/gatewayclass-controller";

    pub(crate) fn policy(
        ns: &str,
        name: &str,
        created: i64,
        targets: Vec<PolicyTargetRef>,
        defaults: PolicySettings,
    ) -> PolicyView {
        PolicyView {
            key: PolicyKey::new(ns, name),
            uid: format!("uid-{name}"),
            generation: 1,
            created: DateTime::<Utc>::from_timestamp(created, 0).unwrap(),
            spec: FastWafPolicySpec {
                target_refs: targets,
                defaults: Some(defaults),
                overrides: None,
            },
            status: None,
        }
    }

    pub(crate) fn target(kind: &str, name: &str, section: Option<&str>) -> PolicyTargetRef {
        PolicyTargetRef {
            group: GATEWAY_GROUP.into(),
            kind: kind.into(),
            name: name.into(),
            section_name: section.map(str::to_owned),
        }
    }

    pub(crate) fn world_with(controller: &str) -> World {
        let mut w = World::default();
        w.classes.insert(
            "gc".into(),
            ClassView {
                name: "gc".into(),
                controller_name: controller.into(),
            },
        );
        w.gateways.insert(
            ("infra".into(), "public".into()),
            GatewayView {
                namespace: "infra".into(),
                name: "public".into(),
                uid: "gw-uid".into(),
                class: "gc".into(),
                listeners: vec![
                    ListenerView {
                        name: "http".into(),
                        port: 80,
                        protocol: "HTTP".into(),
                    },
                    ListenerView {
                        name: "https".into(),
                        port: 443,
                        protocol: "HTTPS".into(),
                    },
                ],
            },
        );
        w
    }

    pub(crate) fn add_route(
        w: &mut World,
        ns: &str,
        name: &str,
        rules: &[Option<&str>],
        accepted: bool,
        controller: &str,
    ) {
        let parent = ParentRefView {
            group: GATEWAY_GROUP.into(),
            kind: "Gateway".into(),
            namespace: "infra".into(),
            name: "public".into(),
            section_name: None,
            port: None,
        };
        let raw = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"rules": rules.iter().map(|r| match r { Some(n) => serde_json::json!({"name": n}), None => serde_json::json!({}) }).collect::<Vec<_>>()}
        });
        let raw: DynamicObject = serde_json::from_value(raw).unwrap();
        let key = RouteKey {
            kind: RouteKind::HttpRoute,
            namespace: ns.into(),
            name: name.into(),
        };
        w.routes.insert(
            key.clone(),
            RouteView {
                key,
                uid: format!("r-{name}"),
                parent_refs: vec![parent.clone()],
                rule_names: rules.iter().map(|r| r.map(str::to_owned)).collect(),
                extension_refs: rules.iter().map(|_| Vec::new()).collect(),
                parents_status: vec![RouteParentStatusView {
                    parent,
                    controller_name: controller.into(),
                    accepted,
                }],
                raw: Arc::new(raw),
            },
        );
    }

    #[test]
    fn oldest_wins_ties_by_name() {
        let mut w = world_with(EG);
        add_route(&mut w, "shop", "orders", &[None], true, EG);
        let t = vec![target("HTTPRoute", "orders", None)];
        w.policies = vec![
            policy("shop", "b", 10, t.clone(), PolicySettings::default()),
            policy("shop", "a", 10, t.clone(), PolicySettings::default()),
            policy("shop", "old", 5, t.clone(), PolicySettings::default()),
        ];
        let a = analyze(&w);
        let key = AttachKey::Route(RouteKey {
            kind: RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: "orders".into(),
        });
        assert_eq!(a.winners[&key].name, "old");
        assert_eq!(a.conflicts[&PolicyKey::new("shop", "a")][0].1.name, "old");
        assert_eq!(a.conflicts[&PolicyKey::new("shop", "b")].len(), 1);
        assert!(!a.conflicts.contains_key(&PolicyKey::new("shop", "old")));
    }

    #[test]
    fn different_levels_do_not_conflict() {
        let mut w = world_with(EG);
        add_route(&mut w, "infra", "orders", &[Some("bulk"), None], true, EG);
        w.policies = vec![
            policy(
                "infra",
                "gw",
                1,
                vec![target("Gateway", "public", None)],
                PolicySettings::default(),
            ),
            policy(
                "infra",
                "listener",
                2,
                vec![target("Gateway", "public", Some("https"))],
                PolicySettings::default(),
            ),
            policy(
                "infra",
                "route",
                3,
                vec![target("HTTPRoute", "orders", None)],
                PolicySettings::default(),
            ),
            policy(
                "infra",
                "rule",
                4,
                vec![target("HTTPRoute", "orders", Some("bulk"))],
                PolicySettings::default(),
            ),
        ];
        let a = analyze(&w);
        assert!(a.conflicts.is_empty());
        assert_eq!(a.winners.len(), 4);
        let route = RouteKey {
            kind: RouteKind::HttpRoute,
            namespace: "infra".into(),
            name: "orders".into(),
        };
        let chain = a.chain(&Anchor {
            gateway: Some(("infra".into(), "public".into())),
            listener: Some("https".into()),
            route: Some(route.clone()),
            rule: Some(0),
        });
        let names: Vec<&str> = chain.iter().map(|(_, p)| p.name.as_str()).collect();
        assert_eq!(names, ["gw", "listener", "route", "rule"]);
        let parents = a.parents(&route);
        assert_eq!(parents.len(), 2);
        assert_eq!(parents[0].1.as_deref(), Some("http"));
    }

    #[test]
    fn missing_targets_and_unaccepted_routes() {
        let mut w = world_with(EG);
        add_route(&mut w, "shop", "pending", &[None], false, EG);
        add_route(
            &mut w,
            "shop",
            "other-controller",
            &[None],
            true,
            "example.com/other",
        );
        w.policies = vec![policy(
            "shop",
            "p",
            1,
            vec![
                target("HTTPRoute", "nope", None),
                target("HTTPRoute", "pending", Some("missing-rule")),
                target("Gateway", "public", None),
            ],
            PolicySettings::default(),
        )];
        let a = analyze(&w);
        let t = &a.targets[&PolicyKey::new("shop", "p")];
        assert!(t[0].key.is_err());
        assert!(t[1].key.as_ref().unwrap_err().contains("rule not found"));
        assert!(t[2].key.as_ref().unwrap_err().contains("not found"));
        assert!(
            a.attachments.is_empty(),
            "unaccepted and foreign-controller parents do not attach"
        );
    }
}
