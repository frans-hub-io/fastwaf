//! Target resolution, same-level conflicts and route attachment (contract §6.4, §7.2).

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_core::{PolicyKey, RouteKind};
use fastwaf_ir::Level;

use crate::crd::PolicyTargetRef;
use crate::model::{
    GATEWAY_GROUP, GatewayView, ListenerView, NsName, ParentRefView, RouteKey, RouteNamespaces,
    RouteView, World, kind_str,
};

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

/// True when a listener hostname and a route hostname intersect (Gateway API hostname
/// matching): equal names, or a wildcard `*.suffix` that covers the other name with at least one
/// more label, or two wildcards of which one covers the other.
pub fn hostnames_intersect(listener: &str, route: &str) -> bool {
    fn wildcard(h: &str) -> Option<&str> {
        h.strip_prefix('*').filter(|s| s.starts_with('.'))
    }
    fn covers(suffix: &str, name: &str) -> bool {
        name.len() > suffix.len() && name.ends_with(suffix)
    }
    let (l, r) = (listener.to_ascii_lowercase(), route.to_ascii_lowercase());
    match (wildcard(&l), wildcard(&r)) {
        (None, None) => l == r,
        (Some(ls), None) => covers(ls, &r),
        (None, Some(rs)) => covers(rs, &l),
        (Some(ls), Some(rs)) => ls.ends_with(rs) || rs.ends_with(ls),
    }
}

/// True when the listener's `allowedRoutes` admit the route: its namespace (`Same`, `All`,
/// `Selector` on the namespace labels) and its kind (the listed kinds, or by protocol: HTTP and
/// HTTPS take HTTPRoute and GRPCRoute, TCP, UDP and TLS take neither, implementation-specific
/// protocols are not restricted).
pub fn listener_admits(
    world: &World,
    gw: &GatewayView,
    l: &ListenerView,
    route: &RouteView,
) -> bool {
    let ns = &route.key.namespace;
    let ns_ok = match &l.allowed_routes.namespaces {
        RouteNamespaces::Same => *ns == gw.namespace,
        RouteNamespaces::All => true,
        RouteNamespaces::Selector(Some(sel)) => sel.matches(&world.labels_of(ns)),
        RouteNamespaces::Selector(None) | RouteNamespaces::Other(_) => false,
    };
    let kind = kind_str(route.key.kind);
    let kind_ok = if l.allowed_routes.kinds.is_empty() {
        !matches!(l.protocol.as_str(), "TCP" | "UDP" | "TLS")
    } else {
        l.allowed_routes
            .kinds
            .iter()
            .any(|(g, k)| g == GATEWAY_GROUP && k == kind)
    };
    ns_ok && kind_ok
}

/// True when the route attaches to the listener through the parent reference: `sectionName` and
/// `port` (when set) select it, its `allowedRoutes` admit the route and its hostname (if any)
/// intersects one of the route's hostnames (if any).
pub fn attaches_to(
    world: &World,
    gw: &GatewayView,
    l: &ListenerView,
    parent: &ParentRefView,
    route: &RouteView,
) -> bool {
    parent.section_name.as_ref().is_none_or(|s| *s == l.name)
        && parent.port.is_none_or(|p| p == l.port)
        && listener_admits(world, gw, l, route)
        && match &l.hostname {
            None => true,
            Some(h) => {
                route.hostnames.is_empty()
                    || route.hostnames.iter().any(|r| hostnames_intersect(h, r))
            }
        }
}

/// Accepted Gateway parents of every route, with the listeners each route attaches to by the
/// Gateway API rules ([`attaches_to`]). A parent its Gateway accepted but no listener of which
/// the controller finds admitting the route stays attached to the Gateway without listeners
/// (Gateway-level policies apply, listener-level ones do not).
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
                .filter(|l| attaches_to(world, gw, l, p, route))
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
    /// The analysis without the Gateways `skip` names: their own policies, and the attachments
    /// of routes to them.
    pub fn without(&self, skip: &BTreeSet<NsName>) -> Analysis {
        if skip.is_empty() {
            return self.clone();
        }
        let mut out = self.clone();
        out.winners.retain(|k, _| match k {
            AttachKey::Gateway(g) | AttachKey::Listener(g, _) => !skip.contains(g),
            AttachKey::Route(_) | AttachKey::Rule(..) => true,
        });
        for atts in out.attachments.values_mut() {
            atts.retain(|x| !skip.contains(&x.gateway));
        }
        out.attachments.retain(|_, atts| !atts.is_empty());
        out.covered.retain(|g| !skip.contains(g));
        out
    }

    /// The analysis of the Gateway `gateway` alone, with the listeners each route attaches to
    /// as its own controller determined them.
    pub fn for_gateway(
        &self,
        gateway: &NsName,
        routes: impl IntoIterator<Item = (RouteKey, Vec<String>)>,
    ) -> Analysis {
        let attachments: BTreeMap<RouteKey, Vec<Attachment>> = routes
            .into_iter()
            .map(|(r, listeners)| {
                let gateway = gateway.clone();
                (r, vec![Attachment { gateway, listeners }])
            })
            .collect();
        let winners = self
            .winners
            .iter()
            .filter(|(k, _)| match k {
                AttachKey::Gateway(g) | AttachKey::Listener(g, _) => g == gateway,
                AttachKey::Route(r) | AttachKey::Rule(r, _) => attachments.contains_key(r),
            })
            .map(|(k, p)| (k.clone(), p.clone()))
            .collect();
        Analysis {
            targets: self.targets.clone(),
            winners,
            conflicts: BTreeMap::new(),
            attachments,
            covered: BTreeSet::from([gateway.clone()]),
        }
    }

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
                    ListenerView::open("http", 80, "HTTP"),
                    ListenerView::open("https", 443, "HTTPS"),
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
                hostnames: Vec::new(),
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

    pub(crate) fn gateway_from_json(
        w: &mut World,
        ns: &str,
        name: &str,
        listeners: serde_json::Value,
    ) {
        let o: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": name, "namespace": ns, "uid": format!("gw-{name}")},
            "spec": {"gatewayClassName": "gc", "listeners": listeners}
        }))
        .unwrap();
        let g = GatewayView::from_object(&o).unwrap();
        w.gateways.insert(g.key(), g);
    }

    pub(crate) fn route_from_json(
        w: &mut World,
        kind: RouteKind,
        ns: &str,
        name: &str,
        parents: serde_json::Value,
        hostnames: &[&str],
        controller: &str,
    ) -> RouteKey {
        let status: Vec<serde_json::Value> = parents
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                serde_json::json!({"parentRef": p, "controllerName": controller,
                                   "conditions": [{"type": "Accepted", "status": "True"}]})
            })
            .collect();
        let o: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": crate::model::kind_str(kind),
            "metadata": {"name": name, "namespace": ns, "uid": format!("r-{name}")},
            "spec": {"parentRefs": parents, "hostnames": hostnames, "rules": [{"name": "main"}]},
            "status": {"parents": status}
        }))
        .unwrap();
        let r = RouteView::from_object(kind, &o).unwrap();
        let key = r.key.clone();
        w.routes.insert(key.clone(), r);
        key
    }

    /// The rc.6 lab: Gateway `shop/edge` with `http` (no hostname) and two hostname-scoped
    /// listeners on port 80, all `from: Same`; routes without `sectionName`.
    pub(crate) fn lab_world() -> World {
        let mut w = world_with(EG);
        w.gateways.clear();
        gateway_from_json(
            &mut w,
            "shop",
            "edge",
            serde_json::json!([
                {"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "Same"}}},
                {"name": "amb-a", "port": 80, "protocol": "HTTP", "hostname": "a.amb.example.com", "allowedRoutes": {"namespaces": {"from": "Same"}}},
                {"name": "amb-b", "port": 80, "protocol": "HTTP", "hostname": "*.amb.example.com", "allowedRoutes": {"namespaces": {"from": "Same"}}}
            ]),
        );
        for (name, host) in [
            ("web", "www.example.com"),
            ("bench", "bench.example.com"),
            ("other", "other.example.com"),
            ("plain", "plain.example.com"),
            ("rc6-amb", "a.amb.example.com"),
        ] {
            route_from_json(
                &mut w,
                RouteKind::HttpRoute,
                "shop",
                name,
                serde_json::json!([{"name": "edge"}]),
                &[host],
                EG,
            );
        }
        w
    }

    fn listeners_of(
        a: &BTreeMap<RouteKey, Vec<Attachment>>,
        kind: RouteKind,
        ns: &str,
        name: &str,
    ) -> Vec<String> {
        let key = RouteKey {
            kind,
            namespace: ns.into(),
            name: name.into(),
        };
        a.get(&key)
            .map(|atts| atts.iter().flat_map(|x| x.listeners.clone()).collect())
            .unwrap_or_default()
    }

    /// Regression rc.6-1: routes attach only to listeners whose hostname intersects theirs.
    #[test]
    fn lab_routes_attach_only_to_listeners_with_intersecting_hostnames() {
        let a = attachments(&lab_world());
        for name in ["web", "bench", "other", "plain"] {
            assert_eq!(
                listeners_of(&a, RouteKind::HttpRoute, "shop", name),
                ["http"],
                "{name}"
            );
        }
        assert_eq!(
            listeners_of(&a, RouteKind::HttpRoute, "shop", "rc6-amb"),
            ["amb-a", "amb-b", "http"]
        );
    }

    #[test]
    fn hostname_intersection_matrix() {
        let cases = [
            ("a.example.com", "a.example.com", true),
            ("a.example.com", "A.Example.com", true),
            ("a.example.com", "b.example.com", false),
            ("*.example.com", "a.example.com", true),
            ("*.example.com", "a.b.example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "aexample.com", false),
            ("*.example.com", "a.example.org", false),
            ("a.example.com", "*.example.com", true),
            ("a.b.example.com", "*.example.com", true),
            ("example.com", "*.example.com", false),
            ("*.example.com", "*.example.com", true),
            ("*.example.com", "*.b.example.com", true),
            ("*.b.example.com", "*.example.com", true),
            ("*.a.example.com", "*.b.example.com", false),
            ("*.example.com", "*.example.org", false),
        ];
        for (l, r, want) in cases {
            assert_eq!(hostnames_intersect(l, r), want, "listener {l} route {r}");
        }
    }

    fn one_listener_world(listener: serde_json::Value) -> World {
        let mut w = world_with(EG);
        w.gateways.clear();
        gateway_from_json(
            &mut w,
            "infra",
            "public",
            serde_json::json!([{"name": "x", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}}, listener]),
        );
        w
    }

    /// Listener `l` (next to an open listener `x`, so the route stays attached) with routes in
    /// `shop` and `infra`: which of them attach to `l`.
    fn attaches_l(w: &mut World, kind: RouteKind, hostnames: &[&str]) -> (bool, bool) {
        let mut out = Vec::new();
        for ns in ["shop", "infra"] {
            route_from_json(
                w,
                kind,
                ns,
                "r",
                serde_json::json!([{"name": "public", "namespace": "infra"}]),
                hostnames,
                EG,
            );
            let a = attachments(w);
            out.push(listeners_of(&a, kind, ns, "r").contains(&"l".to_owned()));
        }
        (out[0], out[1])
    }

    #[test]
    fn allowed_routes_namespaces() {
        let l = |allowed: serde_json::Value| serde_json::json!({"name": "l", "port": 8080, "protocol": "HTTP", "allowedRoutes": allowed});
        let h = RouteKind::HttpRoute;
        let mut w =
            one_listener_world(serde_json::json!({"name": "l", "port": 8080, "protocol": "HTTP"}));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, true), "default Same");
        let mut w = one_listener_world(l(serde_json::json!({"namespaces": {"from": "Same"}})));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, true), "Same");
        let mut w = one_listener_world(l(serde_json::json!({"namespaces": {"from": "All"}})));
        assert_eq!(attaches_l(&mut w, h, &[]), (true, true), "All");
        let sel = |selector: serde_json::Value| {
            l(serde_json::json!({"namespaces": {"from": "Selector", "selector": selector}}))
        };
        let mut w = one_listener_world(sel(serde_json::json!({"matchLabels": {"team": "shop"}})));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, false), "labels unknown");
        w.namespace_labels.insert(
            "shop".into(),
            [("team".to_owned(), "shop".to_owned())].into(),
        );
        assert_eq!(attaches_l(&mut w, h, &[]), (true, false), "matchLabels");
        let mut w = one_listener_world(sel(
            serde_json::json!({"matchLabels": {"kubernetes.io/metadata.name": "infra"}}),
        ));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, true), "name label");
        let mut w = one_listener_world(sel(serde_json::json!({"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["shop", "x"]}]})));
        assert_eq!(attaches_l(&mut w, h, &[]), (true, false), "In");
        let mut w = one_listener_world(sel(serde_json::json!({"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["shop"]}]})));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, true), "NotIn");
        let mut w = one_listener_world(sel(serde_json::json!({"matchExpressions": [
            {"key": "team", "operator": "Exists"}]})));
        w.namespace_labels.insert(
            "infra".into(),
            [("team".to_owned(), "platform".to_owned())].into(),
        );
        assert_eq!(attaches_l(&mut w, h, &[]), (false, true), "Exists");
        let mut w = one_listener_world(sel(serde_json::json!({"matchExpressions": [
            {"key": "team", "operator": "DoesNotExist"}]})));
        w.namespace_labels.insert(
            "infra".into(),
            [("team".to_owned(), "platform".to_owned())].into(),
        );
        assert_eq!(attaches_l(&mut w, h, &[]), (true, false), "DoesNotExist");
        let mut w = one_listener_world(sel(serde_json::json!({"matchExpressions": [
            {"key": "team", "operator": "Gt", "values": ["1"]}]})));
        assert_eq!(
            attaches_l(&mut w, h, &[]),
            (false, false),
            "unknown operator"
        );
        let mut w = one_listener_world(sel(serde_json::json!({})));
        assert_eq!(attaches_l(&mut w, h, &[]), (true, true), "empty selector");
        let mut w = one_listener_world(l(serde_json::json!({"namespaces": {"from": "Selector"}})));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, false), "no selector");
        let mut w = one_listener_world(l(serde_json::json!({"namespaces": {"from": "Nowhere"}})));
        assert_eq!(attaches_l(&mut w, h, &[]), (false, false), "unknown from");
    }

    #[test]
    fn allowed_routes_kinds_and_protocols() {
        let all = serde_json::json!({"from": "All"});
        let (h, g) = (RouteKind::HttpRoute, RouteKind::GrpcRoute);
        for (protocol, kinds, http, grpc) in [
            ("HTTP", serde_json::Value::Null, true, true),
            ("HTTPS", serde_json::Value::Null, true, true),
            ("TCP", serde_json::Value::Null, false, false),
            ("TLS", serde_json::Value::Null, false, false),
            ("UDP", serde_json::Value::Null, false, false),
            ("example.com/custom", serde_json::Value::Null, true, true),
            (
                "HTTP",
                serde_json::json!([{"kind": "HTTPRoute"}]),
                true,
                false,
            ),
            (
                "HTTPS",
                serde_json::json!([{"group": "gateway.networking.k8s.io", "kind": "GRPCRoute"}]),
                false,
                true,
            ),
            (
                "HTTP",
                serde_json::json!([{"group": "example.com", "kind": "HTTPRoute"}]),
                false,
                false,
            ),
        ] {
            let mut allowed = serde_json::json!({"namespaces": all});
            if !kinds.is_null() {
                allowed["kinds"] = kinds.clone();
            }
            let listener = serde_json::json!({"name": "l", "port": 8443, "protocol": protocol, "allowedRoutes": allowed});
            let mut w = one_listener_world(listener.clone());
            assert_eq!(
                attaches_l(&mut w, h, &[]).0,
                http,
                "HTTPRoute on {protocol} {kinds}"
            );
            let mut w = one_listener_world(listener);
            assert_eq!(
                attaches_l(&mut w, g, &[]).0,
                grpc,
                "GRPCRoute on {protocol} {kinds}"
            );
        }
    }

    #[test]
    fn listener_and_route_hostnames() {
        let listener = |host: Option<&str>| {
            let mut l = serde_json::json!({"name": "l", "port": 8080, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}});
            if let Some(h) = host {
                l["hostname"] = serde_json::json!(h);
            }
            l
        };
        for (lh, rh, want) in [
            (None, vec![], true),
            (None, vec!["a.example.com"], true),
            (Some("a.example.com"), vec![], true),
            (Some("a.example.com"), vec!["b.example.com"], false),
            (
                Some("a.example.com"),
                vec!["b.example.com", "a.example.com"],
                true,
            ),
            (Some("*.example.com"), vec!["b.example.com"], true),
            (Some("*.example.com"), vec!["example.com"], false),
            (Some("a.example.com"), vec!["*.example.com"], true),
        ] {
            for kind in [RouteKind::HttpRoute, RouteKind::GrpcRoute] {
                let mut w = one_listener_world(listener(lh));
                assert_eq!(
                    attaches_l(&mut w, kind, &rh).0,
                    want,
                    "{kind:?} listener {lh:?} route {rh:?}"
                );
            }
        }
    }

    #[test]
    fn section_name_and_port_select_listeners() {
        let mut w = world_with(EG);
        w.gateways.clear();
        gateway_from_json(
            &mut w,
            "infra",
            "public",
            serde_json::json!([
                {"name": "a", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}},
                {"name": "b", "port": 80, "protocol": "HTTP", "hostname": "b.example.com", "allowedRoutes": {"namespaces": {"from": "All"}}},
                {"name": "c", "port": 443, "protocol": "HTTPS", "allowedRoutes": {"namespaces": {"from": "All"}}}
            ]),
        );
        let h = RouteKind::HttpRoute;
        for (parent, hosts, want) in [
            (
                serde_json::json!({"name": "public", "namespace": "infra"}),
                vec!["x.example.com"],
                vec!["a", "c"],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "port": 80}),
                vec![],
                vec!["a", "b"],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "port": 80}),
                vec!["x.example.com"],
                vec!["a"],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "sectionName": "b"}),
                vec![],
                vec!["b"],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "sectionName": "b"}),
                vec!["x.example.com"],
                vec![],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "sectionName": "c", "port": 80}),
                vec![],
                vec![],
            ),
            (
                serde_json::json!({"name": "public", "namespace": "infra", "sectionName": "c", "port": 443}),
                vec![],
                vec!["c"],
            ),
        ] {
            route_from_json(
                &mut w,
                h,
                "shop",
                "r",
                serde_json::json!([parent.clone()]),
                &hosts,
                EG,
            );
            let a = attachments(&w);
            assert_eq!(listeners_of(&a, h, "shop", "r"), want, "{parent} {hosts:?}");
            assert_eq!(
                a.get(&RouteKey {
                    kind: h,
                    namespace: "shop".into(),
                    name: "r".into()
                })
                .map(Vec::len),
                Some(1),
                "an accepted parent stays attached to its Gateway: {parent} {hosts:?}"
            );
        }
    }
}
