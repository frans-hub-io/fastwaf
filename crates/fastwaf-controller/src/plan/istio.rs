//! The `EnvoyFilter` of an Istio Gateway and the route table behind it.
//!
//! Istio has no per-route extension point, so one ext_proc filter serves every route of the
//! Gateway (or of a listener port, when listeners have policies of their own) and the data plane
//! picks the policy by the Envoy route name. That name is `<namespace>.<name>.<rule index>`, or
//! only the name of the rule when it has one, and Istio merges the routes that share a listener
//! and a host. Route owners choose these names, so a name is resolved per listener and host, and
//! when rules with different policies share one there, none of the policies is taken for the
//! others: the requests get a refusal policy.

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_glue::istio::{GatewayFilterEntry, gateway_filter_name};
use fastwaf_ir::{EnvoyRouteIr, RoutePolicyIr, RouteRefIr};

use super::*;

/// Name of the static rule that refuses requests of rules with one Envoy route name and
/// different policies.
pub const AMBIGUOUS_NAME_RULE: &str = "fastwaf-ambiguous-route-name";

/// Where Istio looks a route name up: the name, the listener and the route's hostname.
type Place = (String, String, String);

/// A rule that Istio serves under a name.
#[derive(Clone)]
struct Claim {
    route: RouteRefIr,
    policy: RoutePolicyIr,
    /// The policies behind [`Self::policy`].
    chain: Vec<(Level, PolicyKey)>,
}

fn envoy_name(route: &RouteKey, index: u32, rule: Option<&str>) -> String {
    match rule {
        Some(name) => name.to_owned(),
        None => format!("{}.{}.{index}", route.namespace, route.name),
    }
}

fn show(r: &RouteRefIr) -> String {
    let kind = kind_str(r.kind);
    let rule = r.rule.map_or(String::new(), |i| format!(" rule {i}"));
    format!("{kind} {}/{}{rule}", r.namespace, r.name)
}

/// The rules of every route attached to one of `listeners`, by the place Istio serves them at.
/// A route whose policies do not serve makes no claim and runs the policy of the filter.
async fn claims(
    pl: &mut Planner<'_, '_>,
    g: &NsName,
    listeners: &[String],
) -> BTreeMap<Place, Vec<Claim>> {
    let input = pl.input;
    let mut out: BTreeMap<Place, Vec<Claim>> = BTreeMap::new();
    for (key, attachments) in &input.analysis.attachments {
        let Some(view) = input.world.routes.get(key) else {
            continue;
        };
        let hosts = if view.hostnames.is_empty() {
            vec!["*".to_owned()]
        } else {
            view.hostnames
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect()
        };
        let attached: BTreeSet<&String> = attachments
            .iter()
            .filter(|x| x.gateway == *g)
            .flat_map(|x| &x.listeners)
            .filter(|l| listeners.contains(l))
            .collect();
        for listener in attached {
            for (rule, name) in (0_u32..).zip(&view.rule_names) {
                let anchor = Anchor {
                    gateway: Some(g.clone()),
                    listener: Some(listener.clone()),
                    route: Some(key.clone()),
                    rule: Some(rule),
                };
                let (policy, chain) = if input.analysis.chain(&anchor).is_empty() {
                    (RoutePolicyIr::NoPolicy, Vec::new())
                } else {
                    match pl.at(anchor).await {
                        Some(eff) => (RoutePolicyIr::Policy(eff.digest), eff.chain),
                        None => (RoutePolicyIr::Binding, Vec::new()),
                    }
                };
                let claim = Claim {
                    route: RouteRefIr {
                        kind: key.kind,
                        namespace: key.namespace.clone(),
                        name: key.name.clone(),
                        rule: Some(rule),
                    },
                    policy,
                    chain,
                };
                for host in &hosts {
                    out.entry((
                        envoy_name(key, rule, name.as_deref()),
                        listener.clone(),
                        host.clone(),
                    ))
                    .or_default()
                    .push(claim.clone());
                }
            }
        }
    }
    out
}

/// The one route behind claims that agree on the policy.
fn common_route(claims: &[Claim]) -> Option<RouteRefIr> {
    let first = &claims.first()?.route;
    let same_route = claims.iter().all(|c| {
        c.route.kind == first.kind
            && c.route.namespace == first.namespace
            && c.route.name == first.name
    });
    same_route.then(|| RouteRefIr {
        rule: first
            .rule
            .filter(|r| claims.iter().all(|c| c.route.rule == Some(*r))),
        ..first.clone()
    })
}

/// Reports a name that rules with different policies share, on the policies of these rules.
fn report(
    pl: &mut Planner<'_, '_>,
    g: &NsName,
    (name, listener, host): &Place,
    claims: &[Claim],
    denied: bool,
) {
    let mut rules: Vec<String> = claims.iter().map(|c| show(&c.route)).collect();
    rules.sort();
    rules.dedup();
    let more = rules.len().saturating_sub(5);
    rules.truncate(5);
    let message = format!(
        "Istio serves {}{} under one route name {name:?} on listener {listener}, host {host}, and their policies differ; {} until the rules have different names",
        rules.join(", "),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        },
        if denied {
            "FastWAF denies their requests"
        } else {
            "their requests are only logged"
        }
    );
    for (level, p) in claims.iter().flat_map(|c| &c.chain) {
        if is_owner_level(*level) {
            pl.warn(p, message.clone());
        } else {
            pl.issue(p, gateway_ref(g, None), "AmbiguousRoute", message.clone());
        }
    }
}

/// Turns claims into the route table of a binding that runs `own`.
async fn table(
    pl: &mut Planner<'_, '_>,
    g: &NsName,
    own: Option<Digest>,
    claims: BTreeMap<Place, Vec<Claim>>,
) -> Vec<EnvoyRouteIr> {
    type Entry = (String, Option<RouteRefIr>, RoutePolicyIr);
    let mut places: BTreeMap<Entry, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut reported: BTreeSet<String> = BTreeSet::new();
    for (place, claims) in claims {
        let settled = |p: RoutePolicyIr| match p {
            RoutePolicyIr::Policy(d) if Some(d) == own => RoutePolicyIr::Binding,
            other => other,
        };
        let policies: BTreeSet<RoutePolicyIr> = claims.iter().map(|c| settled(c.policy)).collect();
        let mut entries: Vec<(Option<RouteRefIr>, RoutePolicyIr)> = Vec::new();
        if policies.len() == 1 {
            entries.extend(policies.iter().map(|p| (common_route(&claims), *p)));
        } else {
            let blocks = |c: &Claim| match c.policy {
                RoutePolicyIr::Policy(d) => pl.enforces(&d),
                RoutePolicyIr::Binding => own.is_none_or(|d| pl.enforces(&d)),
                RoutePolicyIr::NoPolicy => false,
            };
            let denied = claims.iter().any(blocks);
            if reported.insert(place.0.clone()) {
                report(pl, g, &place, &claims, denied);
            }
            match pl
                .refusal(Refusal {
                    rule: AMBIGUOUS_NAME_RULE,
                    comment: "rules with different policies have one Envoy route name",
                    monitor: !denied,
                })
                .await
            {
                Some(e) => entries.push((None, RoutePolicyIr::Policy(e.digest))),
                // Two entries for one place: the data plane refuses the request.
                None => entries.extend(policies.iter().map(|p| (None, *p))),
            }
        }
        for (route, policy) in entries {
            let known_grpc = route
                .as_ref()
                .is_some_and(|r| r.kind == RouteKind::GrpcRoute);
            if policy == RoutePolicyIr::Binding && !known_grpc && policies.len() == 1 {
                continue;
            }
            places
                .entry((place.0.clone(), route, policy))
                .or_default()
                .entry(place.1.clone())
                .or_default()
                .insert(place.2.clone());
        }
    }
    let mut out = Vec::new();
    for ((name, route, policy), listeners) in places {
        let mut by_hosts: BTreeMap<BTreeSet<String>, Vec<String>> = BTreeMap::new();
        for (listener, hosts) in listeners {
            by_hosts.entry(hosts).or_default().push(listener);
        }
        for (hosts, listeners) in by_hosts {
            out.push(EnvoyRouteIr {
                name: name.clone(),
                listeners,
                hosts: hosts.into_iter().collect(),
                route: route.clone(),
                policy,
            });
        }
    }
    out
}

/// One filter of the Gateway: a listener port, or the whole Gateway without one.
async fn filter(
    pl: &mut Planner<'_, '_>,
    g: &NsName,
    port: Option<u16>,
    listeners: &[String],
) -> Option<(GatewayFilterEntry, GlueBindingIr)> {
    let before = pl.per_gateway.get(g).map_or(0, Vec::len);
    let mut own: Option<(Option<&String>, Digest)> = None;
    if port.is_none() {
        let anchor = Anchor {
            gateway: Some(g.clone()),
            ..Anchor::default()
        };
        own = pl.at(anchor).await.map(|e| (None, e.digest));
    } else {
        for l in listeners {
            let anchor = Anchor {
                gateway: Some(g.clone()),
                listener: Some(l.clone()),
                ..Anchor::default()
            };
            let Some(eff) = pl.at(anchor).await else {
                continue;
            };
            match own {
                None => own = Some((Some(l), eff.digest)),
                Some((Some(first), d)) if d != eff.digest => {
                    if let Some((_, p)) = eff.chain.last() {
                        pl.warn(p, format!("Istio listener {l} shares its port with listener {first}; requests FastWAF cannot assign to a route run the policy of listener {first}"));
                    }
                }
                Some(_) => {}
            }
        }
    }
    let claims = claims(pl, g, listeners).await;
    let envoy_routes = table(pl, g, own.map(|(_, d)| d), claims).await;
    let contributions: Vec<GatewayContribution> = pl
        .per_gateway
        .get(g)
        .map(|c| c[before.min(c.len())..].to_vec())
        .unwrap_or_default();
    let mut settings = GlueSettings::strictest_union(contributions.iter().map(|c| &c.settings))?;
    if let Some(max) = pl.gateway_buffer(g, &contributions) {
        settings.max_body_bytes = max;
    }
    if !settings.fail_open {
        for c in contributions.iter().filter(|c| c.settings.fail_open) {
            pl.warn(&c.blame, format!("failureMode failOpen does not hold on Istio Gateway {}/{} when the data plane cannot be reached: one filter serves all its routes and another policy there fails closed", g.0, g.1));
        }
    }
    let binding = match (port, own) {
        (None, _) => gateway_filter_name(&g.1),
        (Some(_), Some((Some(l), _))) => listener_binding(&g.1, l),
        (Some(_), _) => listener_binding(&g.1, listeners.first()?),
    };
    let entry = GatewayFilterEntry {
        port,
        binding: binding.clone(),
        settings,
    };
    let ir = GlueBindingIr {
        namespace: g.0.clone(),
        name: binding,
        gateway_kind: GatewayKind::Istio,
        glue_kind: "EnvoyFilter".to_owned(),
        forward_source: None,
        policy: own.map(|(_, d)| d),
        gateway: Some(g.1.clone()),
        route_kind: None,
        envoy_routes,
    };
    Some((entry, ir))
}

/// The filters of Gateway `g` and their bindings.
pub(super) async fn filters(
    pl: &mut Planner<'_, '_>,
    g: &NsName,
) -> Vec<(GatewayFilterEntry, GlueBindingIr)> {
    let mut listeners: Vec<(String, u16)> = pl
        .input
        .world
        .gateways
        .get(g)
        .into_iter()
        .flat_map(|x| x.listeners.iter().map(|l| (l.name.clone(), l.port)))
        .collect();
    listeners.sort();
    let has_listener_policies = pl
        .input
        .analysis
        .winners
        .keys()
        .any(|k| matches!(k, AttachKey::Listener(x, _) if x == g));
    let mut groups: BTreeMap<Option<u16>, Vec<String>> = BTreeMap::new();
    for (name, port) in listeners {
        groups
            .entry(has_listener_policies.then_some(port))
            .or_default()
            .push(name);
    }
    let mut out = Vec::new();
    for (port, names) in groups {
        out.extend(filter(pl, g, port, &names).await);
    }
    out
}
/// The binding of a listener. The digest keeps it apart from the binding of a Gateway that is
/// called `<gateway>-<listener>`.
fn listener_binding(gateway: &str, listener: &str) -> String {
    let digest = Digest::sha256(format!("{gateway}~{listener}").as_bytes()).to_hex();
    truncate_name(&format!("fastwaf-{gateway}-{listener}-{}", &digest[..8]))
}
