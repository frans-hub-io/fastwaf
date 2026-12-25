//! Client-address misconfiguration hint (gateway trust, spec 2.3).
//!
//! Every data-plane pod reports, in each `Pong` of the snapshot stream, per binding (the audit
//! event's binding reference) how many requests it saw in its observation window (about ten
//! minutes) and how many of them were `shared_peer`: the client address FastWAF used is a
//! private peer (a load balancer or the gateway itself) while the request carried forwarding
//! headers no trusted-proxy setting let FastWAF use. Many such requests mean every client may
//! share one address in rate limits, CIDR rules and the audit log.
//!
//! [`aggregate`] sums the reports of all pods that are at most [`MAX_REPORT_AGE`] old per
//! (gateway, binding). A binding is suspect when `shared_peer >= `[`MIN_SHARED_PEER`] and at
//! least half of its requests are `shared_peer` ([`is_suspect`]). [`report`] maps suspect
//! bindings through the binding table to the effective policy digests and from there to every
//! policy (and ancestor) contributing to them: those get a status warning
//! ([`WARNING_CODE`]) and the [`crate::status::CLIENT_IP`] condition (`False`, [`REASON`]) while
//! the binding stays suspect. Status never carries IP addresses.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use fastwaf_core::{Diagnostic, Digest, GatewayKind, PolicyKey, RouteKind};
use fastwaf_ir::{BindingTableIr, RoutePolicyIr};
use fastwaf_snapshot::PodStatus;

use crate::crd::ParentReference;

/// Reports older than this are ignored (pods answer a ping every 15 s).
pub const MAX_REPORT_AGE: Duration = Duration::from_secs(60);
/// Smallest `shared_peer` count of a suspect binding.
pub const MIN_SHARED_PEER: u64 = 20;
/// Status warning code.
pub const WARNING_CODE: &str = "clientIp.sharedPeer";
/// Reason of the `fastwaf.franshub.io/ClientIP` condition (also the Event reason).
pub const REASON: &str = "ProxyHeadersIgnored";
/// Documentation page named in messages.
pub const DOCS: &str = "docs/concepts/client-ip.md";
/// Largest number of bindings named in one condition message.
const MAX_NAMED: usize = 5;

/// Summed counts of one (gateway, binding) over the pods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Requests seen.
    pub requests: u64,
    /// Requests from a private peer with unused forwarding headers.
    pub shared_peer: u64,
}

/// Counts per (gateway kind label, binding reference).
pub type Totals = BTreeMap<(String, String), Counts>;

/// Sums the client-address reports of `pods` that are at most [`MAX_REPORT_AGE`] old at `now`.
pub fn aggregate(pods: &[PodStatus], now: Instant) -> Totals {
    let mut out = Totals::new();
    for (at, obs) in pods.iter().filter_map(|p| p.client_ip.as_ref()) {
        if now.saturating_duration_since(*at) > MAX_REPORT_AGE {
            continue;
        }
        for o in obs {
            let c = out
                .entry((o.gateway.clone(), o.binding.clone()))
                .or_default();
            c.requests = c.requests.saturating_add(o.requests);
            c.shared_peer = c.shared_peer.saturating_add(o.shared_peer);
        }
    }
    out
}

/// True when the counts point at ignored proxy headers: `shared_peer >= `[`MIN_SHARED_PEER`]
/// and `2 * shared_peer >= requests`.
pub fn is_suspect(c: &Counts) -> bool {
    c.shared_peer >= MIN_SHARED_PEER && c.shared_peer.saturating_mul(2) >= c.requests
}

/// What the status pass adds for suspect bindings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientIpReport {
    /// Condition messages per policy and ancestor.
    pub conditions: BTreeMap<PolicyKey, BTreeMap<ParentReference, String>>,
    /// Warnings per policy.
    pub warnings: BTreeMap<PolicyKey, Vec<String>>,
    /// Number of suspect (gateway, binding) pairs, mapped to a policy or not.
    pub suspect_bindings: usize,
}

const GATEWAY_KINDS: [GatewayKind; 6] = [
    GatewayKind::EnvoyGateway,
    GatewayKind::Kgateway,
    GatewayKind::Istio,
    GatewayKind::Traefik,
    GatewayKind::ExternalAuth,
    GatewayKind::Unknown,
];

fn gateway_kind(label: &str) -> Option<GatewayKind> {
    GATEWAY_KINDS.into_iter().find(|k| k.as_str() == label)
}

/// The effective policy digests behind an audit binding reference, looked up as the data
/// plane does: `httproute/<ns>/<name>/rule/<i>` matches the rule entry, else the route-wide
/// entry (Istio: the entries of the route in the tables of its Gateways);
/// `<glue kind lowercase>/<ns>/<name>` matches glue entries of that kind (of the
/// reporting gateway kind when it names one that has an entry).
pub fn binding_policies(table: &BindingTableIr, gateway: &str, reference: &str) -> Vec<Digest> {
    let parts: Vec<&str> = reference.split('/').collect();
    let route_kind = match parts.first().copied() {
        Some("httproute") => Some(RouteKind::HttpRoute),
        Some("grpcroute") => Some(RouteKind::GrpcRoute),
        _ => None,
    };
    if let Some(kind) = route_kind {
        let (ns, name, rule) = match parts.as_slice() {
            [_, ns, name] => (*ns, *name, None),
            [_, ns, name, "rule", i] => match i.parse::<u32>() {
                Ok(i) => (*ns, *name, Some(i)),
                Err(_) => return Vec::new(),
            },
            _ => return Vec::new(),
        };
        let find = |rule: Option<u32>| {
            table
                .routes
                .iter()
                .find(|r| r.kind == kind && r.namespace == ns && r.name == name && r.rule == rule)
                .map(|r| r.policy)
        };
        let served: BTreeSet<Digest> = table
            .glue
            .iter()
            .filter(|g| g.gateway_kind.as_str() == gateway)
            .flat_map(|g| &g.envoy_routes)
            .filter(|e| {
                e.route.as_ref().is_some_and(|r| {
                    r.kind == kind && r.namespace == ns && r.name == name && r.rule == rule
                })
            })
            .filter_map(|e| match e.policy {
                RoutePolicyIr::Policy(d) => Some(d),
                RoutePolicyIr::Binding | RoutePolicyIr::NoPolicy => None,
            })
            .collect();
        if !served.is_empty() {
            return served.into_iter().collect();
        }
        return find(rule)
            .or_else(|| rule.and_then(|_| find(None)))
            .into_iter()
            .collect();
    }
    let [glue_kind, ns, name] = parts.as_slice() else {
        return Vec::new();
    };
    let matching: Vec<_> = table
        .glue
        .iter()
        .filter(|g| {
            g.namespace == *ns && g.name == *name && g.glue_kind.to_ascii_lowercase() == *glue_kind
        })
        .collect();
    let of_kind: Vec<_> = gateway_kind(gateway)
        .map(|k| {
            matching
                .iter()
                .filter(|g| g.gateway_kind == k)
                .copied()
                .collect()
        })
        .unwrap_or_default();
    let chosen = if of_kind.is_empty() {
        matching
    } else {
        of_kind
    };
    let mut out: Vec<Digest> = chosen.iter().filter_map(|g| g.policy).collect();
    out.sort();
    out.dedup();
    out
}

/// Maps the suspect bindings of `totals` to the policies that contribute to their effective
/// policies (`contributions`: digests per policy and ancestor, as in the plan).
pub fn report(
    totals: &Totals,
    table: &BindingTableIr,
    contributions: &BTreeMap<PolicyKey, BTreeMap<ParentReference, BTreeSet<Digest>>>,
) -> ClientIpReport {
    let mut out = ClientIpReport::default();
    let mut named: BTreeMap<(PolicyKey, ParentReference), Vec<String>> = BTreeMap::new();
    for ((gateway, binding), c) in totals {
        if !is_suspect(c) {
            continue;
        }
        out.suspect_bindings += 1;
        if binding.is_empty() {
            continue;
        }
        let digests = binding_policies(table, gateway, binding);
        if digests.is_empty() {
            continue;
        }
        let gateway = gateway_kind(gateway).map_or("unknown", GatewayKind::as_str);
        let warning = Diagnostic::warning(
            WARNING_CODE,
            format!(
                "binding {binding} ({gateway}): {} of {} recent requests from a private peer carry unused forwarding headers; clients may share one address; set trusted proxies ({DOCS})",
                c.shared_peer, c.requests
            ),
        )
        .to_string();
        for (policy, ancestors) in contributions {
            let mut hit = false;
            for (anc, ds) in ancestors {
                if digests.iter().any(|d| ds.contains(d)) {
                    hit = true;
                    let list = named.entry((policy.clone(), anc.clone())).or_default();
                    if !list.contains(binding) {
                        list.push(binding.clone());
                    }
                }
            }
            if hit {
                let w = out.warnings.entry(policy.clone()).or_default();
                if !w.contains(&warning) {
                    w.push(warning.clone());
                }
            }
        }
    }
    for ((policy, anc), bindings) in named {
        let mut shown: Vec<&str> = bindings
            .iter()
            .take(MAX_NAMED)
            .map(String::as_str)
            .collect();
        let more = bindings.len().saturating_sub(MAX_NAMED);
        let extra = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        shown.sort_unstable();
        let message = format!(
            "requests through {}{extra} come from a private gateway peer with forwarding headers FastWAF does not trust; client addresses may be shared (see {DOCS})",
            shown.join(", ")
        );
        out.conditions
            .entry(policy)
            .or_default()
            .insert(anc, message);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_ir::{GlueBindingIr, RouteBindingIr, UnmappedBindingIr};
    use fastwaf_snapshot::proto::ClientIpObservation;

    fn obs(gateway: &str, binding: &str, requests: u64, shared_peer: u64) -> ClientIpObservation {
        ClientIpObservation {
            gateway: gateway.into(),
            binding: binding.into(),
            requests,
            shared_peer,
        }
    }

    fn pod(at: Instant, o: Vec<ClientIpObservation>) -> PodStatus {
        PodStatus {
            client_ip: Some((at, o)),
            ..PodStatus::default()
        }
    }

    fn d(s: &str) -> Digest {
        Digest::sha256(s.as_bytes())
    }

    fn key(ns: &str, name: &str) -> PolicyKey {
        PolicyKey {
            namespace: ns.into(),
            name: name.into(),
        }
    }

    fn gw(name: &str) -> ParentReference {
        crate::plan::gateway_ref(&("infra".into(), name.into()), None)
    }

    fn table() -> BindingTableIr {
        let route = |name: &str, rule: Option<u32>, p: &str| RouteBindingIr {
            kind: RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: name.into(),
            rule,
            policy: d(p),
        };
        let glue = |kind: GatewayKind, glue_kind: &str, name: &str, p: &str| {
            GlueBindingIr::new("shop", name, kind, glue_kind, d(p))
        };
        BindingTableIr {
            routes: vec![
                route("orders", None, "orders"),
                route("orders", Some(2), "orders-rule-2"),
            ],
            glue: vec![
                glue(
                    GatewayKind::Kgateway,
                    "TrafficPolicy",
                    "fastwaf-orders",
                    "kgw",
                ),
                glue(
                    GatewayKind::Traefik,
                    "Middleware",
                    "fastwaf-orders",
                    "traefik",
                ),
                glue(
                    GatewayKind::ExternalAuth,
                    "Middleware",
                    "fastwaf-orders",
                    "external",
                ),
            ],
            unmapped: UnmappedBindingIr {
                action: fastwaf_ir::UnmappedAction::Baseline,
                policy: None,
            },
        }
    }

    #[test]
    fn istio_routes_are_found_in_the_table_of_their_gateway() {
        let mut t = table();
        let mut g = GlueBindingIr::new(
            "infra",
            "fastwaf-public",
            GatewayKind::Istio,
            "EnvoyFilter",
            d("edge"),
        );
        g.envoy_routes = vec![fastwaf_ir::EnvoyRouteIr {
            name: "shop.orders.0".into(),
            listeners: vec!["https".into()],
            hosts: vec!["*".into()],
            route: Some(fastwaf_ir::RouteRefIr {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
                rule: Some(0),
            }),
            policy: RoutePolicyIr::Policy(d("istio")),
        }];
        t.glue.push(g);
        let reference = "httproute/shop/orders/rule/0";
        assert_eq!(binding_policies(&t, "istio", reference), [d("istio")]);
        assert_eq!(
            binding_policies(&t, "envoy-gateway", reference),
            [d("orders")]
        );
        assert_eq!(
            binding_policies(&t, "istio", "envoyfilter/infra/fastwaf-public"),
            [d("edge")]
        );
    }

    #[test]
    fn threshold_needs_twenty_and_half() {
        let c = |requests, shared_peer| Counts {
            requests,
            shared_peer,
        };
        assert!(is_suspect(&c(40, 20)));
        assert!(is_suspect(&c(20, 20)));
        assert!(!is_suspect(&c(41, 20)), "less than half");
        assert!(!is_suspect(&c(19, 19)), "below the minimum count");
        assert!(!is_suspect(&c(0, 0)));
        assert!(is_suspect(&c(u64::MAX, u64::MAX)));
    }

    #[test]
    fn stale_reports_are_ignored_and_pods_are_summed() {
        let now = Instant::now();
        let fresh = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
        let edge = now.checked_sub(MAX_REPORT_AGE).unwrap_or(now);
        let Some(stale) = now.checked_sub(MAX_REPORT_AGE + Duration::from_secs(1)) else {
            return;
        };
        let pods = vec![
            pod(
                fresh,
                vec![obs("envoy-gateway", "httproute/shop/orders", 30, 12)],
            ),
            pod(
                edge,
                vec![
                    obs("envoy-gateway", "httproute/shop/orders", 10, 9),
                    obs("traefik", "middleware/shop/fastwaf-orders", 5, 5),
                ],
            ),
            pod(
                stale,
                vec![obs("envoy-gateway", "httproute/shop/orders", 1000, 0)],
            ),
            PodStatus::default(),
        ];
        let t = aggregate(&pods, now);
        assert_eq!(
            t[&(
                "envoy-gateway".to_owned(),
                "httproute/shop/orders".to_owned()
            )],
            Counts {
                requests: 40,
                shared_peer: 21
            }
        );
        assert_eq!(t.len(), 2);
        assert!(is_suspect(
            &t[&(
                "envoy-gateway".to_owned(),
                "httproute/shop/orders".to_owned()
            )]
        ));
        assert!(
            !is_suspect(&Counts {
                requests: 1040,
                shared_peer: 21
            }),
            "the stale pod would have hidden it"
        );
    }

    #[test]
    fn route_references_with_and_without_rule() {
        let t = table();
        assert_eq!(
            binding_policies(&t, "envoy-gateway", "httproute/shop/orders"),
            vec![d("orders")]
        );
        assert_eq!(
            binding_policies(&t, "envoy-gateway", "httproute/shop/orders/rule/2"),
            vec![d("orders-rule-2")]
        );
        assert_eq!(
            binding_policies(&t, "envoy-gateway", "httproute/shop/orders/rule/0"),
            vec![d("orders")],
            "rule without its own entry falls back to the route"
        );
        assert!(binding_policies(&t, "envoy-gateway", "grpcroute/shop/orders").is_empty());
        assert!(binding_policies(&t, "envoy-gateway", "httproute/shop/orders/rule/x").is_empty());
        assert!(binding_policies(&t, "envoy-gateway", "httproute/shop").is_empty());
        assert!(binding_policies(&t, "envoy-gateway", "httproute/shop/other").is_empty());
    }

    #[test]
    fn glue_references_by_lowercase_kind_and_gateway() {
        let t = table();
        assert_eq!(
            binding_policies(&t, "kgateway", "trafficpolicy/shop/fastwaf-orders"),
            vec![d("kgw")]
        );
        assert_eq!(
            binding_policies(&t, "traefik", "middleware/shop/fastwaf-orders"),
            vec![d("traefik")]
        );
        assert_eq!(
            binding_policies(&t, "external-auth", "middleware/shop/fastwaf-orders"),
            vec![d("external")]
        );
        let mut both = vec![d("traefik"), d("external")];
        both.sort();
        assert_eq!(
            binding_policies(&t, "unknown", "middleware/shop/fastwaf-orders"),
            both
        );
        assert!(binding_policies(&t, "kgateway", "TrafficPolicy/shop/fastwaf-orders").is_empty());
        assert!(binding_policies(&t, "istio", "envoyfilter/shop/fastwaf-orders").is_empty());
        assert!(binding_policies(&t, "kgateway", "").is_empty());
    }

    #[test]
    fn report_reaches_every_contributing_policy_and_ancestor() {
        let t = table();
        let mut contributions: BTreeMap<PolicyKey, BTreeMap<ParentReference, BTreeSet<Digest>>> =
            BTreeMap::new();
        contributions.insert(
            key("infra", "edge"),
            BTreeMap::from([
                (gw("public"), BTreeSet::from([d("orders"), d("kgw")])),
                (gw("internal"), BTreeSet::from([d("other")])),
            ]),
        );
        contributions.insert(
            key("shop", "orders"),
            BTreeMap::from([(gw("public"), BTreeSet::from([d("orders")]))]),
        );
        contributions.insert(
            key("shop", "unrelated"),
            BTreeMap::from([(gw("public"), BTreeSet::from([d("orders-rule-2")]))]),
        );
        let mut totals = Totals::new();
        totals.insert(
            ("envoy-gateway".into(), "httproute/shop/orders".into()),
            Counts {
                requests: 50,
                shared_peer: 30,
            },
        );
        totals.insert(
            (
                "kgateway".into(),
                "trafficpolicy/shop/fastwaf-orders".into(),
            ),
            Counts {
                requests: 25,
                shared_peer: 25,
            },
        );
        totals.insert(
            (
                "envoy-gateway".into(),
                "httproute/shop/orders/rule/2".into(),
            ),
            Counts {
                requests: 100,
                shared_peer: 30,
            },
        );
        totals.insert(
            ("traefik".into(), String::new()),
            Counts {
                requests: 30,
                shared_peer: 30,
            },
        );
        let r = report(&totals, &t, &contributions);
        assert_eq!(r.suspect_bindings, 3);
        assert_eq!(r.warnings[&key("infra", "edge")].len(), 2);
        assert_eq!(r.warnings[&key("shop", "orders")].len(), 1);
        let w = &r.warnings[&key("shop", "orders")][0];
        assert!(w.starts_with(
            "clientIp.sharedPeer: binding httproute/shop/orders (envoy-gateway): 30 of 50"
        ));
        assert!(w.contains(DOCS));
        assert!(!r.warnings.contains_key(&key("shop", "unrelated")));
        let edge = &r.conditions[&key("infra", "edge")];
        assert_eq!(edge.len(), 1, "only the ancestor that contributes");
        let msg = &edge[&gw("public")];
        assert!(msg.contains("httproute/shop/orders, trafficpolicy/shop/fastwaf-orders"));
        assert!(r.conditions[&key("shop", "orders")].contains_key(&gw("public")));
        assert!(report(&Totals::new(), &t, &contributions) == ClientIpReport::default());
    }
}
