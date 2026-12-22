//! Whether the endpoints behind a backend Service are the pods it selects (contract amendments
//! A26-C and A42-C), from the EndpointSlices alone; the controller does not read tenants' pods.
//!
//! A backend Service is refused when
//! - one of its EndpointSlices is not managed by the EndpointSlice controller, or has an
//!   endpoint that is not a pod of the Service's namespace;
//! - one of its endpoints is also a serving endpoint of a backend Service in another
//!   namespace. A pod belongs to one namespace, so only one of them can be right: the one that
//!   had the endpoint first keeps it.
//!
//! A Service refused for its own slices stays refused for [`HOLD`] after the last such slice is
//! gone, so its connections do not come and go with the slice.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::ResourceExt;

use crate::model::{GATEWAY_GROUP, RouteView};
use crate::plan::{GwWorld, NsName};
use crate::tenancy::{ENDPOINTSLICE_CONTROLLER, MANAGED_BY_LABEL, SERVICE_NAME_LABEL};

/// How long a Service stays refused after its last unacceptable slice is gone.
pub(crate) const HOLD: Duration = Duration::from_secs(300);

/// Drops what the controller does not use from a slice before it is cached.
pub(crate) fn trim(s: &mut EndpointSlice) {
    s.metadata.managed_fields = None;
    s.metadata.annotations = None;
    s.metadata.owner_references = None;
    for e in &mut s.endpoints {
        e.deprecated_topology = None;
        e.hints = None;
        e.hostname = None;
        e.node_name = None;
        e.zone = None;
    }
}

/// The Services that routes attached to our Gateways name as backends.
pub(crate) fn backend_services(world: &GwWorld) -> BTreeSet<NsName> {
    let ours: BTreeSet<NsName> = world.our_gateways().into_iter().collect();
    let attached = |r: &RouteView| {
        r.parent_refs.iter().any(|p| {
            p.group == GATEWAY_GROUP
                && p.kind == "Gateway"
                && ours.contains(&NsName::new(p.namespace.clone(), p.name.clone()))
        })
    };
    world
        .routes
        .iter()
        .filter(|r| attached(r))
        .flat_map(|r| r.backends.iter())
        .filter(|b| b.group.is_empty() && b.kind == "Service")
        .map(|b| NsName::new(b.namespace.clone(), b.name.clone()))
        .collect()
}

/// Why `slice` is not acceptable for a Service of `namespace`.
fn problem(slice: &EndpointSlice, namespace: &str) -> Option<&'static str> {
    if slice.labels().get(MANAGED_BY_LABEL).map(String::as_str) != Some(ENDPOINTSLICE_CONTROLLER) {
        return Some(
            "the Service has EndpointSlices that the EndpointSlice controller does not manage",
        );
    }
    let is_pod = |e: &k8s_openapi::api::discovery::v1::Endpoint| {
        let some = |v: &Option<String>| v.as_ref().is_some_and(|v| !v.is_empty());
        e.target_ref.as_ref().is_some_and(|t| {
            t.kind.as_deref() == Some("Pod")
                && t.namespace.as_deref() == Some(namespace)
                && some(&t.name)
                && some(&t.uid)
        }) && e.addresses.iter().all(|a| a.parse::<IpAddr>().is_ok())
    };
    (!slice.endpoints.iter().all(is_pod))
        .then_some("the Service has an endpoint that is not a pod of its namespace")
}

/// `(protocol, port)` pairs; a missing port stands for every port.
type Ports = Vec<(String, Option<i32>)>;

/// A Service says that it serves at an address.
struct Claim<'s> {
    service: &'s NsName,
    ports: Ports,
    /// When the claim was first seen, then the age of its slice.
    rank: (Instant, String),
}

fn overlap(a: &Ports, b: &Ports) -> bool {
    a.iter().any(|(pa, na)| {
        b.iter()
            .any(|(pb, nb)| pa == pb && (na.is_none() || nb.is_none() || na == nb))
    })
}

/// What the guard remembers between passes.
#[derive(Default)]
pub(crate) struct EndpointGuard {
    first_seen: HashMap<(NsName, IpAddr), Instant>,
    /// Refused until then, and why.
    held: HashMap<NsName, (Instant, &'static str)>,
    /// Services that lost an endpoint to one of another namespace, and that one.
    lost: HashMap<NsName, BTreeSet<(IpAddr, NsName)>>,
}

impl EndpointGuard {
    /// The Services of `backends` that must not be used now, and why.
    pub(crate) fn check<'s>(
        &mut self,
        slices: impl IntoIterator<Item = &'s EndpointSlice>,
        backends: &BTreeSet<NsName>,
        now: Instant,
    ) -> BTreeMap<NsName, String> {
        let mut claims: BTreeMap<IpAddr, Vec<Claim<'_>>> = BTreeMap::new();
        for s in slices {
            let (Some(ns), Some(name)) = (s.namespace(), s.labels().get(SERVICE_NAME_LABEL)) else {
                continue;
            };
            let Some(service) = backends.get(&NsName::new(ns.clone(), name.clone())) else {
                continue;
            };
            if let Some(why) = problem(s, &ns) {
                self.held.insert(service.clone(), (now + HOLD, why));
                continue;
            }
            let ports: Ports = s
                .ports
                .iter()
                .flatten()
                .map(|p| (p.protocol.clone().unwrap_or_else(|| "TCP".into()), p.port))
                .collect();
            let created = s
                .creation_timestamp()
                .map(|t| t.0.to_string())
                .unwrap_or_default();
            for e in &s.endpoints {
                let serving = e
                    .conditions
                    .as_ref()
                    .is_none_or(|c| c.ready.unwrap_or(true) || c.serving.unwrap_or(false));
                if !serving {
                    continue;
                }
                for a in e.addresses.iter().filter_map(|a| a.parse::<IpAddr>().ok()) {
                    let seen = *self
                        .first_seen
                        .entry((service.clone(), a.to_canonical()))
                        .or_insert(now);
                    claims.entry(a.to_canonical()).or_default().push(Claim {
                        service,
                        ports: ports.clone(),
                        rank: (seen, created.clone()),
                    });
                }
            }
        }
        self.held
            .retain(|k, (until, _)| *until > now && backends.contains(k));
        let claimed = |service: &NsName, a: &IpAddr| {
            claims
                .get(a)
                .is_some_and(|cs| cs.iter().any(|c| c.service == service))
        };
        self.first_seen.retain(|(s, a), _| claimed(s, a));
        for (service, lost) in std::mem::take(&mut self.lost) {
            let withdrawn = lost
                .iter()
                .any(|(a, winner)| !claimed(&service, a) && claimed(winner, a));
            if withdrawn && backends.contains(&service) {
                self.held.insert(
                    service,
                    (
                        now + HOLD,
                        "the Service had an endpoint of a Service in another namespace",
                    ),
                );
            }
        }
        let mut refused: BTreeMap<NsName, String> = self
            .held
            .iter()
            .map(|(k, (_, why))| {
                let note = "refused until 5 minutes after the last such EndpointSlice is gone";
                (k.clone(), format!("{why} ({note})"))
            })
            .collect();
        for (address, list) in &claims {
            for c in list.iter().filter(|c| !self.held.contains_key(c.service)) {
                let winner = list.iter().find(|o| {
                    o.service.namespace != c.service.namespace
                        && !self.held.contains_key(o.service)
                        && (&o.rank, o.service) < (&c.rank, c.service)
                        && overlap(&o.ports, &c.ports)
                });
                if let Some(w) = winner {
                    self.lost
                        .entry(c.service.clone())
                        .or_default()
                        .insert((*address, w.service.clone()));
                    refused.entry(c.service.clone()).or_insert_with(|| {
                        format!(
                            "the endpoint {address} of the Service is already used by a Service in another namespace"
                        )
                    });
                }
            }
        }
        refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn slice(service: &NsName, address: &str, created: &str, port: Value) -> EndpointSlice {
        serde_json::from_value(json!({
            "addressType": "IPv4",
            "metadata": {
                "namespace": service.namespace, "name": format!("{}-1", service.name), "creationTimestamp": created,
                "labels": {SERVICE_NAME_LABEL: service.name, MANAGED_BY_LABEL: ENDPOINTSLICE_CONTROLLER}
            },
            "endpoints": [{"addresses": [address], "conditions": {"ready": true}, "nodeName": "n", "targetRef": {"kind": "Pod", "namespace": service.namespace, "name": "p", "uid": "u"}}],
            "ports": [{"name": "p", "port": port, "protocol": "TCP"}]
        }))
        .unwrap()
    }

    const OLD: &str = "2026-01-01T00:00:00Z";
    const NEW: &str = "2026-02-01T00:00:00Z";
    const IP: &str = "203.0.113.1";

    fn pair() -> (NsName, NsName, BTreeSet<NsName>) {
        let (a, b) = (NsName::new("a", "s"), NsName::new("b", "s"));
        (a.clone(), b.clone(), BTreeSet::from([a, b]))
    }

    fn refused(
        g: &mut EndpointGuard,
        slices: &[&EndpointSlice],
        backends: &BTreeSet<NsName>,
        now: Instant,
    ) -> Vec<NsName> {
        g.check(slices.iter().copied(), backends, now)
            .into_keys()
            .collect()
    }

    #[test]
    fn a_refused_service_is_used_again_after_the_hold() {
        let (a, _, all) = pair();
        let mut g = EndpointGuard::default();
        let start = Instant::now();
        let good = slice(&a, IP, OLD, json!(1883));
        let mut unmanaged = good.clone();
        unmanaged.labels_mut().remove(MANAGED_BY_LABEL);
        assert_eq!(
            refused(&mut g, &[&good, &unmanaged], &all, start),
            std::slice::from_ref(&a)
        );
        let almost = start + HOLD - Duration::from_secs(1);
        assert_eq!(refused(&mut g, &[&good], &all, almost), [a]);
        assert!(refused(&mut g, &[&good], &all, start + HOLD).is_empty());
    }

    #[test]
    fn whoever_had_the_endpoint_first_keeps_it() {
        let (a, b, all) = pair();
        let at = |s: u64| Instant::now() + Duration::from_secs(s);
        let (sa, sb) = (
            slice(&a, IP, NEW, json!(1883)),
            slice(&b, IP, OLD, json!(1883)),
        );
        let mut g = EndpointGuard::default();
        assert!(refused(&mut g, &[&sa], &all, at(0)).is_empty());
        assert_eq!(
            refused(&mut g, &[&sa, &sb], &all, at(1)),
            std::slice::from_ref(&b)
        );
        assert_eq!(
            refused(&mut g, &[&sa], &all, at(2)),
            std::slice::from_ref(&b),
            "the endpoint was withdrawn: the Service is held"
        );

        let mut g = EndpointGuard::default();
        assert_eq!(
            refused(&mut g, &[&sa, &sb], &all, at(0)),
            std::slice::from_ref(&a),
            "seen at the same time: the older slice wins"
        );
        assert!(
            refused(&mut g, &[&sa], &all, at(1)).is_empty(),
            "an address that moved to a new pod is accepted once the old endpoint is gone"
        );
    }

    #[test]
    fn pods_on_the_host_network_share_an_address_but_no_port() {
        let (a, b, all) = pair();
        let mut g = EndpointGuard::default();
        let now = Instant::now();
        let first = slice(&a, IP, OLD, json!(1883));
        let other = slice(&b, IP, NEW, json!(1884));
        assert!(refused(&mut g, &[&first, &other], &all, now).is_empty());
        let every = slice(&b, IP, NEW, Value::Null);
        assert_eq!(
            refused(&mut g, &[&first, &every], &all, now),
            std::slice::from_ref(&b)
        );
        let mapped = slice(&b, "::ffff:203.0.113.1", NEW, json!(1883));
        let mut g = EndpointGuard::default();
        assert_eq!(refused(&mut g, &[&first, &mapped], &all, now), [b]);
    }

    #[test]
    fn endpoints_that_do_not_serve_claim_nothing_and_other_services_do_not_count() {
        let (a, b, all) = pair();
        let mut g = EndpointGuard::default();
        let now = Instant::now();
        let mut leaving = slice(&a, IP, OLD, json!(1883));
        leaving.endpoints[0].conditions.as_mut().unwrap().ready = Some(false);
        let new = slice(&b, IP, NEW, json!(1883));
        assert!(refused(&mut g, &[&leaving, &new], &all, now).is_empty());
        let unrelated = slice(&NsName::new("c", "s"), IP, OLD, json!(1883));
        assert!(refused(&mut g, &[&unrelated, &new], &all, now).is_empty());
    }

    #[test]
    fn cached_slices_keep_what_the_check_needs() {
        let (a, _, all) = pair();
        let mut s = slice(&a, IP, OLD, json!(1883));
        trim(&mut s);
        assert!(s.endpoints[0].node_name.is_none());
        assert!(refused(&mut EndpointGuard::default(), &[&s], &all, Instant::now()).is_empty());
    }
}
