//! Whether the endpoints behind a backend Service are pods of its namespace (contract amendments
//! A26-C and A44-C), from the Service's own EndpointSlices alone; the controller does not read
//! tenants' pods.
//!
//! A backend Service is refused when one of its EndpointSlices is not managed by the
//! EndpointSlice controller, or has an endpoint that is not a pod of the Service's namespace. It
//! stays refused for [`HOLD`] after the last such slice is gone, so its connections do not come
//! and go with the slice. Nothing in one namespace has an effect on a Service of another.
//!
//! Slices are judged when they arrive ([`judge`]); the verdict is cached, and the ready endpoints
//! of slices that a headless Service may need: it has no address of its own, so the proxies
//! connect to its endpoints ([`headless`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use k8s_openapi::api::discovery::v1::{Endpoint, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::ResourceExt;

use crate::plan::NsName;
use crate::tenancy::{ENDPOINTSLICE_CONTROLLER, MANAGED_BY_LABEL, SERVICE_NAME_LABEL};

/// How long a Service stays refused after its last unacceptable slice is gone.
pub(crate) const HOLD: Duration = Duration::from_secs(300);
/// The verdict on a cached slice: present when the slice is not acceptable, with the reason.
/// [`judge`] replaces all annotations, so the value is never the one of the object.
const VERDICT: &str = "fastwaf.franshub.io/refused";
/// Set by the EndpointSlice controller on the slices of headless Services.
const HEADLESS_LABEL: &str = "service.kubernetes.io/headless";
/// Most addresses of one headless Service port that the proxies get.
const MAX_ADDRESSES: usize = 1000;

/// The ready endpoints of the headless Services, by the name of the port (empty without one).
pub type HeadlessEndpoints = BTreeMap<NsName, BTreeMap<String, BTreeSet<SocketAddr>>>;

/// Why `slice` is not acceptable for a Service of its namespace.
fn problem(slice: &EndpointSlice) -> Option<&'static str> {
    if slice.labels().get(MANAGED_BY_LABEL).map(String::as_str) != Some(ENDPOINTSLICE_CONTROLLER) {
        return Some(
            "the Service has EndpointSlices that the EndpointSlice controller does not manage",
        );
    }
    let namespace = slice.metadata.namespace.as_deref();
    let is_pod = |e: &Endpoint| {
        let some = |v: &Option<String>| v.as_ref().is_some_and(|v| !v.is_empty());
        e.target_ref.as_ref().is_some_and(|t| {
            t.kind.as_deref() == Some("Pod")
                && t.namespace.as_deref() == namespace
                && some(&t.name)
                && some(&t.uid)
        }) && e.addresses.iter().all(|a| a.parse::<IpAddr>().is_ok())
    };
    (!slice.endpoints.iter().all(is_pod))
        .then_some("the Service has an endpoint that is not a pod of its namespace")
}

/// Judges a slice and keeps only its name, its Service and the verdict, so what is cached does
/// not depend on the endpoints and ports. Slices of headless Services, and those that the
/// EndpointSlice controller does not manage, also keep their ports and ready addresses. One look
/// at every address.
pub(crate) fn judge(s: &mut EndpointSlice) {
    let verdict = problem(s);
    let labels = s.labels();
    let keep = labels.contains_key(HEADLESS_LABEL)
        || labels.get(MANAGED_BY_LABEL).map(String::as_str) != Some(ENDPOINTSLICE_CONTROLLER);
    let (mut endpoints, mut ports) = (Vec::new(), None);
    if keep {
        let ready = |e: &Endpoint| e.conditions.as_ref().and_then(|c| c.ready) != Some(false);
        endpoints = std::mem::take(&mut s.endpoints)
            .into_iter()
            .filter(ready)
            .map(|e| Endpoint {
                addresses: e.addresses,
                ..Endpoint::default()
            })
            .collect();
        ports = s.ports.take();
    }
    let service = s
        .metadata
        .labels
        .take()
        .and_then(|mut l| l.remove(SERVICE_NAME_LABEL));
    *s = EndpointSlice {
        metadata: ObjectMeta {
            name: s.metadata.name.take(),
            namespace: s.metadata.namespace.take(),
            resource_version: s.metadata.resource_version.take(),
            labels: service.map(|v| BTreeMap::from([(SERVICE_NAME_LABEL.to_owned(), v)])),
            annotations: verdict.map(|v| BTreeMap::from([(VERDICT.to_owned(), v.to_owned())])),
            ..ObjectMeta::default()
        },
        endpoints,
        ports,
        ..EndpointSlice::default()
    };
}

/// The endpoints of the Services in `wanted` from slices that went through [`judge`].
pub(crate) fn headless<'s>(
    slices: impl IntoIterator<Item = &'s EndpointSlice>,
    wanted: &BTreeSet<NsName>,
) -> HeadlessEndpoints {
    let mut out = HeadlessEndpoints::new();
    for s in slices {
        let (Some(ns), Some(name)) = (s.namespace(), s.labels().get(SERVICE_NAME_LABEL)) else {
            continue;
        };
        let service = NsName::new(ns, name.clone());
        if !wanted.contains(&service) {
            continue;
        }
        let by_port = out.entry(service).or_default();
        for p in s.ports.iter().flatten() {
            let Some(port) = p.port.and_then(|n| u16::try_from(n).ok()) else {
                continue;
            };
            let to = by_port
                .entry(p.name.clone().unwrap_or_default())
                .or_default();
            // One address per endpoint: the others are the same pod.
            let ips = s.endpoints.iter().filter_map(|e| e.addresses.first());
            to.extend(
                ips.filter_map(|ip| ip.parse::<IpAddr>().ok())
                    .map(|ip| SocketAddr::new(ip, port)),
            );
            while to.len() > MAX_ADDRESSES {
                to.pop_last();
            }
        }
    }
    out
}

/// Services refused for their own slices.
#[derive(Default)]
pub(crate) struct EndpointGuard {
    /// Refused until then, and why.
    held: HashMap<NsName, (Instant, String)>,
}

impl EndpointGuard {
    /// The Services that must not be used now, and why. `slices` went through [`judge`].
    pub(crate) fn check<'s>(
        &mut self,
        slices: impl IntoIterator<Item = &'s EndpointSlice>,
        now: Instant,
    ) -> BTreeMap<NsName, String> {
        for s in slices {
            if let Some(why) = s.annotations().get(VERDICT)
                && let (Some(ns), Some(name)) = (s.namespace(), s.labels().get(SERVICE_NAME_LABEL))
            {
                self.held
                    .insert(NsName::new(ns, name.clone()), (now + HOLD, why.clone()));
            }
        }
        self.held.retain(|_, (until, _)| *until > now);
        self.held
            .iter()
            .map(|(k, (_, why))| {
                let note = "refused until 5 minutes after the last such EndpointSlice is gone";
                (k.clone(), format!("{why} ({note})"))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn slice(namespace: &str, target: Value) -> EndpointSlice {
        serde_json::from_value(json!({
            "addressType": "IPv4",
            "metadata": {
                "namespace": namespace, "name": "s-1",
                "annotations": {VERDICT: "written by someone"},
                "labels": {SERVICE_NAME_LABEL: "s", MANAGED_BY_LABEL: ENDPOINTSLICE_CONTROLLER}
            },
            "endpoints": [{"addresses": ["203.0.113.1"], "targetRef": target}],
            "ports": [{"name": "p", "port": 1883, "protocol": "TCP"}]
        }))
        .unwrap()
    }

    fn pod(namespace: &str) -> Value {
        json!({"kind": "Pod", "namespace": namespace, "name": "p", "uid": "u"})
    }

    fn refused(g: &mut EndpointGuard, slices: &[EndpointSlice], now: Instant) -> Vec<NsName> {
        let mut slices = slices.to_vec();
        slices.iter_mut().for_each(judge);
        g.check(&slices, now).into_keys().collect()
    }

    #[test]
    fn a_refused_service_is_used_again_after_the_hold() {
        let a = NsName::new("a", "s");
        let mut g = EndpointGuard::default();
        let start = Instant::now();
        let good = [slice("a", pod("a"))];
        let mut unmanaged = slice("a", pod("a"));
        unmanaged.labels_mut().remove(MANAGED_BY_LABEL);
        assert_eq!(
            refused(&mut g, &[unmanaged], start),
            std::slice::from_ref(&a)
        );
        let almost = start + HOLD - Duration::from_secs(1);
        assert_eq!(refused(&mut g, &good, almost), [a]);
        assert!(refused(&mut g, &good, start + HOLD).is_empty());
    }

    #[test]
    fn ready_endpoints_of_headless_services_are_kept() {
        let mut a = slice("a", pod("a"));
        let mut other = a.endpoints[0].clone();
        other.addresses = vec!["203.0.113.2".into(), "2001:db8::2".into()];
        a.endpoints.push(other.clone());
        other.addresses = vec!["203.0.113.3".into()];
        other.conditions.get_or_insert_default().ready = Some(false);
        a.endpoints.push(other);
        let wanted = BTreeSet::from([NsName::new("a", "s")]);
        let found = |s: &EndpointSlice| {
            let mut s = s.clone();
            judge(&mut s);
            headless([&s], &wanted)
        };
        assert!(found(&a)[&NsName::new("a", "s")].is_empty());
        a.labels_mut().insert(HEADLESS_LABEL.into(), String::new());
        let expected = ["203.0.113.1:1883", "203.0.113.2:1883"].map(|a| a.parse().unwrap());
        assert_eq!(
            found(&a)[&NsName::new("a", "s")]["p"],
            BTreeSet::from(expected)
        );
        assert!(found(&slice("b", pod("b"))).is_empty());
    }

    #[test]
    fn only_the_services_own_slices_count() {
        let now = Instant::now();
        let mut bad_address = slice("a", pod("a"));
        bad_address.endpoints[0].addresses = vec!["host.example.com".into()];
        let mut no_uid = pod("a");
        no_uid["uid"] = json!("");
        for bad in [
            slice("a", Value::Null),
            slice("a", pod("b")),
            slice("a", no_uid),
            slice(
                "a",
                json!({"kind": "Node", "namespace": "a", "name": "n", "uid": "u"}),
            ),
            bad_address,
        ] {
            let mut g = EndpointGuard::default();
            let all = [bad, slice("b", pod("b"))];
            assert_eq!(refused(&mut g, &all, now), [NsName::new("a", "s")]);
        }
        let same_address = [slice("a", pod("a")), slice("b", pod("b"))];
        assert!(refused(&mut EndpointGuard::default(), &same_address, now).is_empty());
    }
}
