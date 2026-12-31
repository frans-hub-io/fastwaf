//! The WAF policies of the Gateways that FastWAF serves with its own proxy.
//!
//! The gateway controller runs in the same process. Before it publishes a Gateway it asks
//! [`GatewayWaf`] for the compiled policies of exactly the routes it is about to publish, and
//! puts both into one snapshot. The answer comes from memory: a question that has no answer yet
//! wakes the WAF controller, and a new answer wakes the gateway controller.
//!
//! The gateway controller follows the leadership of the WAF controller, so the process that
//! publishes a Gateway is the one that compiles its policies and writes their status.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fastwaf_core::Digest;
use tokio::sync::{Notify, watch};

use crate::leader::LeaderStatus;
use crate::model::{NsName, RouteKey, World};
use crate::plan::SnapshotContents;
use crate::status::DeliveryState;

/// `spec.controllerName` of the GatewayClasses FastWAF serves with its own proxy.
pub const GATEWAY_CONTROLLER_NAME: &str = "fastwaf.franshub.io/gateway";

/// A route as the gateway controller publishes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayRoute {
    /// The route.
    pub key: RouteKey,
    /// Its `metadata.generation`.
    pub generation: i64,
    /// Number of `spec.rules[]`.
    pub rules: u32,
    /// Names of the listeners that serve it, sorted.
    pub listeners: Vec<String>,
}

/// What the gateway controller is about to publish for one Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayRequest {
    /// The Gateway.
    pub gateway: NsName,
    /// Its `metadata.uid`.
    pub uid: String,
    /// Names of its HTTP and HTTPS listeners.
    pub listeners: Vec<String>,
    /// Its routes.
    pub routes: Vec<GatewayRoute>,
}

impl GatewayRequest {
    /// The routes `world` has in the version the gateway controller read. Nothing when the
    /// Gateway itself is not the one that was read, because its policies could be missed then.
    pub(crate) fn known(&self, world: &World) -> Option<Vec<GatewayRoute>> {
        let gw = world.gateways.get(&self.gateway)?;
        let all_listeners = self
            .listeners
            .iter()
            .all(|l| gw.listeners.iter().any(|x| x.name == *l));
        if gw.uid != self.uid || !all_listeners {
            return None;
        }
        let same = |r: &&GatewayRoute| {
            world.routes.get(&r.key).is_some_and(|v| {
                v.raw.metadata.generation.unwrap_or(0) == r.generation
                    && v.rule_names.len() == r.rules as usize
            })
        };
        Some(self.routes.iter().filter(same).cloned().collect())
    }
}

/// The compiled policies of one Gateway.
#[derive(Clone, Debug)]
pub struct GatewayPart {
    /// `metadata.uid` of the Gateway.
    pub uid: String,
    /// Settings, bindings and every object they refer to.
    pub contents: SnapshotContents,
    /// The routes the bindings were made for.
    pub covers: Vec<GatewayRoute>,
}

impl GatewayPart {
    fn same(&self, other: &GatewayPart) -> bool {
        let digests =
            |p: &GatewayPart| -> Vec<Digest> { p.contents.list.iter().map(|o| o.digest).collect() };
        self.uid == other.uid
            && self.contents.settings == other.contents.settings
            && self.contents.bindings == other.contents.bindings
            && self.covers == other.covers
            && digests(self) == digests(other)
    }
}

/// What the proxies of one Gateway serve.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayDelivery {
    /// Objects of the snapshot each ready proxy applied last.
    pub applied: Vec<BTreeSet<Digest>>,
    /// Ready proxies, with or without a snapshot.
    pub ready: usize,
    /// Why the last snapshot was not published or not applied.
    pub error: Option<String>,
}

impl GatewayDelivery {
    pub(crate) fn state(&self, contributions: &BTreeSet<Digest>) -> DeliveryState {
        if let Some(message) = &self.error {
            return DeliveryState::ApplyFailed {
                message: message.clone(),
            };
        }
        if self.ready == 0 {
            return DeliveryState::NoDataPlane;
        }
        let done = self
            .applied
            .iter()
            .filter(|o| contributions.iter().all(|d| o.contains(d)))
            .count();
        let message = format!("{done}/{} gateway proxies", self.ready);
        if done == self.ready {
            DeliveryState::Programmed { message }
        } else {
            DeliveryState::Pending { message }
        }
    }
}

#[derive(Default)]
struct Inner {
    requests: BTreeMap<NsName, GatewayRequest>,
    parts: BTreeMap<NsName, Arc<GatewayPart>>,
    problems: BTreeMap<NsName, String>,
    delivery: BTreeMap<NsName, GatewayDelivery>,
    /// Why the WAF controller is not Ready.
    not_ready: Option<String>,
}

/// Joins the WAF controller and the gateway controller of one process.
pub struct GatewayWaf {
    /// The namespaces the WAF controller reads; empty: all.
    watched: Vec<String>,
    inner: Mutex<Inner>,
    asked: Arc<Notify>,
    changes: watch::Sender<u64>,
    leader: watch::Sender<LeaderStatus>,
}

impl Default for GatewayWaf {
    fn default() -> Self {
        GatewayWaf {
            watched: Vec::new(),
            inner: Mutex::default(),
            asked: Arc::default(),
            changes: watch::Sender::new(0),
            leader: watch::Sender::new(LeaderStatus::default()),
        }
    }
}

impl fmt::Debug for GatewayWaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayWaf").finish_non_exhaustive()
    }
}

impl GatewayWaf {
    /// For a WAF controller with these `watchNamespaces`.
    pub fn watching(namespaces: &[String]) -> Self {
        GatewayWaf {
            watched: namespaces.to_vec(),
            ..GatewayWaf::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The latest compiled policies of the Gateway. They may have been made for other routes
    /// than `request` names: compare [`GatewayPart::covers`].
    pub fn ask(&self, request: GatewayRequest) -> Result<Arc<GatewayPart>, String> {
        let namespace = &request.gateway.0;
        if !self.watched.is_empty() && !self.watched.contains(namespace) {
            return Err(format!(
                "namespace {namespace} is not in controller.config.watchNamespaces, so its FastWafPolicy objects are not read"
            ));
        }
        let mut inner = self.lock();
        let key = request.gateway.clone();
        let answer = match (inner.parts.get(&key), inner.problems.get(&key)) {
            (Some(p), _) if p.uid == request.uid => Ok(Arc::clone(p)),
            (_, Some(why)) => Err(why.clone()),
            _ => Err("the policies are not compiled yet".to_owned()),
        };
        if inner.requests.get(&key) != Some(&request) {
            inner.requests.insert(key, request);
            self.asked.notify_one();
        }
        answer
    }

    /// Changes whenever an earlier answer may no longer hold.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// The leadership of the WAF controller.
    pub fn leader(&self) -> watch::Receiver<LeaderStatus> {
        self.leader.subscribe()
    }

    /// Reports what the proxies serve, for all Gateways at once.
    pub fn report(&self, delivery: BTreeMap<NsName, GatewayDelivery>) {
        self.lock().delivery = delivery;
    }

    /// Why the WAF controller is not Ready; `None` when it is.
    pub fn problem(&self) -> Option<String> {
        self.lock().not_ready.clone()
    }

    pub(crate) fn set_problem(&self, problem: Option<&str>) {
        self.lock().not_ready = problem.map(str::to_owned);
    }

    pub(crate) fn lead(&self, status: &LeaderStatus) {
        self.leader.send_if_modified(|s| {
            let changed = s != status;
            if changed {
                *s = status.clone();
            }
            changed
        });
        if !status.leading {
            let mut inner = self.lock();
            inner.parts.clear();
            inner.problems.clear();
            inner.delivery.clear();
        }
    }

    pub(crate) async fn asked(&self) {
        self.asked.notified().await;
    }

    /// The requests for Gateways that still exist; the others are forgotten.
    pub(crate) fn requests(&self, world: &World) -> Vec<GatewayRequest> {
        let mut inner = self.lock();
        let Inner {
            requests,
            parts,
            problems,
            ..
        } = &mut *inner;
        requests.retain(|g, _| world.gateways.contains_key(g));
        parts.retain(|g, _| requests.contains_key(g));
        problems.retain(|g, _| requests.contains_key(g));
        requests.values().cloned().collect()
    }

    pub(crate) fn answer(&self, gateway: &NsName, part: Result<GatewayPart, String>) {
        let mut inner = self.lock();
        match part {
            Ok(part) => {
                inner.problems.remove(gateway);
                if inner.parts.get(gateway).is_some_and(|p| p.same(&part)) {
                    return;
                }
                inner.parts.insert(gateway.clone(), Arc::new(part));
            }
            Err(why) => {
                if inner.problems.insert(gateway.clone(), why.clone()) == Some(why) {
                    return;
                }
            }
        }
        drop(inner);
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub(crate) fn delivery(
        &self,
        gateway: &NsName,
        contributions: &BTreeSet<Digest>,
    ) -> DeliveryState {
        match self.lock().delivery.get(gateway) {
            Some(d) => d.state(contributions),
            None => DeliveryState::Pending {
                message: "waiting for the gateway proxies".into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::tests::{add_route, world_with};

    fn request(world: &World, listeners: &[&str]) -> GatewayRequest {
        GatewayRequest {
            gateway: ("infra".into(), "public".into()),
            uid: "gw-uid".into(),
            listeners: listeners.iter().map(|l| (*l).to_owned()).collect(),
            routes: world
                .routes
                .keys()
                .map(|key| GatewayRoute {
                    key: key.clone(),
                    generation: 0,
                    rules: 1,
                    listeners: vec!["http".into()],
                })
                .collect(),
        }
    }

    #[test]
    fn only_what_the_caches_have_in_the_same_version_is_covered() {
        let mut w = world_with(GATEWAY_CONTROLLER_NAME);
        add_route(&mut w, "shop", "a", &[None], false, GATEWAY_CONTROLLER_NAME);
        add_route(&mut w, "shop", "b", &[None], false, GATEWAY_CONTROLLER_NAME);
        let mut r = request(&w, &["http"]);
        assert_eq!(r.known(&w).unwrap().len(), 2);
        r.routes[0].generation = 7;
        assert_eq!(r.known(&w).unwrap(), r.routes[1..]);
        r.routes[1].rules = 2;
        assert_eq!(r.known(&w).unwrap(), []);
        assert!(request(&w, &["new"]).known(&w).is_none());
        r.uid = "recreated".into();
        assert!(r.known(&w).is_none());
    }

    #[test]
    fn a_gateway_outside_the_watched_namespaces_gets_the_reason() {
        let w = world_with(GATEWAY_CONTROLLER_NAME);
        let ask = |namespaces: &[String]| {
            let waf = GatewayWaf::watching(namespaces);
            let why = waf.ask(request(&w, &["http"])).unwrap_err();
            (why, waf.requests(&w).len())
        };
        let (why, waiting) = ask(&["shop".into()]);
        assert!(why.contains("infra is not in controller.config.watchNamespaces"));
        assert_eq!(waiting, 0);
        for all in [vec![], vec!["infra".to_owned()]] {
            let (why, waiting) = ask(&all);
            assert!(why.contains("not compiled yet"), "{why}");
            assert_eq!(waiting, 1);
        }
    }

    #[test]
    fn delivery_counts_every_ready_proxy() {
        let d = Digest::sha256(b"policy");
        let wanted = BTreeSet::from([d]);
        let mut state = GatewayDelivery {
            applied: vec![BTreeSet::from([d])],
            ready: 2,
            error: None,
        };
        assert!(matches!(
            state.state(&wanted),
            DeliveryState::Pending { .. }
        ));
        state.applied.push(BTreeSet::from([d]));
        assert!(matches!(
            state.state(&wanted),
            DeliveryState::Programmed { .. }
        ));
        state.error = Some("refused".into());
        assert!(matches!(
            state.state(&wanted),
            DeliveryState::ApplyFailed { .. }
        ));
        assert!(matches!(
            GatewayDelivery::default().state(&wanted),
            DeliveryState::NoDataPlane
        ));
    }

    #[test]
    fn a_new_question_wakes_and_lost_leadership_forgets_the_answers() {
        let w = world_with(GATEWAY_CONTROLLER_NAME);
        let waf = GatewayWaf::default();
        let r = request(&w, &["http"]);
        assert!(waf.ask(r.clone()).is_err());
        assert_eq!(waf.requests(&w), std::slice::from_ref(&r));
        let mut changes = waf.changes();
        waf.answer(&r.gateway, Err("broken".into()));
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        waf.answer(&r.gateway, Err("broken".into()));
        assert!(!changes.has_changed().unwrap());
        assert_eq!(waf.ask(r.clone()).unwrap_err(), "broken");
        waf.lead(&LeaderStatus::default());
        assert_ne!(waf.ask(r).unwrap_err(), "broken");
        assert!(waf.requests(&World::default()).is_empty());
    }
}
