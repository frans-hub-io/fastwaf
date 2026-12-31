//! Where the WAF part of a Gateway's snapshot comes from.
//!
//! A Gateway with an HTTP or HTTPS listener is published only together with the compiled WAF
//! settings, bindings and policy objects of its routes (one manifest, so the proxies switch
//! policy and routes at once). This crate does not compile WAF policies: it asks a
//! [`WafSource`], and takes an answer only when it covers the routes the plan is about to
//! publish. Without one, the Gateway keeps its last snapshot and says so in its status.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;

use fastwaf_controller::leader::LeaderStatus;
use fastwaf_controller::model::RouteKey;
use fastwaf_controller::{GatewayDelivery, GatewayRequest, GatewayRoute, GatewayWaf};
use fastwaf_core::{Digest, RouteKind, SnapshotError};
use fastwaf_gw_model::builder::SnapshotBuilder;
use fastwaf_gw_model::ir::{RouteKindIr, WafRefIr};
use fastwaf_snapshot::ObjectKind;
use tokio::sync::watch;

use crate::model::route_kind_name;
use crate::plan::NsName;

/// Compiles, elsewhere, the WAF objects of the HTTP and gRPC routes of one Gateway.
///
/// [`WafSource::waf_part`] is called inside the synchronous plan of every pass, so it must
/// answer from memory. When the answer for any Gateway may have changed, the source changes the
/// value behind [`WafSource::changes`], and the controller plans again.
pub trait WafSource: Debug + Send + Sync {
    /// The WAF part for `request`, or why there is none now.
    fn waf_part(&self, request: &WafRequest) -> Result<Arc<WafPart>, String>;

    /// Changes whenever an earlier answer may no longer hold.
    fn changes(&self) -> watch::Receiver<u64>;

    /// The leadership to follow. `None`: this controller elects its own leader.
    fn leader(&self) -> Option<watch::Receiver<LeaderStatus>> {
        None
    }

    /// Why the source cannot answer for any Gateway yet; `None` when it is ready.
    fn problem(&self) -> Option<String> {
        None
    }

    /// What the proxies of every Gateway serve, after each pass of the leader.
    fn report(&self, _delivery: BTreeMap<NsName, GatewayDelivery>) {}
}

fn controller_name(n: &NsName) -> fastwaf_controller::model::NsName {
    (n.namespace.clone(), n.name.clone())
}

impl WafSource for GatewayWaf {
    fn waf_part(&self, request: &WafRequest) -> Result<Arc<WafPart>, String> {
        let routes = request.routes.iter().map(|r| GatewayRoute {
            key: RouteKey {
                kind: match r.kind {
                    RouteKindIr::Grpc => RouteKind::GrpcRoute,
                    _ => RouteKind::HttpRoute,
                },
                namespace: r.name.namespace.clone(),
                name: r.name.name.clone(),
            },
            generation: r.generation,
            rules: r.rules,
            listeners: r.listeners.clone(),
        });
        let part = self.ask(GatewayRequest {
            gateway: controller_name(&request.gateway),
            uid: request.gateway_uid.clone(),
            listeners: request.listeners.clone(),
            routes: routes.collect(),
        })?;
        let objects = part
            .contents
            .list
            .iter()
            .filter_map(|o| {
                let object = WafObject {
                    kind: o.kind,
                    bytes: Arc::clone(part.contents.objects.get(&o.digest)?),
                    plugin: o.plugin.clone(),
                };
                Some((o.digest, object))
            })
            .collect();
        let covers = part.covers.iter().map(|r| WafRoute {
            kind: match r.key.kind {
                RouteKind::GrpcRoute => RouteKindIr::Grpc,
                _ => RouteKindIr::Http,
            },
            name: NsName::new(&r.key.namespace, &r.key.name),
            generation: r.generation,
            rules: r.rules,
            listeners: r.listeners.clone(),
        });
        Ok(Arc::new(WafPart {
            settings: Some(part.contents.settings),
            bindings: Some(part.contents.bindings),
            objects,
            covers: covers.collect(),
        }))
    }

    fn changes(&self) -> watch::Receiver<u64> {
        GatewayWaf::changes(self)
    }

    fn leader(&self) -> Option<watch::Receiver<LeaderStatus>> {
        Some(GatewayWaf::leader(self))
    }

    fn problem(&self) -> Option<String> {
        GatewayWaf::problem(self)
    }

    fn report(&self, delivery: BTreeMap<NsName, GatewayDelivery>) {
        let named = delivery.into_iter().map(|(k, d)| (controller_name(&k), d));
        GatewayWaf::report(self, named.collect());
    }
}

/// What the controller is about to publish for one Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WafRequest {
    /// The Gateway.
    pub gateway: NsName,
    /// Its `metadata.uid`.
    pub gateway_uid: String,
    /// Names of its HTTP and HTTPS listeners that are served.
    pub listeners: Vec<String>,
    /// Every HTTPRoute and GRPCRoute it serves, oldest first. May be empty: the Gateway then
    /// still needs settings and bindings.
    pub routes: Vec<WafRoute>,
}

/// One route of a [`WafRequest`], or one a [`WafPart`] was compiled for.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WafRoute {
    /// `Http` or `Grpc`.
    pub kind: RouteKindIr,
    /// The route.
    pub name: NsName,
    /// Its `metadata.generation`.
    pub generation: i64,
    /// Number of `spec.rules[]`; bindings name a rule by its index below it.
    pub rules: u32,
    /// Names of the listeners that serve it, sorted.
    pub listeners: Vec<String>,
}

/// A compiled WAF object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WafObject {
    /// `Settings`, `Bindings`, `Policy`, `Ruleset`, `ApiModel` or `Extension`.
    pub kind: ObjectKind,
    /// Canonical bytes; their sha256 is the digest.
    pub bytes: Arc<[u8]>,
    /// The plugin of an `Extension`.
    pub plugin: Option<String>,
}

/// The compiled WAF objects of one Gateway: exactly one `Settings`, one `Bindings` and what
/// they refer to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WafPart {
    /// Digest of the settings.
    pub settings: Option<Digest>,
    /// Digest of the bindings, whose keys are `BindingKey::Route` with kind, namespace, name
    /// and rule index.
    pub bindings: Option<Digest>,
    /// Every object by digest.
    pub objects: BTreeMap<Digest, WafObject>,
    /// The routes the bindings were compiled for. A route without any binding is listed too:
    /// it says that the source has seen the route and has no policy for it.
    pub covers: Vec<WafRoute>,
}

impl WafPart {
    /// Why this part cannot be published with the routes of `request`: it was compiled for
    /// other routes, or for another version of one. Routes it covers beyond them do no harm.
    pub fn gap(&self, request: &WafRequest) -> Option<String> {
        let missing = request.routes.iter().find(|r| !self.covers.contains(r))?;
        Some(format!(
            "the WAF policies are not compiled yet for generation {} of {} {}",
            missing.generation,
            route_kind_name(missing.kind),
            missing.name
        ))
    }

    /// Adds the objects to `builder` and returns the reference for the gateway settings. Any
    /// object that does not have the digest it is listed under is an error.
    pub(crate) fn add_to(&self, builder: &mut SnapshotBuilder) -> Result<WafRefIr, String> {
        let one = |digest: Option<Digest>, kind: ObjectKind| {
            digest
                .filter(|d| self.objects.get(d).is_some_and(|o| o.kind == kind))
                .filter(|_| self.objects.values().filter(|o| o.kind == kind).count() == 1)
                .ok_or_else(|| format!("the WAF part needs exactly one {kind:?} object"))
        };
        let out = WafRefIr {
            settings: one(self.settings, ObjectKind::Settings)?,
            bindings: one(self.bindings, ObjectKind::Bindings)?,
        };
        for (digest, o) in &self.objects {
            let added = builder
                .add_waf(o.kind, Arc::clone(&o.bytes), o.plugin.as_deref())
                .map_err(|e: SnapshotError| format!("WAF object {digest}: {e}"))?;
            if added != *digest {
                return Err(format!("WAF object {digest} has the content of {added}"));
            }
        }
        Ok(out)
    }
}

/// The source of a controller that was started without one: no Gateway with an HTTP or HTTPS
/// listener is ever published.
#[derive(Debug)]
pub struct NoWaf(watch::Sender<u64>);

impl Default for NoWaf {
    fn default() -> Self {
        NoWaf(watch::Sender::new(0))
    }
}

impl WafSource for NoWaf {
    fn waf_part(&self, _: &WafRequest) -> Result<Arc<WafPart>, String> {
        Err("this controller has no source of WAF policies".into())
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

/// The source a [`crate::plan::GwWorld`] plans with; [`NoWaf`] by default.
#[derive(Clone, Debug)]
pub struct WafHandle(pub Arc<dyn WafSource>);

impl Default for WafHandle {
    fn default() -> Self {
        WafHandle(Arc::new(NoWaf::default()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use fastwaf_ir::{
        BindingTableIr, PolicyIr, RuleSet, SettingsIr, TestModeIr, UnmappedAction,
        UnmappedBindingIr, to_canonical_vec,
    };

    use super::*;

    /// A source that covers every route it is asked about with empty bindings, until it is told
    /// to fail or to answer for the generations it saw first.
    #[derive(Debug, Default)]
    pub(crate) struct TestWaf {
        pub(crate) failure: Mutex<Option<String>>,
        pub(crate) not_ready: Mutex<Option<String>>,
        pub(crate) stale: Mutex<Option<Vec<WafRoute>>>,
        pub(crate) requests: Mutex<Vec<WafRequest>>,
        pub(crate) changed: NoWaf,
    }

    impl TestWaf {
        pub(crate) fn fail(&self, why: Option<&str>) {
            *self.failure.lock().unwrap() = why.map(str::to_owned);
            self.changed.0.send_modify(|n| *n += 1);
        }
    }

    pub(crate) fn part(covers: Vec<WafRoute>) -> WafPart {
        let mut out = WafPart {
            covers,
            ..WafPart::default()
        };
        let mut add = |kind, bytes: Vec<u8>| {
            let digest = Digest::sha256(&bytes);
            out.objects.insert(
                digest,
                WafObject {
                    kind,
                    bytes: bytes.into(),
                    plugin: None,
                },
            );
            digest
        };
        let rules = RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        };
        let rules = add(ObjectKind::Ruleset, to_canonical_vec(&rules).unwrap());
        let policy = PolicyIr::with_defaults(rules);
        let policy = add(ObjectKind::Policy, to_canonical_vec(&policy).unwrap());
        let settings = SettingsIr {
            unmapped_action: UnmappedAction::Baseline,
            baseline_policy: policy,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
            runtime: None,
        };
        let settings = add(ObjectKind::Settings, to_canonical_vec(&settings).unwrap());
        let bindings = BindingTableIr {
            routes: vec![],
            glue: vec![],
            unmapped: UnmappedBindingIr {
                action: UnmappedAction::Baseline,
                policy: None,
            },
        };
        let bindings = add(ObjectKind::Bindings, to_canonical_vec(&bindings).unwrap());
        (out.settings, out.bindings) = (Some(settings), Some(bindings));
        out
    }

    impl WafSource for TestWaf {
        fn problem(&self) -> Option<String> {
            self.not_ready.lock().unwrap().clone()
        }

        fn waf_part(&self, request: &WafRequest) -> Result<Arc<WafPart>, String> {
            self.requests.lock().unwrap().push(request.clone());
            if let Some(e) = self.failure.lock().unwrap().clone() {
                return Err(e);
            }
            let covers = self.stale.lock().unwrap().clone();
            Ok(Arc::new(part(
                covers.unwrap_or_else(|| request.routes.clone()),
            )))
        }

        fn changes(&self) -> watch::Receiver<u64> {
            self.changed.changes()
        }
    }

    #[test]
    fn a_part_is_checked_object_by_object() {
        let good = part(Vec::new());
        good.add_to(&mut SnapshotBuilder::new()).unwrap();
        let mut renamed = good.clone();
        let digest = good.settings.unwrap();
        let object = renamed.objects.remove(&digest).unwrap();
        renamed
            .objects
            .insert(Digest::sha256(b"other"), object.clone());
        assert!(renamed.add_to(&mut SnapshotBuilder::new()).is_err());
        let mut gateway_kind = good.clone();
        gateway_kind.objects.insert(
            Digest::sha256(b"x"),
            WafObject {
                kind: ObjectKind::GwPolicy,
                ..object
            },
        );
        assert!(gateway_kind.add_to(&mut SnapshotBuilder::new()).is_err());
        let mut without = good;
        without.objects.remove(&digest);
        assert!(without.add_to(&mut SnapshotBuilder::new()).is_err());
    }
}
