//! The custom resource kinds the controller watches and whether the API server serves them
//! (contract amendment A41-C).
//!
//! "Not served" is only what the API server says in a successful answer, or with 404 for the
//! group; any other answer is an error, and the question is asked again. The controller is
//! Ready, and plans, only while every [`Kind::required`] kind is served and its cache is synced:
//! without a policy kind it cannot know which policies apply, and that is not the same as "no
//! policies". The question is repeated, so kinds installed later are picked up, and it is asked
//! at once when objects disappear, because a kind that is removed takes its objects along.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_gw_model::ir::RouteKindIr;
use kube::api::{Api, ApiResource};
use kube::core::DynamicObject;
use kube::runtime::WatchStreamExt;
use kube::runtime::reflector::{self, Store};
use kube::runtime::watcher::{self, watcher};
use kube::{Client, ResourceExt};
use tokio::sync::Notify;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::model::{FASTWAF_GROUP, GATEWAY_GROUP};
use crate::plan::PolicyKind;
use crate::refs::read_error;

/// The served kinds are asked for again after this long.
const RECHECK: Duration = Duration::from_secs(30);
/// The same while a required kind is not served.
const RECHECK_MISSING: Duration = Duration::from_secs(5);
/// First and longest wait after a failed question; it doubles in between.
const RETRY: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(10));
/// An answer that takes longer counts as an error.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Why the controller is not Ready while it lists objects for the first time.
pub(crate) const NOT_SYNCED: &str = "caches not synced";

/// A custom resource kind the controller watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    GatewayClass,
    Gateway,
    Route(RouteKindIr),
    ReferenceGrant,
    BackendTlsPolicy,
    Policy(PolicyKind),
    RoutePolicy,
    ProxyConfig,
}

impl Kind {
    /// Every kind.
    pub(crate) const ALL: [Kind; 14] = [
        Kind::GatewayClass,
        Kind::Gateway,
        Kind::Route(RouteKindIr::Http),
        Kind::Route(RouteKindIr::Grpc),
        Kind::Route(RouteKindIr::Tls),
        Kind::Route(RouteKindIr::Tcp),
        Kind::Route(RouteKindIr::Udp),
        Kind::ReferenceGrant,
        Kind::BackendTlsPolicy,
        Kind::Policy(PolicyKind::Broker),
        Kind::Policy(PolicyKind::Listener),
        Kind::Policy(PolicyKind::Override),
        Kind::RoutePolicy,
        Kind::ProxyConfig,
    ];

    /// Whether the controller needs the kind. Without `ReferenceGrant` every cross-namespace
    /// reference is refused, so the controller can do without it. `BackendTLSPolicy` is needed:
    /// without its objects a backend that must be reached over TLS would get cleartext.
    pub(crate) fn required(self) -> bool {
        self != Kind::ReferenceGrant
    }

    /// The API resource.
    pub(crate) fn resource(self) -> ApiResource {
        let (group, version, kind, plural) = match self {
            Kind::GatewayClass => (GATEWAY_GROUP, "v1", "GatewayClass", "gatewayclasses"),
            Kind::Gateway => (GATEWAY_GROUP, "v1", "Gateway", "gateways"),
            Kind::Route(RouteKindIr::Tls) => (GATEWAY_GROUP, "v1", "TLSRoute", "tlsroutes"),
            Kind::Route(RouteKindIr::Tcp) => (GATEWAY_GROUP, "v1", "TCPRoute", "tcproutes"),
            Kind::Route(RouteKindIr::Udp) => (GATEWAY_GROUP, "v1", "UDPRoute", "udproutes"),
            Kind::Route(RouteKindIr::Http) => (GATEWAY_GROUP, "v1", "HTTPRoute", "httproutes"),
            Kind::Route(RouteKindIr::Grpc) => (GATEWAY_GROUP, "v1", "GRPCRoute", "grpcroutes"),
            Kind::BackendTlsPolicy => (
                GATEWAY_GROUP,
                "v1",
                "BackendTLSPolicy",
                "backendtlspolicies",
            ),
            Kind::RoutePolicy => (
                FASTWAF_GROUP,
                "v1alpha1",
                "FastWafRoutePolicy",
                "fastwafroutepolicies",
            ),
            Kind::ProxyConfig => (
                FASTWAF_GROUP,
                "v1alpha1",
                crate::params::PROXY_CONFIG_KIND,
                "fastwafproxyconfigs",
            ),
            Kind::ReferenceGrant => (
                GATEWAY_GROUP,
                "v1beta1",
                "ReferenceGrant",
                "referencegrants",
            ),
            Kind::Policy(p) => (FASTWAF_GROUP, "v1alpha1", p.kind_name(), p.plural()),
        };
        ApiResource {
            group: group.into(),
            version: version.into(),
            api_version: format!("{group}/{version}"),
            kind: kind.into(),
            plural: plural.into(),
        }
    }
}

/// The kinds the API server serves. A kind that is being removed (its objects can no longer be
/// created) counts as not served.
async fn served(client: &Client) -> Result<BTreeSet<Kind>, String> {
    let mut versions: BTreeMap<String, Vec<Kind>> = BTreeMap::new();
    for k in Kind::ALL {
        versions
            .entry(k.resource().api_version)
            .or_default()
            .push(k);
    }
    let mut out = BTreeSet::new();
    for (version, kinds) in versions {
        let answer = tokio::time::timeout(TIMEOUT, client.list_api_group_resources(&version))
            .await
            .map_err(|_| format!("{version}: the API server did not answer in time"))?;
        let list = match answer {
            Ok(list) => list,
            Err(kube::Error::Api(s)) if s.code == 404 => continue,
            Err(e) => return Err(format!("{version}: {}", read_error(&e))),
        };
        for k in kinds {
            let plural = k.resource().plural;
            if list
                .resources
                .iter()
                .any(|r| r.name == plural && r.verbs.iter().any(|v| v == "create"))
            {
                out.insert(k);
            }
        }
    }
    Ok(out)
}

/// The running watch of one kind; it stops when dropped.
struct KindWatch {
    store: Store<DynamicObject>,
    stop: CancellationToken,
}

impl Drop for KindWatch {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn spawn(client: &Client, kind: Kind, notify: Arc<Notify>, stop: CancellationToken) -> KindWatch {
    let ar = kind.resource();
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
    let writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
    let store = writer.as_reader();
    let stopped = stop.clone();
    tokio::spawn(async move {
        let stream = reflector::reflector(writer, watcher(api, watcher::Config::default()))
            .default_backoff();
        let mut stream = std::pin::pin!(stream);
        loop {
            tokio::select! {
                () = stopped.cancelled() => break,
                ev = stream.next() => match ev {
                    Some(Ok(_)) => notify.notify_one(),
                    Some(Err(e)) => tracing::debug!(watch = %ar.plural, error = %e, "watch error"),
                    None => break,
                },
            }
        }
    });
    KindWatch { store, stop }
}

/// The watches of every served [`Kind`].
pub(crate) struct Kinds {
    client: Client,
    notify: Arc<Notify>,
    shutdown: CancellationToken,
    watches: BTreeMap<Kind, KindWatch>,
    /// uids of the objects at the last usable pass.
    seen: BTreeMap<Kind, BTreeSet<String>>,
    /// What the API server serves; `None` before the first answer.
    served: Option<BTreeSet<Kind>>,
    next: Instant,
    errors: u32,
}

impl Kinds {
    /// No kind is known yet.
    pub(crate) fn new(client: Client, notify: Arc<Notify>, shutdown: CancellationToken) -> Kinds {
        Kinds {
            client,
            notify,
            shutdown,
            watches: BTreeMap::new(),
            seen: BTreeMap::new(),
            served: None,
            next: Instant::now(),
            errors: 0,
        }
    }

    /// The cached objects of `kind`; none while it is not watched.
    pub(crate) fn objects(&self, kind: Kind) -> Vec<Arc<DynamicObject>> {
        self.watches
            .get(&kind)
            .map(|w| w.store.state())
            .unwrap_or_default()
    }

    /// Time until the next question.
    pub(crate) fn wait(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }

    fn uids(&self) -> BTreeMap<Kind, BTreeSet<String>> {
        self.watches
            .iter()
            .map(|(k, w)| {
                let uids = w.store.state().iter().filter_map(|o| o.uid()).collect();
                (*k, uids)
            })
            .collect()
    }

    /// Asks which kinds are served when that is due and starts and stops watches accordingly.
    /// `Err` says why the caches cannot be relied on; nothing may be planned then.
    pub(crate) async fn check(&mut self) -> Result<(), String> {
        let mut now = self.uids();
        let gone = self
            .seen
            .iter()
            .any(|(k, before)| now.get(k).is_none_or(|after| !before.is_subset(after)));
        if gone || self.wait().is_zero() {
            match served(&self.client).await {
                Ok(served) => {
                    self.errors = 0;
                    self.follow(served);
                    now = self.uids();
                }
                Err(e) => {
                    let wait = RETRY.0.saturating_mul(1 << self.errors.min(8)).min(RETRY.1);
                    self.errors = self.errors.saturating_add(1);
                    self.next = Instant::now() + wait;
                    tracing::warn!(error = %e, retry_ms = wait.as_millis(), "cannot find out which kinds the API server serves");
                    if gone || self.served.is_none() {
                        return Err(format!(
                            "cannot find out which kinds the API server serves: {e}"
                        ));
                    }
                }
            }
        }
        let missing = self.missing();
        if !missing.is_empty() {
            return Err(format!(
                "the API server does not serve {}; install the CustomResourceDefinitions",
                missing.join(", ")
            ));
        }
        for w in self.watches.values() {
            let ready = tokio::time::timeout(Duration::ZERO, w.store.wait_until_ready()).await;
            if !matches!(ready, Ok(Ok(()))) {
                return Err(NOT_SYNCED.into());
            }
        }
        self.seen = now;
        Ok(())
    }

    fn missing(&self) -> Vec<String> {
        Kind::ALL
            .into_iter()
            .filter(|k| k.required() && self.served.as_ref().is_none_or(|s| !s.contains(k)))
            .map(|k| {
                let ar = k.resource();
                format!("{} ({})", ar.kind, ar.api_version)
            })
            .collect()
    }

    fn follow(&mut self, served: BTreeSet<Kind>) {
        self.watches.retain(|k, _| {
            let keep = served.contains(k);
            if !keep {
                tracing::warn!(kind = %k.resource().kind, "the API server no longer serves this kind");
            }
            keep
        });
        for k in &served {
            if !self.watches.contains_key(k) {
                let stop = self.shutdown.child_token();
                let watch = spawn(&self.client, *k, Arc::clone(&self.notify), stop);
                self.watches.insert(*k, watch);
            }
        }
        if !served.contains(&Kind::ReferenceGrant)
            && self
                .served
                .as_ref()
                .is_none_or(|s| s.contains(&Kind::ReferenceGrant))
        {
            tracing::warn!(
                "ReferenceGrant is not served; references to other namespaces are refused"
            );
        }
        self.served = Some(served);
        let again = if self.missing().is_empty() {
            RECHECK
        } else {
            RECHECK_MISSING
        };
        self.next = Instant::now() + again;
    }
}

#[cfg(test)]
impl Kinds {
    /// Replaces the caches with `stores`, as if every kind had been watched.
    pub(crate) fn preload(&mut self, stores: BTreeMap<Kind, Store<DynamicObject>>) {
        let stop = CancellationToken::new();
        self.served = Some(stores.keys().copied().collect());
        self.watches = stores
            .into_iter()
            .map(|(k, store)| {
                (
                    k,
                    KindWatch {
                        store,
                        stop: stop.child_token(),
                    },
                )
            })
            .collect();
        self.next = Instant::now() + RECHECK;
    }

    /// The next check asks the API server.
    pub(crate) fn expire(&mut self) {
        self.next = Instant::now();
    }
}
