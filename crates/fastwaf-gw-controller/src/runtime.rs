//! The controller runtime: reflectors on every watched kind, leader election (Lease
//! `fastwaf-gateway-controller`), and the level-triggered loop that plans every Gateway of our
//! classes and writes status, data-plane objects and snapshots. Every replica keeps its caches
//! warm; only the leader writes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use fastwaf_controller::leader::{
    self, ElectionTiming, Elector, EpochStore, LeaderStatus, SystemClock,
};
use fastwaf_core::Digest;
use fastwaf_gw_model::ir::RouteKindIr;
use fastwaf_snapshot::{ClientTls, PodEndpoint, PusherConfig, SnapshotPusher};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{
    ConfigMap, Namespace, ObjectReference, Pod, ResourceRequirements, Secret, Service,
};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ApiResource, DeleteParams, Patch, PatchParams};
use kube::core::{DynamicObject, GroupVersionKind, PartialObjectMeta};
use kube::runtime::WatchStreamExt;
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::runtime::reflector::{self, Store};
use kube::runtime::watcher::{self, watcher};
use kube::{Client, Resource, ResourceExt};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::identity::{self, IssuingCa};
use crate::metrics::{ControllerMetrics, override_series};
use crate::model::{
    BrokerPolicyView, CaConfigMapView, ClassView, FASTWAF_GROUP, GATEWAY_GROUP, GatewayView,
    GrantView, ListenerOverrideView, ListenerPolicyView, RouteView, SecretView, ServiceView,
};
use crate::plan::{
    CONTROLLER_NAME, DataPlaneObservation, GatewayPlan, GatewaySnapshotInput, GwWorld, NsName,
    PolicyKind, RouteKey, plan_class, plan_gateway, plan_policy_statuses,
};
use crate::provision::{self, GATEWAY_HASH_LABEL, GATEWAY_UID_LABEL, MANAGED_BY, PROXY_NAME};
use crate::rbac::{LEASE, STATE_CONFIG_MAP};
use crate::status::{RouteParentStatusPatch, render_route_status};
use crate::tenancy::{ENDPOINTSLICE_CONTROLLER, MANAGED_BY_LABEL, SERVICE_NAME_LABEL};
use crate::{GatewayControllerConfig, rbac};

/// Field manager of every write.
const FIELD_MANAGER: &str = "fastwaf-gateway-controller";
/// Annotation on the Gateway API CRDs naming the bundle.
const BUNDLE_ANNOTATION: &str = "gateway.networking.k8s.io/bundle-version";
/// How often the leader re-plans without a watch event (pusher status, pod readiness).
const TICK: Duration = Duration::from_secs(2);
/// Provisioned objects are re-applied at least this often.
const REAPPLY: Duration = Duration::from_secs(300);
/// A data-plane name held by another Gateway's object is checked again after this long.
const CONFLICT_RECHECK: Duration = Duration::from_secs(30);
/// A listener certificate Secret that was read is read again after this long.
const SECRET_REFRESH: Duration = Duration::from_secs(30);
/// A listener certificate Secret that was missing or unreadable is read again after this long.
const SECRET_RETRY: Duration = Duration::from_secs(5);
/// Listener certificate Secrets, and client CA ConfigMaps, read per reconcile at most; the rest
/// wait for the next one.
const SECRET_READS_PER_PASS: usize = 64;
/// Bytes of listener certificate data the controller keeps at most (contract amendment A27-C).
pub(crate) const SECRET_CACHE_BYTES: usize = 32 * 1024 * 1024;
/// Most client CA data (`ca.crt`) the controller holds.
pub(crate) const CA_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// The issuing CA files are read again after this long.
const ISSUER_RELOAD: Duration = Duration::from_secs(60);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Fills template settings that `fastwaf gateway controller` has no flag for from the
/// environment, then from defaults. A tenancy or maxima variable that does not parse is an
/// error.
pub(crate) fn with_env_defaults(
    mut cfg: GatewayControllerConfig,
) -> anyhow::Result<GatewayControllerConfig> {
    let ns = cfg.namespace.clone();
    let t = &mut cfg.dataplane;
    if let Some(v) = env("FASTWAF_GATEWAY_TENANCY") {
        t.tenancy = serde_json::from_str(&v)
            .map_err(|e| anyhow::anyhow!("FASTWAF_GATEWAY_TENANCY: {e}"))?;
    }
    if let Some(v) = env("FASTWAF_GATEWAY_LIMIT_MAXIMA") {
        t.limit_maxima = serde_json::from_str(&v)
            .map_err(|e| anyhow::anyhow!("FASTWAF_GATEWAY_LIMIT_MAXIMA: {e}"))?;
    }
    if let Some(v) = env("FASTWAF_GATEWAY_CA_CERT") {
        t.issuer.cert = v.into();
    }
    if let Some(v) = env("FASTWAF_GATEWAY_CA_KEY") {
        t.issuer.key = v.into();
    }
    for (name, field) in [
        (
            "FASTWAF_GATEWAY_PROXY_CERT_DAYS",
            &mut t.issuer.validity_days,
        ),
        (
            "FASTWAF_GATEWAY_PROXY_CERT_RENEW_DAYS",
            &mut t.issuer.renew_before_days,
        ),
    ] {
        if let Some(v) = env(name) {
            *field = v
                .trim()
                .parse()
                .map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        }
    }
    anyhow::ensure!(
        t.issuer.validity_days > t.issuer.renew_before_days.saturating_add(1),
        "the proxy certificate validity must be longer than its renewal window plus one day"
    );
    if t.controller_san.is_empty() {
        t.controller_san =
            env("FASTWAF_CONTROLLER_SAN").unwrap_or_else(|| format!("{}.{ns}.svc", rbac::NAME));
    }
    if t.proxy_san.is_empty() {
        t.proxy_san =
            env("FASTWAF_GATEWAY_PROXY_SAN").unwrap_or_else(|| format!("{PROXY_NAME}.{ns}.svc"));
    }
    if t.controller_pod_labels.is_empty() {
        t.controller_pod_labels = env("FASTWAF_GATEWAY_CONTROLLER_LABELS")
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_else(|| {
                BTreeMap::from([(
                    "app.kubernetes.io/component".to_owned(),
                    "gateway-controller".to_owned(),
                )])
            });
    }
    if t.monitoring_selectors.is_empty() {
        t.monitoring_selectors = env("FASTWAF_GATEWAY_MONITORING_SELECTORS")
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default();
    }
    if t.image_pull_policy.is_empty() {
        t.image_pull_policy = env("FASTWAF_GATEWAY_IMAGE_PULL_POLICY").unwrap_or_default();
    }
    if t.image_pull_secrets.is_empty() {
        t.image_pull_secrets = env("FASTWAF_GATEWAY_IMAGE_PULL_SECRETS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
    }
    if t.resources.is_none() {
        t.resources = env("FASTWAF_GATEWAY_PROXY_RESOURCES")
            .and_then(|v| serde_json::from_str::<ResourceRequirements>(&v).ok());
    }
    if t.service_account.is_empty() {
        t.service_account = env("FASTWAF_GATEWAY_PROXY_SERVICE_ACCOUNT")
            .unwrap_or_else(|| rbac::PROXY_SERVICE_ACCOUNT.into());
    }
    if t.scheduling.is_empty() {
        t.scheduling = env("FASTWAF_GATEWAY_PROXY_SCHEDULING")
            .and_then(|v| serde_json::from_str(&v).ok())
            .map(provision::scheduling_fields)
            .unwrap_or_default();
    }
    if t.replicas <= 0 {
        t.replicas = 2;
    }
    if t.service_type.is_empty() {
        t.service_type = "LoadBalancer".into();
    }
    Ok(cfg)
}

fn spawn_watch<K>(
    api: Api<K>,
    cfg: watcher::Config,
    notify: Arc<Notify>,
    shutdown: CancellationToken,
    what: &'static str,
) -> Store<K>
where
    K: Resource<DynamicType = ()> + Clone + DeserializeOwned + Debug + Send + Sync + 'static,
{
    let (store, writer) = reflector::store();
    tokio::spawn(async move {
        let stream = reflector::reflector(writer, watcher(api, cfg)).default_backoff();
        let mut stream = std::pin::pin!(stream);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                ev = stream.next() => match ev {
                    Some(Ok(_)) => notify.notify_one(),
                    Some(Err(e)) => tracing::debug!(watch = what, error = %e, "watch error"),
                    None => break,
                },
            }
        }
    });
    store
}

fn spawn_dyn_watch(
    client: &Client,
    ar: &ApiResource,
    notify: Arc<Notify>,
    shutdown: CancellationToken,
    what: &'static str,
) -> Store<DynamicObject> {
    let api: Api<DynamicObject> = Api::all_with(client.clone(), ar);
    let writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
    let store = writer.as_reader();
    tokio::spawn(async move {
        let stream = reflector::reflector(writer, watcher(api, watcher::Config::default()))
            .default_backoff();
        let mut stream = std::pin::pin!(stream);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                ev = stream.next() => match ev {
                    Some(Ok(_)) => notify.notify_one(),
                    Some(Err(e)) => tracing::debug!(watch = what, error = %e, "watch error"),
                    None => break,
                },
            }
        }
    });
    store
}

/// API resource of a Gateway API or FastWAF kind.
fn resource(group: &str, version: &str, kind: &str, plural: &str) -> ApiResource {
    ApiResource {
        group: group.into(),
        version: version.into(),
        api_version: format!("{group}/{version}"),
        kind: kind.into(),
        plural: plural.into(),
    }
}

fn policy_resource(kind: PolicyKind) -> ApiResource {
    resource(FASTWAF_GROUP, "v1alpha1", kind.kind_name(), kind.plural())
}

fn route_resource(kind: RouteKindIr) -> ApiResource {
    match kind {
        RouteKindIr::Tls => resource(GATEWAY_GROUP, "v1", "TLSRoute", "tlsroutes"),
        RouteKindIr::Tcp => resource(GATEWAY_GROUP, "v1", "TCPRoute", "tcproutes"),
        RouteKindIr::Udp => resource(GATEWAY_GROUP, "v1", "UDPRoute", "udproutes"),
    }
}

async fn api_has(client: &Client, api_version: &str, plural: &str) -> bool {
    match client.list_api_group_resources(api_version).await {
        Ok(list) => list.resources.iter().any(|r| r.name == plural),
        Err(e) => {
            tracing::debug!(api_version, error = %e, "API group not served");
            false
        }
    }
}

struct Watches {
    classes: Store<DynamicObject>,
    gateways: Store<DynamicObject>,
    routes: Vec<(RouteKindIr, Store<DynamicObject>)>,
    grants: Option<Store<DynamicObject>>,
    policies: Option<Store<DynamicObject>>,
    listener_policies: Option<Store<DynamicObject>>,
    overrides: Option<Store<DynamicObject>>,
    services: Store<Service>,
    namespaces: Store<PartialObjectMeta<Namespace>>,
    endpoint_slices: Store<PartialObjectMeta<EndpointSlice>>,
    pods: Store<Pod>,
    deployments: Store<Deployment>,
    network_policies: Store<NetworkPolicy>,
    pdbs: Store<PodDisruptionBudget>,
}

impl Watches {
    async fn ready(&self) {
        let _ = self.classes.wait_until_ready().await;
        let _ = self.gateways.wait_until_ready().await;
        for (_, r) in &self.routes {
            let _ = r.wait_until_ready().await;
        }
        if let Some(g) = &self.grants {
            let _ = g.wait_until_ready().await;
        }
        for p in [&self.policies, &self.listener_policies, &self.overrides]
            .into_iter()
            .flatten()
        {
            let _ = p.wait_until_ready().await;
        }
        let _ = self.services.wait_until_ready().await;
        let _ = self.namespaces.wait_until_ready().await;
        let _ = self.endpoint_slices.wait_until_ready().await;
        let _ = self.pods.wait_until_ready().await;
        let _ = self.deployments.wait_until_ready().await;
        let _ = self.network_policies.wait_until_ready().await;
        let _ = self.pdbs.wait_until_ready().await;
    }
}

fn to_value<T: serde::Serialize>(o: &T) -> Value {
    serde_json::to_value(o).unwrap_or(Value::Null)
}

/// The view of a Secret read by name, keeping its data only when it is at most
/// `MAX_SECRET_BYTES` and fits in `budget` bytes. The Secret's own data is zeroed.
pub(crate) fn secret_view(key: &NsName, mut s: Secret, budget: usize) -> SecretView {
    let mut data = s.data.take().unwrap_or_default();
    let size: usize = data.values().map(|b| b.0.len()).sum();
    let type_ = s.type_.clone().unwrap_or_default();
    let mut view = SecretView {
        key: key.clone(),
        uid: s.uid().unwrap_or_default(),
        resource_version: s.resource_version().unwrap_or_default(),
        type_,
        cert_pem: Vec::new(),
        key_pem: Vec::new(),
        problem: None,
    };
    if size > crate::certs::MAX_SECRET_BYTES {
        view.problem = Some(format!(
            "Secret is larger than {} bytes",
            crate::certs::MAX_SECRET_BYTES
        ));
    } else if size > budget {
        view.problem = Some(
            "the controller's budget for certificate data is used up; reduce the number of distinct certificate Secrets"
                .into(),
        );
    } else if view.type_ == "kubernetes.io/tls" {
        view.cert_pem = data.get("tls.crt").map(|b| b.0.clone()).unwrap_or_default();
        view.key_pem = data.get("tls.key").map(|b| b.0.clone()).unwrap_or_default();
    }
    for v in data.values_mut() {
        zeroize::Zeroize::zeroize(&mut v.0);
    }
    view
}

/// The view of a client CA ConfigMap read by name, keeping `ca.crt` only when it is at most
/// `MAX_CA_BYTES` and fits in `budget` bytes. Other keys are never kept.
pub(crate) fn ca_view(key: &NsName, mut c: ConfigMap, budget: usize) -> CaConfigMapView {
    let ca = c.data.take().and_then(|mut d| d.remove("ca.crt"));
    let size = ca.as_ref().map_or(0, String::len);
    let problem = if size > crate::certs::MAX_CA_BYTES {
        Some(format!(
            "ca.crt is larger than {} bytes",
            crate::certs::MAX_CA_BYTES
        ))
    } else if size > budget {
        Some(
            "the controller's budget for client CA data is used up; reduce the number of distinct client CA ConfigMaps"
                .into(),
        )
    } else {
        None
    };
    CaConfigMapView {
        key: key.clone(),
        ca_pem: ca.filter(|_| problem.is_none()),
        problem,
    }
}

/// An object kind that listeners reference and the controller reads by name.
pub(crate) trait Referenced: Clone {
    /// The Kubernetes object.
    type Object: Clone
        + std::fmt::Debug
        + DeserializeOwned
        + Resource<Scope = k8s_openapi::NamespaceResourceScope, DynamicType = ()>;
    /// Most bytes of data the controller keeps over all objects of the kind.
    const CACHE_BYTES: usize;

    fn view(key: &NsName, object: Self::Object, budget: usize) -> Self;
    fn bytes(&self) -> usize;
}

impl Referenced for SecretView {
    type Object = Secret;
    const CACHE_BYTES: usize = SECRET_CACHE_BYTES;

    fn view(key: &NsName, object: Secret, budget: usize) -> Self {
        secret_view(key, object, budget)
    }

    fn bytes(&self) -> usize {
        self.cert_pem.len() + self.key_pem.len()
    }
}

impl Referenced for CaConfigMapView {
    type Object = ConfigMap;
    const CACHE_BYTES: usize = CA_CACHE_BYTES;

    fn view(key: &NsName, object: ConfigMap, budget: usize) -> Self {
        ca_view(key, object, budget)
    }

    fn bytes(&self) -> usize {
        self.ca_pem.as_ref().map_or(0, String::len)
    }
}

struct Cached<V> {
    view: Option<V>,
    fetched: Instant,
    retry: bool,
}

impl<V: Referenced> Cached<V> {
    fn bytes(&self) -> usize {
        self.view.as_ref().map_or(0, V::bytes)
    }
}

/// Objects read by name (contract amendments A27-C and A37-C): only objects that a Gateway of
/// our classes references are read, none is listed or watched, and at most
/// [`Referenced::CACHE_BYTES`] of their data is kept.
pub(crate) struct RefCache<V> {
    entries: BTreeMap<NsName, Cached<V>>,
}

impl<V> Default for RefCache<V> {
    fn default() -> Self {
        RefCache {
            entries: BTreeMap::new(),
        }
    }
}

/// Listener certificate Secrets.
pub(crate) type SecretCache = RefCache<SecretView>;
/// Client CA ConfigMaps.
pub(crate) type CaCache = RefCache<CaConfigMapView>;

impl<V: Referenced> RefCache<V> {
    /// Bytes of data held.
    pub(crate) fn bytes(&self) -> usize {
        self.entries.values().map(Cached::bytes).sum()
    }

    /// Forgets objects no longer referenced.
    pub(crate) fn retain(&mut self, wanted: &BTreeSet<NsName>) {
        self.entries.retain(|k, _| wanted.contains(k));
    }

    /// Records what a read returned: the object, or `None` when it does not exist or cannot be
    /// read.
    pub(crate) fn store(&mut self, key: NsName, object: Option<V::Object>, at: Instant) {
        let others = self.bytes() - self.entries.get(&key).map_or(0, Cached::bytes);
        let budget = V::CACHE_BYTES.saturating_sub(others);
        let view = object.map(|o| V::view(&key, o, budget));
        self.entries.insert(
            key,
            Cached {
                view,
                fetched: at,
                retry: false,
            },
        );
    }

    /// A read failed: an object read before keeps its view and is read again soon.
    fn failed(&mut self, key: NsName, at: Instant) {
        match self.entries.get_mut(&key) {
            Some(c) => {
                c.fetched = at;
                c.retry = true;
            }
            None => self.store(key, None, at),
        }
    }

    /// Keys due for a read: every key never read, then the oldest of the rest, at most
    /// [`SECRET_READS_PER_PASS`] of those.
    fn due(&self, wanted: &BTreeSet<NsName>) -> Vec<NsName> {
        let mut fresh = Vec::new();
        let mut stale: Vec<(Instant, &NsName)> = Vec::new();
        for k in wanted {
            match self.entries.get(k) {
                None => fresh.push(k.clone()),
                Some(c) => {
                    let every = if c.view.is_some() && !c.retry {
                        SECRET_REFRESH
                    } else {
                        SECRET_RETRY
                    };
                    if c.fetched.elapsed() >= every {
                        stale.push((c.fetched, k));
                    }
                }
            }
        }
        stale.sort();
        fresh.extend(
            stale
                .into_iter()
                .take(SECRET_READS_PER_PASS)
                .map(|(_, k)| k.clone()),
        );
        fresh
    }

    async fn refresh(&mut self, client: &Client, wanted: &BTreeSet<NsName>) {
        self.retain(wanted);
        for key in self.due(wanted) {
            let api: Api<V::Object> = Api::namespaced(client.clone(), &key.namespace);
            match api.get_opt(&key.name).await {
                Ok(got) => self.store(key, got, Instant::now()),
                Err(e) => {
                    tracing::debug!(object = %key, kind = %V::Object::kind(&()), error = %e, "cannot read a referenced object");
                    self.failed(key, Instant::now());
                }
            }
        }
    }

    /// The views held.
    pub(crate) fn views(&self) -> BTreeMap<NsName, V> {
        self.entries
            .iter()
            .filter_map(|(k, c)| Some((k.clone(), c.view.clone()?)))
            .collect()
    }
}

/// The certificate Secrets the Gateways of `world` reference in namespaces whose Secrets the
/// controller may read.
fn referenced_secrets(world: &GwWorld) -> BTreeSet<NsName> {
    let mut out = BTreeSet::new();
    for key in world.our_gateways() {
        let Some(gw) = world.gateways.get(&key) else {
            continue;
        };
        if !world.gateway_namespaces.contains(&key.namespace) {
            continue;
        }
        for l in &gw.listeners {
            for r in l.tls.iter().flat_map(|t| t.certificate_refs.iter()) {
                if r.group.is_empty() && r.kind == "Secret" && r.namespace == key.namespace {
                    out.insert(NsName::new(r.namespace.clone(), r.name.clone()));
                }
            }
        }
    }
    out
}

/// The client CA ConfigMaps the Gateways of `world` reference for their listeners, in namespaces
/// the controller may read.
fn referenced_cas(world: &GwWorld) -> BTreeSet<NsName> {
    world
        .our_gateways()
        .iter()
        .filter(|k| world.gateway_namespaces.contains(&k.namespace))
        .filter_map(|k| world.gateways.get(k))
        .flat_map(|gw| {
            gw.listeners
                .iter()
                .filter(|l| l.protocol == "TLS")
                .filter_map(|l| gw.frontend.for_port(l.port))
                .flat_map(|v| v.ca_refs.iter())
                .filter(|r| {
                    r.group.is_empty()
                        && r.kind == "ConfigMap"
                        && !r.name.is_empty()
                        && r.namespace == gw.meta.key.namespace
                })
                .map(|r| NsName::new(r.namespace.clone(), r.name.clone()))
        })
        .collect()
}

fn pod_ready(p: &Pod) -> bool {
    p.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| cs.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
}

struct GwPusher {
    pusher: SnapshotPusher,
    uid: String,
    sequence: u64,
    published: Option<BTreeSet<Digest>>,
    error: Option<String>,
}

/// The proxy certificate the controller last wrote or confirmed for one Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
struct IdentityRecord {
    uid: String,
    deployment_uid: String,
    ca: String,
    not_after: i64,
}

struct Leading {
    epoch: u64,
    salt_key: Vec<u8>,
    pushers: HashMap<NsName, GwPusher>,
    applied: HashMap<(String, String), (Value, Instant)>,
    events: HashSet<(String, String, String, String)>,
    identities: HashMap<NsName, IdentityRecord>,
    identity_errors: HashMap<NsName, String>,
    conflicts: HashMap<NsName, Conflict>,
}

/// A data-plane object, not in the caches, that belongs to another Gateway.
struct Conflict {
    kind: String,
    api_version: String,
    message: String,
    checked: Instant,
}

impl Leading {
    fn new(epoch: u64, salt_key: Vec<u8>) -> Leading {
        Leading {
            epoch,
            salt_key,
            pushers: HashMap::new(),
            applied: HashMap::new(),
            events: HashSet::new(),
            identities: HashMap::new(),
            identity_errors: HashMap::new(),
            conflicts: HashMap::new(),
        }
    }
}

struct Ctl {
    client: Client,
    cfg: GatewayControllerConfig,
    watches: Watches,
    identity: String,
    issuer: (Option<Result<Arc<IssuingCa>, String>>, Option<Instant>),
    secrets: SecretCache,
    client_cas: CaCache,
    bundle: (Option<String>, Option<Instant>),
    leading: Option<Leading>,
    recorder: Recorder,
    metrics: Arc<ControllerMetrics>,
}

/// Which provisioned object named like `gateway`'s data plane belongs to another Gateway, from
/// the annotations of the cached objects.
fn foreign_owner<'a>(
    objects: impl IntoIterator<Item = (&'a str, &'a BTreeMap<String, String>)>,
    name: &str,
    namespace: &str,
    gateway: &NsName,
) -> Option<String> {
    objects.into_iter().find_map(|(kind, ann)| {
        (!provision::owned_by(ann, gateway)).then(|| {
            let owner = ann
                .get(provision::GATEWAY_ANNOTATION)
                .map_or_else(|| "something other than a Gateway".to_owned(), |o| format!("Gateway {o}"));
            format!(
                "the data-plane {kind} {namespace}/{name} belongs to {owner}, so it is not used for Gateway {gateway}"
            )
        })
    })
}

impl Ctl {
    /// The issuing CA, read again every [`ISSUER_RELOAD`].
    fn issuer(&mut self) -> Result<Arc<IssuingCa>, String> {
        if self.issuer.0.is_none() || self.issuer.1.is_none_or(|t| t.elapsed() >= ISSUER_RELOAD) {
            let loaded = IssuingCa::load(&self.cfg.dataplane.issuer).map(Arc::new);
            if let Err(e) = &loaded {
                tracing::warn!(error = %e, "cannot load the gateway CA; proxies get no certificate");
            }
            self.issuer = (Some(loaded), Some(Instant::now()));
        }
        match &self.issuer.0 {
            Some(Ok(ca)) => Ok(Arc::clone(ca)),
            Some(Err(e)) => Err(e.clone()),
            None => Err("the gateway CA is not loaded".into()),
        }
    }

    async fn bundle_version(&mut self) -> Option<String> {
        if self
            .bundle
            .1
            .is_some_and(|t| t.elapsed() < Duration::from_secs(300))
        {
            return self.bundle.0.clone();
        }
        let api: Api<CustomResourceDefinition> = Api::all(self.client.clone());
        let v = match api.get_opt(rbac::GATEWAY_API_CRDS[0]).await {
            Ok(Some(crd)) => crd.annotations().get(BUNDLE_ANNOTATION).cloned(),
            Ok(None) => None,
            Err(e) => {
                tracing::debug!(error = %e, "cannot read the Gateway CRD");
                None
            }
        };
        self.bundle = (v.clone(), Some(Instant::now()));
        v
    }

    fn world(&self, leading: &Leading, bundle: Option<String>) -> GwWorld {
        let w = &self.watches;
        let mut world = GwWorld {
            controller_name: CONTROLLER_NAME.into(),
            controller_namespace: self.cfg.namespace.clone(),
            gateway_namespaces: self.cfg.gateway_namespaces.clone(),
            dataplane: self.cfg.dataplane.clone(),
            bundle_version: bundle,
            salt_key: leading.salt_key.clone(),
            ..GwWorld::default()
        };
        for c in w.classes.state() {
            if let Some(v) = ClassView::from_value(&to_value(&*c)) {
                world.classes.insert(v.name.clone(), v);
            }
        }
        for g in w.gateways.state() {
            if let Some(v) = GatewayView::from_value(&to_value(&*g)) {
                world.gateways.insert(v.meta.key.clone(), v);
            }
        }
        for (kind, store) in &w.routes {
            for r in store.state() {
                if let Some(v) = RouteView::from_value(*kind, &to_value(&*r)) {
                    world.routes.push(v);
                }
            }
        }
        if let Some(g) = &w.grants {
            world.grants = g
                .state()
                .iter()
                .filter_map(|o| GrantView::from_value(&to_value(&**o)))
                .collect();
        }
        if let Some(p) = &w.policies {
            world.policies = p
                .state()
                .iter()
                .filter_map(|o| BrokerPolicyView::from_value(&to_value(&**o)))
                .collect();
        }
        if let Some(p) = &w.listener_policies {
            world.listener_policies = p
                .state()
                .iter()
                .filter_map(|o| ListenerPolicyView::from_value(&to_value(&**o)))
                .collect();
        }
        if let Some(p) = &w.overrides {
            world.overrides = p
                .state()
                .iter()
                .filter_map(|o| ListenerOverrideView::from_value(&to_value(&**o)))
                .collect();
        }
        for s in w.services.state() {
            if let Some(v) = ServiceView::from_value(&to_value(&*s)) {
                world.services.insert(v.key.clone(), v);
            }
        }
        for n in w.namespaces.state() {
            world
                .namespaces
                .insert(n.name_any(), n.labels().clone().into_iter().collect());
        }
        for e in w.endpoint_slices.state() {
            let labels = e.labels();
            if let (Some(ns), Some(svc)) = (e.namespace(), labels.get(SERVICE_NAME_LABEL))
                && labels.get(MANAGED_BY_LABEL).map(String::as_str)
                    != Some(ENDPOINTSLICE_CONTROLLER)
            {
                world
                    .unmanaged_endpoints
                    .insert(NsName::new(ns, svc.clone()));
            }
        }
        let pods = w.pods.state();
        let ns = &self.cfg.namespace;
        let deployments = w.deployments.state();
        let services = w.services.state();
        let network_policies = w.network_policies.state();
        let pdbs = w.pdbs.state();
        for key in world.our_gateways() {
            let hash = provision::gateway_hash(&key);
            let name = provision::object_name(&key);
            let uid = world
                .gateways
                .get(&key)
                .map(|g| g.meta.uid.clone())
                .unwrap_or_default();
            let mut obs = DataPlaneObservation::default();
            let cached = deployments
                .iter()
                .filter(|o| o.name_any() == name)
                .map(|o| ("Deployment", o.annotations()))
                .chain(
                    services
                        .iter()
                        .filter(|o| o.name_any() == name && o.namespace().as_deref() == Some(ns))
                        .map(|o| ("Service", o.annotations())),
                )
                .chain(
                    network_policies
                        .iter()
                        .filter(|o| o.name_any() == name)
                        .map(|o| ("NetworkPolicy", o.annotations())),
                )
                .chain(
                    pdbs.iter()
                        .filter(|o| o.name_any() == name)
                        .map(|o| ("PodDisruptionBudget", o.annotations())),
                );
            obs.name_conflict = foreign_owner(cached, &name, ns, &key)
                .or_else(|| leading.conflicts.get(&key).map(|c| c.message.clone()));
            obs.identity_error = leading.identity_errors.get(&key).cloned();
            if let Some(svc) = world
                .services
                .get(&NsName::new(self.cfg.namespace.clone(), name))
            {
                obs.addresses = if svc.type_ == "LoadBalancer" {
                    svc.ingress.clone()
                } else {
                    svc.cluster_ips
                        .iter()
                        .filter(|ip| *ip != "None")
                        .map(|ip| ("IPAddress".to_owned(), ip.clone()))
                        .collect()
                };
            }
            let mine: Vec<&Arc<Pod>> = pods
                .iter()
                .filter(|p| p.labels().get(GATEWAY_HASH_LABEL) == Some(&hash))
                .filter(|p| p.labels().get(GATEWAY_UID_LABEL) == Some(&uid))
                .filter(|p| p.metadata.deletion_timestamp.is_none())
                .collect();
            obs.pods = mine.len();
            let ready: HashSet<String> = mine
                .iter()
                .filter(|p| pod_ready(p))
                .map(|p| p.name_any())
                .collect();
            obs.ready_pods = ready.len();
            if let Some(gp) = leading.pushers.get(&key) {
                let statuses = gp.pusher.pods();
                obs.bind_failures = bind_failures(&statuses);
                obs.ready_applied = statuses
                    .into_iter()
                    .filter(|s| ready.contains(&s.name) && s.current.is_some())
                    .map(|s| s.objects.into_iter().collect())
                    .collect();
                obs.snapshot_error = gp.error.clone();
            }
            world.dataplanes.insert(key, obs);
        }
        world
    }

    fn pod_endpoints(&self, key: &NsName, uid: &str) -> Vec<PodEndpoint> {
        let hash = provision::gateway_hash(key);
        self.watches
            .pods
            .state()
            .iter()
            .filter(|p| p.labels().get(GATEWAY_HASH_LABEL) == Some(&hash))
            .filter(|p| p.labels().get(GATEWAY_UID_LABEL).map(String::as_str) == Some(uid))
            .filter(|p| p.metadata.deletion_timestamp.is_none())
            .filter_map(|p| {
                let ip = p.status.as_ref()?.pod_ip.as_ref()?.parse().ok()?;
                Some(PodEndpoint {
                    name: p.name_any(),
                    addr: SocketAddr::new(ip, provision::SNAPSHOT_PORT),
                })
            })
            .collect()
    }

    async fn reconcile(&mut self) {
        let Some(mut leading) = self.leading.take() else {
            return;
        };
        let bundle = self.bundle_version().await;
        let mut world = self.world(&leading, bundle);
        let wanted = referenced_secrets(&world);
        self.secrets.refresh(&self.client, &wanted).await;
        world.secrets = self.secrets.views();
        let wanted = referenced_cas(&world);
        self.client_cas.refresh(&self.client, &wanted).await;
        world.ca_config_maps = self.client_cas.views();
        if let Err(e) = self.issuer() {
            for obs in world.dataplanes.values_mut() {
                obs.identity_error.get_or_insert_with(|| {
                    format!("the proxies' certificate cannot be issued: {e}")
                });
            }
        }
        let now = DateTime::<Utc>::from(std::time::SystemTime::now());
        let mut plans: Vec<(NsName, GatewayPlan)> = world
            .our_gateways()
            .into_iter()
            .map(|k| {
                let p = plan_gateway(&world, &k, now);
                (k, p)
            })
            .collect();
        let mut classes = BTreeMap::new();
        for c in world.our_classes() {
            if let Some(p) = plan_class(&world, &c) {
                classes.insert(c, p);
            }
        }
        for (name, patch) in &classes {
            let current = world
                .classes
                .get(name)
                .map(|c| c.status.clone())
                .unwrap_or(Value::Null);
            let rendered = patch.render(&current, now);
            if rendered != current {
                let api: Api<DynamicObject> = Api::all_with(
                    self.client.clone(),
                    &resource(GATEWAY_GROUP, "v1", "GatewayClass", "gatewayclasses"),
                );
                write_status(&api, name, &current, rendered, "GatewayClass").await;
            }
        }
        let gw_ar = resource(GATEWAY_GROUP, "v1", "Gateway", "gateways");
        for (key, plan) in &plans {
            let Some(gw) = world.gateways.get(key) else {
                continue;
            };
            let rendered = plan.gateway_status.render(&gw.status, now);
            if rendered != gw.status {
                let api: Api<DynamicObject> =
                    Api::namespaced_with(self.client.clone(), &key.namespace, &gw_ar);
                write_status(&api, &key.name, &gw.status, rendered, "Gateway").await;
            }
        }
        let mut desired: BTreeMap<RouteKey, Vec<RouteParentStatusPatch>> = BTreeMap::new();
        for (_, plan) in &plans {
            for (rk, parents) in &plan.route_status {
                desired
                    .entry(rk.clone())
                    .or_default()
                    .extend(parents.iter().cloned());
            }
        }
        for r in &world.routes {
            let rk = RouteKey {
                kind: r.kind,
                name: r.meta.key.clone(),
            };
            let ours = desired.get(&rk).map(Vec::as_slice).unwrap_or(&[]);
            let has_ours = r
                .status
                .get("parents")
                .and_then(Value::as_array)
                .is_some_and(|ps| {
                    ps.iter().any(|p| {
                        p.get("controllerName").and_then(Value::as_str) == Some(CONTROLLER_NAME)
                    })
                });
            if ours.is_empty() && !has_ours {
                continue;
            }
            let rendered = render_route_status(&r.status, CONTROLLER_NAME, ours, now);
            if rendered != r.status {
                let api: Api<DynamicObject> = Api::namespaced_with(
                    self.client.clone(),
                    &r.meta.key.namespace,
                    &route_resource(r.kind),
                );
                write_status(&api, &r.meta.key.name, &r.status, rendered, "route").await;
            }
        }
        self.policy_statuses(&world, &plans, now).await;
        self.provision(&mut leading, &plans).await;
        self.snapshots(&mut leading, &mut plans).await;
        self.events(&mut leading, &plans).await;
        self.metrics
            .set_overrides(&override_series(plans.iter().map(|(k, p)| (k, p))));
        self.metrics.set_leading(true, plans.len());
        self.leading = Some(leading);
    }

    async fn policy_statuses(
        &self,
        world: &GwWorld,
        plans: &[(NsName, GatewayPlan)],
        now: DateTime<Utc>,
    ) {
        let mut current: HashMap<(PolicyKind, NsName), &Value> = HashMap::new();
        for p in &world.policies {
            current.insert((PolicyKind::Broker, p.meta.key.clone()), &p.status);
        }
        for p in &world.listener_policies {
            current.insert((PolicyKind::Listener, p.meta.key.clone()), &p.status);
        }
        for o in &world.overrides {
            current.insert((PolicyKind::Override, o.meta.key.clone()), &o.status);
        }
        for (kind, key, patch) in plan_policy_statuses(world, plans.iter().map(|(_, p)| p), now) {
            let Some(status) = current.get(&(kind, key.clone())) else {
                continue;
            };
            let rendered = patch.render(status, now);
            if rendered != **status {
                let api: Api<DynamicObject> = Api::namespaced_with(
                    self.client.clone(),
                    &key.namespace,
                    &policy_resource(kind),
                );
                write_status(&api, &key.name, status, rendered, kind.kind_name()).await;
            }
        }
    }

    /// Whether an object that is not in the caches exists under `name` and belongs to another
    /// Gateway (objects without the managed-by label are not watched).
    async fn foreign_object(&self, kind: &str, obj: &Value, gateway: &NsName) -> Option<String> {
        let ns = &self.cfg.namespace;
        let name = obj["metadata"]["name"].as_str().unwrap_or_default();
        let api_version = obj["apiVersion"].as_str().unwrap_or_default();
        let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
        let ar = ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind));
        let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), ns, &ar);
        match api.get_metadata_opt(name).await {
            Ok(Some(m)) => foreign_owner([(kind, m.annotations())], name, ns, gateway),
            Ok(None) => None,
            Err(e) => {
                tracing::debug!(kind, name, error = %e, "cannot check a data-plane object");
                None
            }
        }
    }

    /// The uid of a provisioned object in the caches.
    fn cached_uid(&self, kind: &str, name: &str) -> Option<String> {
        let ns = &self.cfg.namespace;
        let w = &self.watches;
        let uid = |m: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta| {
            m.uid.clone().unwrap_or_default()
        };
        match kind {
            "Deployment" => w
                .deployments
                .state()
                .iter()
                .find(|o| o.name_any() == name)
                .map(|o| uid(&o.metadata)),
            "Service" => w
                .services
                .state()
                .iter()
                .find(|o| o.name_any() == name && o.namespace().as_deref() == Some(ns))
                .map(|o| uid(&o.metadata)),
            "NetworkPolicy" => w
                .network_policies
                .state()
                .iter()
                .find(|o| o.name_any() == name)
                .map(|o| uid(&o.metadata)),
            "PodDisruptionBudget" => w
                .pdbs
                .state()
                .iter()
                .find(|o| o.name_any() == name)
                .map(|o| uid(&o.metadata)),
            _ => None,
        }
    }

    /// Makes sure the Gateway's proxy certificate Secret exists, names the Gateway's uid, is
    /// signed by the current CA, is owned by the Deployment and is outside its renewal window;
    /// issues and writes a new one otherwise. Reads only the Secret's metadata.
    async fn ensure_identity(
        &mut self,
        leading: &mut Leading,
        key: &NsName,
        object_name: &str,
        gw_uid: &str,
        deployment_uid: &str,
    ) -> Result<(), String> {
        let ca = self.issuer()?;
        let files = self.cfg.dataplane.issuer.clone();
        let server_name = identity::server_name(gw_uid, &self.cfg.dataplane.proxy_san)
            .ok_or_else(|| format!("the Gateway uid {gw_uid:?} cannot be used in a DNS name"))?;
        let now = DateTime::<Utc>::from(std::time::SystemTime::now());
        let renew = i64::from(files.renew_before_days) * 86_400;
        let want = |r: &IdentityRecord| {
            r.uid == gw_uid
                && r.deployment_uid == deployment_uid
                && r.ca == ca.digest()
                && r.not_after - renew > now.timestamp()
        };
        if leading.identities.get(key).is_some_and(want) {
            return Ok(());
        }
        let ns = self.cfg.namespace.clone();
        let api: Api<Secret> = Api::namespaced(self.client.clone(), &ns);
        let name = identity::secret_name(object_name);
        if !leading.identities.contains_key(key)
            && let Ok(Some(existing)) = api.get_metadata_opt(&name).await
            && identity::secret_current(
                &existing.metadata,
                key,
                gw_uid,
                deployment_uid,
                ca.digest(),
                now,
                files.renew_before_days,
            )
        {
            let not_after = existing
                .annotations()
                .get(identity::NOT_AFTER_ANNOTATION)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            leading.identities.insert(
                key.clone(),
                IdentityRecord {
                    uid: gw_uid.to_owned(),
                    deployment_uid: deployment_uid.to_owned(),
                    ca: ca.digest().to_owned(),
                    not_after,
                },
            );
            return Ok(());
        }
        let cert = ca.issue(object_name, &server_name, now, files.validity_days)?;
        let secret =
            identity::secret_object(&ns, object_name, key, gw_uid, deployment_uid, &ca, &cert);
        api.patch(
            &name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&secret.0),
        )
        .await
        .map_err(|e| format!("writing Secret {ns}/{name}: {e}"))?;
        tracing::info!(gateway = %key, secret = %name, not_after = cert.not_after, "issued the proxy certificate");
        leading.identities.insert(
            key.clone(),
            IdentityRecord {
                uid: gw_uid.to_owned(),
                deployment_uid: deployment_uid.to_owned(),
                ca: ca.digest().to_owned(),
                not_after: cert.not_after,
            },
        );
        Ok(())
    }

    async fn provision(&mut self, leading: &mut Leading, plans: &[(NsName, GatewayPlan)]) {
        let ns = self.cfg.namespace.clone();
        let ns = &ns;
        let mut wanted: HashSet<(String, String)> = HashSet::new();
        let live: HashSet<&NsName> = plans.iter().map(|(k, _)| k).collect();
        leading.conflicts.retain(|k, _| live.contains(k));
        leading.identities.retain(|k, _| live.contains(k));
        leading.identity_errors.retain(|k, _| live.contains(k));
        let due: Vec<(NsName, String, String)> = leading
            .conflicts
            .iter()
            .filter(|(_, c)| c.checked.elapsed() >= CONFLICT_RECHECK)
            .map(|(k, c)| (k.clone(), c.kind.clone(), c.api_version.clone()))
            .collect();
        for (key, kind, api_version) in due {
            let probe = json!({"apiVersion": api_version, "metadata": {"name": provision::object_name(&key)}});
            match self.foreign_object(&kind, &probe, &key).await {
                Some(message) => {
                    if let Some(c) = leading.conflicts.get_mut(&key) {
                        c.message = message;
                        c.checked = Instant::now();
                    }
                }
                None => {
                    leading.conflicts.remove(&key);
                }
            }
        }
        for (key, plan) in plans {
            let Some(p) = &plan.provision else { continue };
            let mut present: Vec<Option<String>> = Vec::new();
            let mut conflict = None;
            for obj in p.objects() {
                let kind = obj["kind"].as_str().unwrap_or_default();
                let uid = self.cached_uid(kind, &p.name);
                if uid.is_none()
                    && conflict.is_none()
                    && let Some(message) = self.foreign_object(kind, obj, key).await
                {
                    conflict = Some(Conflict {
                        kind: kind.to_owned(),
                        api_version: obj["apiVersion"].as_str().unwrap_or_default().to_owned(),
                        message,
                        checked: Instant::now(),
                    });
                }
                present.push(uid);
            }
            let mut deployment_uid = None;
            for (obj, present) in p.objects().into_iter().zip(present) {
                let kind = obj["kind"].as_str().unwrap_or_default().to_owned();
                let okey = (kind.clone(), p.name.clone());
                wanted.insert(okey.clone());
                if conflict.is_some() {
                    continue;
                }
                let fresh = leading
                    .applied
                    .get(&okey)
                    .is_some_and(|(v, t)| v == obj && t.elapsed() < REAPPLY);
                let uid = if present.is_some() && fresh {
                    present
                } else {
                    match apply(&self.client, ns, obj).await {
                        Ok(uid) => {
                            leading.applied.insert(okey, (obj.clone(), Instant::now()));
                            Some(uid)
                        }
                        Err(e) => {
                            tracing::warn!(kind = %kind, name = %p.name, error = %e, "apply failed");
                            present
                        }
                    }
                };
                if kind == "Deployment" {
                    deployment_uid = uid.filter(|u| !u.is_empty());
                }
            }
            match conflict {
                Some(c) => {
                    tracing::warn!(gateway = %key, conflict = %c.message, "data-plane name in use");
                    leading.conflicts.insert(key.clone(), c);
                    continue;
                }
                None => {
                    leading.conflicts.remove(key);
                }
            }
            if let Some(dep) = deployment_uid {
                let gw_uid = p.deployment["metadata"]["annotations"]
                    [provision::GATEWAY_UID_ANNOTATION]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                match self
                    .ensure_identity(leading, key, &p.name, &gw_uid, &dep)
                    .await
                {
                    Ok(()) => {
                        leading.identity_errors.remove(key);
                    }
                    Err(e) => {
                        tracing::warn!(gateway = %key, error = %e, "cannot issue the proxy certificate");
                        leading.identity_errors.insert(
                            key.clone(),
                            format!("the proxies' certificate cannot be issued: {e}"),
                        );
                    }
                }
            }
        }
        let managed = |labels: &BTreeMap<String, String>| {
            labels
                .get("app.kubernetes.io/managed-by")
                .map(String::as_str)
                == Some(MANAGED_BY)
        };
        let mut stale: Vec<(&str, String)> = Vec::new();
        for d in self.watches.deployments.state() {
            if managed(d.labels()) && !wanted.contains(&("Deployment".into(), d.name_any())) {
                stale.push(("Deployment", d.name_any()));
            }
        }
        for s in self.watches.services.state() {
            if s.namespace().as_deref() == Some(ns.as_str())
                && managed(s.labels())
                && !wanted.contains(&("Service".into(), s.name_any()))
            {
                stale.push(("Service", s.name_any()));
            }
        }
        for n in self.watches.network_policies.state() {
            if managed(n.labels()) && !wanted.contains(&("NetworkPolicy".into(), n.name_any())) {
                stale.push(("NetworkPolicy", n.name_any()));
            }
        }
        for p in self.watches.pdbs.state() {
            if managed(p.labels())
                && !wanted.contains(&("PodDisruptionBudget".into(), p.name_any()))
            {
                stale.push(("PodDisruptionBudget", p.name_any()));
            }
        }
        for (kind, name) in stale {
            let r = match kind {
                "Deployment" => Api::<Deployment>::namespaced(self.client.clone(), ns)
                    .delete(&name, &DeleteParams::background())
                    .await
                    .map(|_| ()),
                "Service" => Api::<Service>::namespaced(self.client.clone(), ns)
                    .delete(&name, &DeleteParams::background())
                    .await
                    .map(|_| ()),
                "NetworkPolicy" => Api::<NetworkPolicy>::namespaced(self.client.clone(), ns)
                    .delete(&name, &DeleteParams::background())
                    .await
                    .map(|_| ()),
                _ => Api::<PodDisruptionBudget>::namespaced(self.client.clone(), ns)
                    .delete(&name, &DeleteParams::background())
                    .await
                    .map(|_| ()),
            };
            leading.applied.remove(&(kind.to_owned(), name.clone()));
            match r {
                Ok(()) => {
                    tracing::info!(kind, name = %name, "deleted a data-plane object of a gone Gateway")
                }
                Err(e) => tracing::debug!(kind, name = %name, error = %e, "delete failed"),
            }
        }
    }

    async fn snapshots(&mut self, leading: &mut Leading, plans: &mut [(NsName, GatewayPlan)]) {
        let live: HashSet<NsName> = plans
            .iter()
            .filter(|(_, p)| p.snapshot.is_some())
            .map(|(k, _)| k.clone())
            .collect();
        leading.pushers.retain(|k, _| live.contains(k));
        for (key, plan) in plans.iter() {
            let Some(input) = &plan.snapshot else {
                continue;
            };
            let uid = input.settings.gateway.uid.clone();
            if leading.pushers.get(key).is_some_and(|gp| gp.uid != uid) {
                leading.pushers.remove(key);
            }
            if !leading.pushers.contains_key(key) {
                let Some(server_name) = identity::server_name(&uid, &self.cfg.dataplane.proxy_san)
                else {
                    tracing::warn!(gateway = %key, "the Gateway uid cannot be used in a DNS name; no snapshot is pushed");
                    continue;
                };
                let tls = match ClientTls::new(
                    self.cfg.snapshot_tls.clone(),
                    server_name,
                    fastwaf_snapshot::tls::DEFAULT_RELOAD_INTERVAL,
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot push snapshots: snapshot client TLS");
                        continue;
                    }
                };
                let mut pc = PusherConfig::new(leading.epoch);
                pc.formats = vec![fastwaf_snapshot::manifest::GATEWAY_MANIFEST_FORMAT];
                leading.pushers.insert(
                    key.clone(),
                    GwPusher {
                        pusher: SnapshotPusher::new(pc, tls),
                        uid: uid.clone(),
                        sequence: 0,
                        published: None,
                        error: None,
                    },
                );
            }
            let epoch = leading.epoch;
            let endpoints = self.pod_endpoints(key, &uid);
            let Some(gp) = leading.pushers.get_mut(key) else {
                continue;
            };
            gp.pusher.set_pods(endpoints);
            let digests = input.object_digests();
            if gp.published.as_ref() == Some(&digests) {
                continue;
            }
            gp.sequence += 1;
            match publish(&gp.pusher, input, epoch, gp.sequence, &self.identity).await {
                Ok(()) => {
                    tracing::info!(gateway = %key, sequence = gp.sequence, objects = digests.len(), "published a gateway snapshot");
                    gp.published = Some(digests);
                    gp.error = None;
                }
                Err(e) => {
                    tracing::warn!(gateway = %key, error = %e, "cannot publish the gateway snapshot");
                    gp.error = Some(format!("the snapshot cannot be published: {e}"));
                }
            }
        }
    }

    async fn events(&mut self, leading: &mut Leading, plans: &[(NsName, GatewayPlan)]) {
        let mut current = HashSet::new();
        for (_, plan) in plans {
            for e in &plan.events {
                let key = (
                    e.kind.clone(),
                    e.object.to_string(),
                    e.reason.clone(),
                    e.note.clone(),
                );
                current.insert(key.clone());
                if leading.events.contains(&key) {
                    continue;
                }
                let api_version = if e.kind == "Gateway" {
                    format!("{GATEWAY_GROUP}/v1")
                } else {
                    "fastwaf.franshub.io/v1alpha1".to_owned()
                };
                let reference = ObjectReference {
                    api_version: Some(api_version),
                    kind: Some(e.kind.clone()),
                    namespace: Some(e.object.namespace.clone()),
                    name: Some(e.object.name.clone()),
                    ..ObjectReference::default()
                };
                let ev = Event {
                    type_: if e.warning {
                        EventType::Warning
                    } else {
                        EventType::Normal
                    },
                    reason: e.reason.chars().take(128).collect(),
                    note: Some(e.note.chars().take(1000).collect()),
                    action: "Reconcile".into(),
                    secondary: None,
                };
                if let Err(err) = self.recorder.publish(&ev, &reference).await {
                    tracing::debug!(error = %err, "event publish failed");
                }
            }
        }
        leading.events = current;
    }
}

/// Listener bind failures the pods reported: `Applied.errors` with code `bind` and object
/// `listener/<id>`. A pod reports them with `ok: true` (the snapshot is applied, the other
/// listeners serve), which the pusher keeps in `PodStatus.warnings` (contract amendment A1);
/// errors of a failed apply (`PodStatus.failure`) are read too.
fn bind_failures(
    statuses: &[fastwaf_snapshot::PodStatus],
) -> BTreeMap<fastwaf_gw_model::ListenerId, String> {
    let mut out = BTreeMap::new();
    for s in statuses {
        let failed = s.failure.iter().flat_map(|f| f.errors.iter());
        for e in s.warnings.iter().chain(failed) {
            if e.code != "bind" {
                continue;
            }
            if let Some(id) = e
                .object
                .strip_prefix("listener/")
                .and_then(|i| i.parse::<u32>().ok())
            {
                out.entry(fastwaf_gw_model::ListenerId(id))
                    .or_insert_with(|| format!("{}: {}", s.name, e.message));
            }
        }
    }
    out
}

async fn publish(
    pusher: &SnapshotPusher,
    input: &GatewaySnapshotInput,
    epoch: u64,
    sequence: u64,
    controller: &str,
) -> anyhow::Result<()> {
    let (manifest, objects) = input.seal(epoch, sequence, controller)?;
    fastwaf_gw_model::ir::validate(&manifest, &input.settings, &input.topology)?;
    pusher.publish(manifest, &objects).await?;
    Ok(())
}

/// A merge patch that turns `current` into `rendered` at the top level of `status`.
fn status_patch(current: &Value, rendered: Value) -> Value {
    let mut patch = rendered.as_object().cloned().unwrap_or_default();
    if let Some(cur) = current.as_object() {
        for k in cur.keys() {
            if !patch.contains_key(k) {
                patch.insert(k.clone(), Value::Null);
            }
        }
    }
    json!({ "status": Value::Object(patch) })
}

async fn write_status(
    api: &Api<DynamicObject>,
    name: &str,
    current: &Value,
    rendered: Value,
    what: &str,
) {
    let patch = status_patch(current, rendered);
    if let Err(e) = api
        .patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
    {
        tracing::debug!(object = what, name, error = %e, "status write failed");
    }
}

async fn apply(client: &Client, namespace: &str, obj: &Value) -> anyhow::Result<String> {
    let api_version = obj["apiVersion"].as_str().unwrap_or_default();
    let kind = obj["kind"].as_str().unwrap_or_default();
    let name = obj["metadata"]["name"].as_str().unwrap_or_default();
    let (group, version) = match api_version.split_once('/') {
        Some((g, v)) => (g, v),
        None => ("", api_version),
    };
    let ar = ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind));
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &ar);
    let applied = api
        .patch(
            name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(obj),
        )
        .await?;
    Ok(applied.uid().unwrap_or_default())
}

async fn serve_admin(
    addr: SocketAddr,
    ready: Arc<AtomicBool>,
    metrics: Arc<ControllerMetrics>,
    shutdown: CancellationToken,
) {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/metrics",
            get(move || {
                let metrics = Arc::clone(&metrics);
                async move {
                    (
                        [(
                            axum::http::header::CONTENT_TYPE,
                            "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        )],
                        metrics.render(),
                    )
                }
            }),
        )
        .route(
            "/readyz",
            get(move || {
                let ready = Arc::clone(&ready);
                async move {
                    if ready.load(Ordering::Relaxed) {
                        (StatusCode::OK, "ok")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "caches not synced")
                    }
                }
            }),
        );
    match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => {
            let _ = axum::serve(l, app)
                .with_graceful_shutdown(async move { shutdown.cancelled().await })
                .await;
        }
        Err(e) => tracing::error!(%addr, error = %e, "admin listener failed"),
    }
}

pub(crate) async fn run(
    cfg: GatewayControllerConfig,
    client: Client,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !cfg.gateway_namespaces.is_empty(),
        "at least one gateway namespace is required"
    );
    let problems = cfg.dataplane.limit_problems();
    anyhow::ensure!(
        problems.is_empty(),
        "invalid proxy limits: {}",
        problems.join("; ")
    );
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let ready = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(ControllerMetrics::default());
    tokio::spawn(serve_admin(
        cfg.admin,
        Arc::clone(&ready),
        Arc::clone(&metrics),
        shutdown.clone(),
    ));
    let notify = Arc::new(Notify::new());
    let n = || Arc::clone(&notify);
    let s = || shutdown.clone();
    let ns = cfg.namespace.clone();
    let grants = api_has(
        &client,
        &format!("{GATEWAY_GROUP}/v1beta1"),
        "referencegrants",
    )
    .await;
    let fastwaf_api = format!("{FASTWAF_GROUP}/v1alpha1");
    let policies = api_has(&client, &fastwaf_api, PolicyKind::Broker.plural()).await;
    let listener_policies = api_has(&client, &fastwaf_api, PolicyKind::Listener.plural()).await;
    let overrides = api_has(&client, &fastwaf_api, PolicyKind::Override.plural()).await;
    let policy_watch = |present: bool, kind: PolicyKind| {
        present.then(|| {
            spawn_dyn_watch(
                &client,
                &policy_resource(kind),
                Arc::clone(&notify),
                shutdown.clone(),
                kind.plural(),
            )
        })
    };
    let managed = format!("app.kubernetes.io/managed-by={MANAGED_BY}");
    let watches = Watches {
        classes: spawn_dyn_watch(
            &client,
            &resource(GATEWAY_GROUP, "v1", "GatewayClass", "gatewayclasses"),
            n(),
            s(),
            "gatewayclasses",
        ),
        gateways: spawn_dyn_watch(
            &client,
            &resource(GATEWAY_GROUP, "v1", "Gateway", "gateways"),
            n(),
            s(),
            "gateways",
        ),
        routes: [RouteKindIr::Tls, RouteKindIr::Tcp, RouteKindIr::Udp]
            .into_iter()
            .map(|k| {
                (
                    k,
                    spawn_dyn_watch(&client, &route_resource(k), n(), s(), "routes"),
                )
            })
            .collect(),
        grants: grants.then(|| {
            spawn_dyn_watch(
                &client,
                &resource(
                    GATEWAY_GROUP,
                    "v1beta1",
                    "ReferenceGrant",
                    "referencegrants",
                ),
                n(),
                s(),
                "referencegrants",
            )
        }),
        policies: policy_watch(policies, PolicyKind::Broker),
        listener_policies: policy_watch(listener_policies, PolicyKind::Listener),
        overrides: policy_watch(overrides, PolicyKind::Override),
        services: spawn_watch(
            Api::<Service>::all(client.clone()),
            watcher::Config::default(),
            n(),
            s(),
            "services",
        ),
        namespaces: spawn_watch(
            Api::<PartialObjectMeta<Namespace>>::all(client.clone()),
            watcher::Config::default(),
            n(),
            s(),
            "namespaces",
        ),
        endpoint_slices: spawn_watch(
            Api::<PartialObjectMeta<EndpointSlice>>::all(client.clone()),
            watcher::Config::default().labels(SERVICE_NAME_LABEL),
            n(),
            s(),
            "endpointslices",
        ),
        pods: spawn_watch(
            Api::<Pod>::namespaced(client.clone(), &ns),
            watcher::Config::default().labels(&format!("app.kubernetes.io/name={PROXY_NAME}")),
            n(),
            s(),
            "pods",
        ),
        deployments: spawn_watch(
            Api::<Deployment>::namespaced(client.clone(), &ns),
            watcher::Config::default().labels(&managed),
            n(),
            s(),
            "deployments",
        ),
        network_policies: spawn_watch(
            Api::<NetworkPolicy>::namespaced(client.clone(), &ns),
            watcher::Config::default().labels(&managed),
            n(),
            s(),
            "networkpolicies",
        ),
        pdbs: spawn_watch(
            Api::<PodDisruptionBudget>::namespaced(client.clone(), &ns),
            watcher::Config::default().labels(&managed),
            n(),
            s(),
            "pdbs",
        ),
    };
    tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        () = watches.ready() => {}
    }
    ready.store(true, Ordering::Relaxed);
    tracing::info!(
        referencegrants = grants,
        brokerpolicies = policies,
        listenerpolicies = listener_policies,
        listeneroverrides = overrides,
        "caches synced"
    );

    let pod_name = env("POD_NAME").unwrap_or_else(|| "fastwaf-gateway-controller".into());
    let identity = leader::identity_for(&pod_name);
    let (tx, mut leader_rx) = watch::channel(LeaderStatus::default());
    let leader_notify = Arc::clone(&notify);
    let on_change: Arc<dyn Fn(&LeaderStatus) + Send + Sync> = Arc::new(move |st: &LeaderStatus| {
        tracing::info!(leading = st.leading, epoch = st.epoch, "leadership changed");
        leader_notify.notify_one();
    });
    let election_stop = CancellationToken::new();
    let election = tokio::spawn(leader::run(
        Api::<Lease>::namespaced(client.clone(), &ns),
        LEASE.to_owned(),
        Some(EpochStore::new(
            Api::<ConfigMap>::namespaced(client.clone(), &ns),
            STATE_CONFIG_MAP,
        )),
        Elector::new(
            identity.clone(),
            ElectionTiming {
                lease_duration: Duration::from_secs(15),
                renew_deadline: Duration::from_secs(10),
                retry_period: Duration::from_secs(2),
            },
            SystemClock::default(),
        ),
        tx,
        election_stop.clone(),
        on_change,
    ));
    let recorder = Recorder::new(
        client.clone(),
        Reporter {
            controller: FIELD_MANAGER.into(),
            instance: Some(pod_name),
        },
    );
    let mut ctl = Ctl {
        client,
        cfg,
        watches,
        identity,
        issuer: (None, None),
        secrets: SecretCache::default(),
        client_cas: CaCache::default(),
        bundle: (None, None),
        leading: None,
        recorder,
        metrics: Arc::clone(&metrics),
    };
    loop {
        let st = leader_rx.borrow().clone();
        match (&ctl.leading, st.leading) {
            (Some(l), true) if l.epoch == st.epoch => {}
            (_, true) => {
                let mut salt_key = vec![0u8; 32];
                getrandom::fill(&mut salt_key)
                    .map_err(|e| anyhow::anyhow!("random salt key: {e}"))?;
                ctl.leading = Some(Leading::new(st.epoch, salt_key));
                tracing::info!(epoch = st.epoch, "became leader");
            }
            (Some(_), false) => {
                ctl.leading = None;
                metrics.set_overrides(&[]);
                metrics.set_leading(false, 0);
                tracing::info!("lost leadership; stopped writing and pushing");
            }
            (None, false) => {}
        }
        ctl.reconcile().await;
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = notify.notified() => tokio::time::sleep(Duration::from_millis(200)).await,
            changed = leader_rx.changed() => if changed.is_err() { break },
            () = tokio::time::sleep(TICK) => {}
        }
    }
    ctl.leading = None;
    election_stop.cancel();
    let _ = election.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_errors_are_read_from_pod_status() {
        let status = fastwaf_snapshot::PodStatus {
            name: "pod-a".into(),
            failure: Some(fastwaf_snapshot::pusher::ApplyFailure {
                manifest: None,
                errors: vec![
                    fastwaf_snapshot::proto::ApplyError {
                        object: "listener/66419".into(),
                        code: "bind".into(),
                        message: "address in use".into(),
                    },
                    fastwaf_snapshot::proto::ApplyError {
                        object: "manifest".into(),
                        code: "compile".into(),
                        message: "x".into(),
                    },
                ],
            }),
            ..Default::default()
        };
        let f = bind_failures(&[status]);
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[&fastwaf_gw_model::ListenerId(66419)],
            "pod-a: address in use"
        );
        let applied_with_warning = fastwaf_snapshot::PodStatus {
            name: "pod-b".into(),
            warnings: vec![fastwaf_snapshot::proto::ApplyError {
                object: "listener/65736".into(),
                code: "bind".into(),
                message: "permission denied".into(),
            }],
            ..Default::default()
        };
        let f = bind_failures(&[applied_with_warning]);
        assert_eq!(
            f[&fastwaf_gw_model::ListenerId(65736)],
            "pod-b: permission denied"
        );
    }

    #[test]
    fn removed_status_keys_become_null() {
        let p = status_patch(
            &json!({"addresses": [{"value": "x"}], "conditions": []}),
            json!({"conditions": [1]}),
        );
        assert_eq!(p, json!({"status": {"addresses": null, "conditions": [1]}}));
    }

    #[test]
    fn env_defaults_fill_the_template() {
        let cfg = with_env_defaults(GatewayControllerConfig {
            namespace: "fastwaf-system".into(),
            gateway_namespaces: vec!["app".into()],
            class_name: "fastwaf".into(),
            dataplane: crate::DataPlaneTemplate::default(),
            snapshot_tls: fastwaf_snapshot::TlsFiles::new("a", "b", "c"),
            admin: "127.0.0.1:0".parse().unwrap(),
        })
        .unwrap();
        assert_eq!(cfg.dataplane.replicas, 2);
        assert_eq!(cfg.dataplane.service_type, "LoadBalancer");
        assert!(cfg.dataplane.proxy_san.ends_with(".fastwaf-system.svc"));
        assert!(!cfg.dataplane.controller_pod_labels.is_empty());
    }

    fn tls_secret(name: &str, bytes: usize) -> Secret {
        let half = bytes / 2;
        Secret {
            metadata: kube::core::ObjectMeta {
                name: Some(name.into()),
                namespace: Some("app".into()),
                uid: Some(format!("uid-{name}")),
                resource_version: Some("1".into()),
                ..Default::default()
            },
            type_: Some("kubernetes.io/tls".into()),
            data: Some(BTreeMap::from([
                (
                    "tls.crt".to_owned(),
                    k8s_openapi::ByteString(vec![b'c'; half]),
                ),
                (
                    "tls.key".to_owned(),
                    k8s_openapi::ByteString(vec![b'k'; bytes - half]),
                ),
            ])),
            ..Default::default()
        }
    }

    #[test]
    fn certificate_data_held_is_bounded_with_many_large_secrets() {
        let mut cache = SecretCache::default();
        let at = Instant::now();
        let big = 1024 * 1024;
        for i in 0..200 {
            cache.store(
                NsName::new("app", format!("big-{i}")),
                Some(tls_secret(&format!("big-{i}"), big)),
                at,
            );
        }
        assert_eq!(cache.bytes(), 0, "Secrets above 64 KiB keep no data");
        let views = cache.views();
        assert_eq!(views.len(), 200);
        assert!(
            views
                .values()
                .all(|v| v.problem.as_deref().is_some_and(|p| p.contains("larger")))
        );
        let each = 60 * 1024;
        let n = SECRET_CACHE_BYTES / each + 100;
        for i in 0..n {
            cache.store(
                NsName::new("app", format!("s-{i}")),
                Some(tls_secret(&format!("s-{i}"), each)),
                at,
            );
        }
        assert!(cache.bytes() <= SECRET_CACHE_BYTES, "{}", cache.bytes());
        let over = cache
            .views()
            .values()
            .filter(|v| v.problem.as_deref().is_some_and(|p| p.contains("budget")))
            .count();
        assert!(over >= 100, "{over} Secrets refused over the budget");
        let wanted: BTreeSet<NsName> = (0..10)
            .map(|i| NsName::new("app", format!("s-{i}")))
            .collect();
        cache.retain(&wanted);
        assert_eq!(cache.views().len(), 10);
        assert_eq!(cache.bytes(), 10 * each);
        cache.failed(NsName::new("app", "s-1"), at);
        assert_eq!(
            cache.views().len(),
            10,
            "a failed read keeps what was read before"
        );
        let many: BTreeSet<NsName> = (0..200)
            .map(|i| NsName::new("new", format!("n-{i}")))
            .collect();
        assert_eq!(
            cache.due(&many).len(),
            200,
            "Secrets never read are all read in the first pass"
        );
        cache.store(NsName::new("app", "s-0"), None, at);
        assert_eq!(
            cache.views().len(),
            9,
            "a Secret that is gone drops its data"
        );
        let mut opaque = tls_secret("o", 100);
        opaque.type_ = Some("Opaque".into());
        let v = secret_view(&NsName::new("app", "o"), opaque, usize::MAX);
        assert!(v.cert_pem.is_empty() && v.key_pem.is_empty());
    }

    fn ca_config_map(name: &str, bytes: usize) -> ConfigMap {
        ConfigMap {
            metadata: kube::core::ObjectMeta {
                name: Some(name.into()),
                namespace: Some("app".into()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([
                ("ca.crt".to_owned(), "c".repeat(bytes)),
                ("other".to_owned(), "o".repeat(1000)),
            ])),
            ..Default::default()
        }
    }

    #[test]
    fn client_ca_data_held_is_bounded_and_survives_failed_reads() {
        let mut cache = CaCache::default();
        let at = Instant::now();
        let max = crate::certs::MAX_CA_BYTES;
        cache.store(
            NsName::new("app", "big"),
            Some(ca_config_map("big", max + 1)),
            at,
        );
        assert_eq!(cache.bytes(), 0);
        assert!(
            cache.views()[&NsName::new("app", "big")]
                .problem
                .as_deref()
                .is_some_and(|p| p.contains("larger"))
        );
        for i in 0..CA_CACHE_BYTES / max + 5 {
            let name = format!("ca-{i}");
            cache.store(
                NsName::new("app", name.as_str()),
                Some(ca_config_map(&name, max)),
                at,
            );
        }
        assert_eq!(cache.bytes(), CA_CACHE_BYTES);
        let refused = cache
            .views()
            .values()
            .filter(|v| v.problem.as_deref().is_some_and(|p| p.contains("budget")))
            .count();
        assert_eq!(refused, 5);
        let first = NsName::new("app", "ca-0");
        cache.failed(first.clone(), at);
        assert!(cache.views()[&first].ca_pem.is_some());
        cache.store(first.clone(), None, at);
        assert!(!cache.views().contains_key(&first));
        let mut empty = ca_config_map("empty", 1);
        empty.data = None;
        let v = ca_view(&NsName::new("app", "empty"), empty, usize::MAX);
        assert_eq!((v.ca_pem, v.problem), (None, None));
    }

    #[test]
    fn objects_of_another_gateway_are_never_adopted() {
        let gw = NsName::new("app", "a");
        let mine = BTreeMap::from([(provision::GATEWAY_ANNOTATION.to_owned(), "app/a".to_owned())]);
        let theirs = BTreeMap::from([(
            provision::GATEWAY_ANNOTATION.to_owned(),
            "other/b".to_owned(),
        )]);
        let none = BTreeMap::new();
        assert_eq!(
            foreign_owner([("Service", &mine)], "fwgw-x", "ns", &gw),
            None
        );
        let c = foreign_owner(
            [("Service", &mine), ("Deployment", &theirs)],
            "fwgw-x",
            "ns",
            &gw,
        )
        .unwrap();
        assert!(
            c.contains("Deployment ns/fwgw-x belongs to Gateway other/b"),
            "{c}"
        );
        assert!(
            foreign_owner([("NetworkPolicy", &none)], "fwgw-x", "ns", &gw)
                .unwrap()
                .contains("something other than a Gateway")
        );
    }
}
