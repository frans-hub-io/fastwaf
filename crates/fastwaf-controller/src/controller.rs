//! The controller runtime: watches (kube-runtime reflectors), leader election, the level-triggered
//! reconcile loop, glue apply, snapshot delivery, status and events (contract §0, §5, §6, §7).
//!
//! Every replica runs the reflectors (caches stay warm, ADR-30). Only the leader reconciles:
//! it rebuilds the whole desired state from the caches on every change (debounced) and at
//! least every `reconcile.resyncSeconds`, applies every glue object with server-side apply on
//! every pass (so edits made outside the controller are reverted), deletes orphaned
//! glue that carries this installation's `fastwaf.franshub.io/installation` label, pushes
//! snapshots and writes status. With `watchNamespaces` it lists and writes glue only in the
//! namespaces of [`crate::rbac::GlueScope`]. A status tick refreshes `Programmed`
//! while data-plane pods apply.
//!
//! Licensing (§8, ADR-22/23): the entitlement state comes from the `Entitlements` the binary
//! passes. When it freezes (`EntitlementState::freeze`) or grants features, the leader keeps
//! each policy's accepted Enterprise subset in ConfigMap `fastwaf-ee-accepted-<policy uid>`
//! ([`crate::freeze`]) and recovers frozen objects it cannot rebuild from data-plane pods
//! (§5.5); under Community nothing is stored. An edition with a real license evaluator registers
//! a [`LicenseStateStore`] in [`ControllerOptions::license_state`]: the controller then watches
//! the license Secret and persists the evaluator's state in ConfigMap `fastwaf-license-state`.
//! Every edition's leader also writes the non-secret entitlement summary to ConfigMap
//! `fastwaf-entitlements` ([`crate::summary`]) when it changes.
//!
//! Installation settings ([`crate::installation`]): every pass applies the
//! `FastWafInstallation` object over the Helm configuration. The last good policies, packs and
//! installation settings are stored ([`crate::last_good`]) before a snapshot is published, and
//! a new leader reads them before its first pass, so a restart never publishes less protection
//! than was served.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Debug;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use fastwaf_core::{Digest, GatewayKind, PolicyKey, RouteKind};
use fastwaf_glue::GlueGenerator;
use fastwaf_snapshot::{ClientTls, Manifest, PodEndpoint, PusherConfig, SnapshotPusher, TlsFiles};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, ObjectReference, Pod, Secret};
use kube::api::{Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams};
use kube::core::{DynamicObject, PartialObjectMeta};
use kube::runtime::WatchStreamExt;
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::runtime::reflector::{self, Store};
use kube::runtime::watcher::{self, watcher};
use kube::{Client, Resource, ResourceExt};
use serde::de::DeserializeOwned;
use serde_json::json;
use serde_json::value::RawValue;
use tokio::sync::{Notify, watch};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::analyze::{Analysis, analyze};
use crate::apispec::{self, FastWafApiSpec};
use crate::build::{BuiltinRules, FetchEnv, PolicyResolution, Resolver};
use crate::config::{ControllerConfig, Switch};
use crate::crd::{self, Condition, FastWafPolicy, FastWafPolicyStatus};
use crate::entitlements::{
    EntitlementState, Entitlements, LICENSE_STATE_CONFIG_MAP, LICENSE_STATE_KEY, LicenseStateStore,
    MAX_LICENSE_STATE_BYTES,
};
use crate::feed::{FEED_STATE_CONFIG_MAP, FeedReport};
use crate::freeze::{
    ACCEPTED_CONFIG_MAP_PREFIX, EnterpriseSubset, MAX_SUBSET_BYTES, RECOVERY_KEY, SUBSET_KEY,
};
use crate::gateway_waf::{GatewayPart, GatewayWaf};
use crate::installation::{
    self, FastWafInstallation, FastWafInstallationSpec, FastWafInstallationStatus, InForce,
};
use crate::last_good::LastGoodStore;
use crate::leader::{self, ElectionTiming, Elector, EpochStore, LeaderStatus, SystemClock};
use crate::metrics::{ControllerMetrics, GlueLabels, KindResultLabels, StateLabels};
use crate::model::{
    ClassView, GatewayView, NsName, PolicyView, RouteView, World, gateway_api_resource,
};
use crate::plan::{
    Issue, Plan, PlanInput, SnapshotContents, USER_POLICY_KINDS, UserPolicies, plan, plan_gateway,
};
use crate::plugin::{ControllerPlugins, ReferenceGrantIndex, SourceLimits};
use crate::ruleset::{self, FastWafRuleSet, PackStep, create_pack, replace_pack};
use crate::status::{
    AFFECTED, DeliveryState, StatusInput, policy_state, policy_status, status_changed,
};
use crate::summary::{ENTITLEMENTS_CONFIG_MAP, EntitlementSummary, SUMMARY_KEY};
use crate::unconverted::{MAX_NAMED, RawList, Stored};
use crate::waiting::{Conversion, Readiness, Told};

/// Field manager of every write.
pub const FIELD_MANAGER: &str = "fastwaf-controller";
/// Annotation carrying the hash of the applied glue content.
pub const GLUE_HASH_ANNOTATION: &str = "fastwaf.franshub.io/glue-hash";

/// Label carrying the policy uid on controller-owned state ConfigMaps.
pub const LABEL_POLICY_UID: &str = "fastwaf.franshub.io/policy-uid";
/// Label naming the kind of controller-owned state ConfigMap.
pub const LABEL_STATE: &str = "fastwaf.franshub.io/state";
/// [`LABEL_STATE`] value of accepted Enterprise subsets.
pub const STATE_ACCEPTED_SUBSET: &str = "accepted-subset";

/// A time source for license evaluation (tests shift the clock).
pub type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Options for embedding the controller (tests, custom binaries).
#[derive(Clone, Default)]
pub struct ControllerOptions {
    /// Built-in rule set (default: the embedded CRS v4.31.0).
    pub builtin_rules: Option<BuiltinRules>,
    /// Serve `/metrics`, `/healthz`, `/readyz` on `listen.admin` (default true via
    /// [`run_controller`]).
    pub serve_admin: bool,
    /// Called with the admin address once bound.
    pub on_admin: Option<Arc<dyn Fn(SocketAddr) + Send + Sync>>,
    /// Edition label of `fastwaf_build_info` (default `community`).
    pub edition: Option<&'static str>,
    /// Persisted state of a license evaluator (see [`LicenseStateStore`]). Setting it also
    /// makes the controller watch the license Secret (`license.secretName`), which needs
    /// `secrets get/list/watch` on that name in the controller namespace.
    pub license_state: Option<Arc<dyn LicenseStateStore>>,
    /// Time passed to `Entitlements::evaluate` (default: the system clock). With the system
    /// clock the controller never passes a time earlier than the latest API server timestamp
    /// it has seen on the license Secret or the license state ConfigMap; an explicit clock is
    /// passed as is.
    pub clock: Option<ClockFn>,
    /// Joins the gateway controller of this process: the policies of the Gateways FastWAF
    /// serves with its own proxy.
    pub gateway: Option<Arc<GatewayWaf>>,
}

/// Runs the controller until `shutdown` (contract §2.3 entry point). Uses the in-cluster
/// configuration or `KUBECONFIG`.
pub async fn run_controller(
    plugins: ControllerPlugins,
    entitlements: Arc<dyn Entitlements>,
    cfg: ControllerConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let client = Client::try_default().await?;
    let options = ControllerOptions {
        serve_admin: true,
        ..ControllerOptions::default()
    };
    run_controller_with(client, plugins, entitlements, cfg, shutdown, options).await
}

/// [`run_controller`] with options (an edition's license state store, its edition label),
/// using the in-cluster configuration or `KUBECONFIG`.
pub async fn run_controller_with_options(
    plugins: ControllerPlugins,
    entitlements: Arc<dyn Entitlements>,
    cfg: ControllerConfig,
    shutdown: CancellationToken,
    options: ControllerOptions,
) -> anyhow::Result<()> {
    let client = Client::try_default().await?;
    run_controller_with(client, plugins, entitlements, cfg, shutdown, options).await
}

fn version_of_object(m: &kube::core::ObjectMeta) -> (Option<String>, Option<i64>) {
    (m.uid.clone(), m.generation)
}

/// A group of reflector stores (one per watched namespace).
struct Stores<K: kube::runtime::reflector::Lookup + Clone + 'static>
where
    K::DynamicType: Eq + Hash + Clone,
{
    stores: Vec<Store<K>>,
}

impl<K> Stores<K>
where
    K: kube::runtime::reflector::Lookup + Clone + 'static,
    K::DynamicType: Eq + Hash + Clone,
{
    fn state(&self) -> Vec<Arc<K>> {
        self.stores.iter().flat_map(Store::state).collect()
    }

    async fn ready(&self) {
        for s in &self.stores {
            let _ = s.wait_until_ready().await;
        }
    }
}

/// How often the same unreadable objects are named again.
const REPEAT_WARNING: Duration = Duration::from_secs(600);

fn not_understood(e: &watcher::Error) -> bool {
    matches!(
        e,
        watcher::Error::InitialListFailed(kube::Error::SerdeError(_))
            | watcher::Error::WatchFailed(kube::Error::SerdeError(_))
            | watcher::Error::WatchStartFailed(kube::Error::SerdeError(_))
    )
}

/// The objects of a kind that do not fit its type, with the reason.
async fn objects_not_understood<K>(api: &Api<K>) -> Vec<String>
where
    K: Resource<DynamicType = ()> + Clone + DeserializeOwned + Debug,
{
    let request = kube::core::Request::new(api.resource_url()).list(&Default::default());
    let Ok(request) = request else {
        return Vec::new();
    };
    match api.clone().into_client().request::<RawList>(request).await {
        Ok(list) => misfits::<K>(&list.items),
        Err(e) => {
            tracing::debug!(error = %e, "listing unreadable objects failed");
            Vec::new()
        }
    }
}

fn misfits<K: DeserializeOwned>(items: &[Box<RawValue>]) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Named {
        metadata: kube::core::ObjectMeta,
    }
    items
        .iter()
        .filter_map(|o| {
            let e = serde_json::from_str::<K>(o.get()).err()?;
            let meta = serde_json::from_str::<Named>(o.get()).map(|n| n.metadata);
            let meta = meta.unwrap_or_default();
            let ns = meta.namespace.unwrap_or_default();
            let slash = if ns.is_empty() { "" } else { "/" };
            Some(format!("{ns}{slash}{}: {e}", meta.name.unwrap_or_default()))
        })
        .take(MAX_NAMED)
        .collect()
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
        let stream = reflector::reflector(writer, watcher(api.clone(), cfg)).default_backoff();
        let mut stream = std::pin::pin!(stream);
        let mut told: Option<(Instant, Vec<String>)> = None;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                ev = stream.next() => match ev {
                    Some(Ok(_)) => notify.notify_one(),
                    Some(Err(e)) => {
                        tracing::debug!(watch = what, error = %e, "watch error");
                        if !not_understood(&e) {
                            continue;
                        }
                        let objects = objects_not_understood(&api).await;
                        if !objects.is_empty()
                            && told.as_ref().is_none_or(|(at, before)| {
                                *before != objects || at.elapsed() >= REPEAT_WARNING
                            })
                        {
                            tracing::error!(
                                watch = what,
                                objects = objects.join("; "),
                                "objects in a format this version does not read stop every change of \
                                 the configuration; convert them with fastwaf migrate v1beta1"
                            );
                            told = Some((Instant::now(), objects));
                        }
                    }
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
    namespace: Option<&str>,
    cfg: watcher::Config,
    notify: Arc<Notify>,
    shutdown: CancellationToken,
    what: &'static str,
) -> Store<DynamicObject> {
    let api: Api<DynamicObject> = match namespace {
        Some(ns) => Api::namespaced_with(client.clone(), ns, ar),
        None => Api::all_with(client.clone(), ar),
    };
    let writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
    let store = writer.as_reader();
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

struct Watches {
    policies: Stores<FastWafPolicy>,
    classes: Store<DynamicObject>,
    gateways: Stores<DynamicObject>,
    http_routes: Stores<DynamicObject>,
    grpc_routes: Option<Stores<DynamicObject>>,
    grants: Option<Stores<DynamicObject>>,
    api_specs: Stores<FastWafApiSpec>,
    rule_sets: Stores<FastWafRuleSet>,
    installations: Store<FastWafInstallation>,
    namespaces: Stores<PartialObjectMeta<Namespace>>,
    pods: Store<Pod>,
    license: Option<Store<Secret>>,
}

impl Watches {
    async fn ready(&self) {
        self.policies.ready().await;
        let _ = self.classes.wait_until_ready().await;
        self.gateways.ready().await;
        self.http_routes.ready().await;
        if let Some(g) = &self.grpc_routes {
            g.ready().await;
        }
        if let Some(g) = &self.grants {
            g.ready().await;
        }
        self.api_specs.ready().await;
        self.rule_sets.ready().await;
        let _ = self.installations.wait_until_ready().await;
        self.namespaces.ready().await;
        let _ = self.pods.wait_until_ready().await;
        if let Some(l) = &self.license {
            let _ = l.wait_until_ready().await;
        }
    }

    fn world(&self) -> World {
        let mut policies: Vec<PolicyView> = self
            .policies
            .state()
            .iter()
            .filter_map(|p| PolicyView::from_object(p))
            .collect();
        policies.sort_by(|a, b| a.key.cmp(&b.key));
        let mut w = World {
            policies,
            ..World::default()
        };
        for c in self.classes.state() {
            if let Some(v) = ClassView::from_object(&c) {
                w.classes.insert(v.name.clone(), v);
            }
        }
        for g in self.gateways.state() {
            if let Some(v) = GatewayView::from_object(&g) {
                w.gateways.insert(v.key(), v);
            }
        }
        for (kind, stores) in [
            (RouteKind::HttpRoute, Some(&self.http_routes)),
            (RouteKind::GrpcRoute, self.grpc_routes.as_ref()),
        ] {
            for r in stores.into_iter().flat_map(Stores::state) {
                if let Some(v) = RouteView::from_object(kind, &r) {
                    w.routes.insert(v.key.clone(), v);
                }
            }
        }
        if let Some(g) = &self.grants {
            let objs = g.state();
            w.grants = ReferenceGrantIndex::from_objects(objs.iter().map(|o| o.as_ref()));
        }
        for n in self.namespaces.state() {
            if let Some(name) = &n.metadata.name {
                w.namespace_labels
                    .insert(name.clone(), n.metadata.labels.clone().unwrap_or_default());
            }
        }
        w
    }

    fn api_specs(&self) -> HashMap<NsName, Arc<FastWafApiSpec>> {
        by_name(self.api_specs.state())
    }

    fn rule_sets(&self) -> HashMap<NsName, Arc<FastWafRuleSet>> {
        by_name(self.rule_sets.state())
    }
}

/// Objects by namespace and name, without those being deleted.
fn by_name<K: Resource>(objects: Vec<Arc<K>>) -> HashMap<NsName, Arc<K>> {
    objects
        .into_iter()
        .filter(|o| o.meta().deletion_timestamp.is_none())
        .filter_map(|o| {
            let key = (o.meta().namespace.clone()?, o.meta().name.clone()?);
            Some((key, o))
        })
        .collect()
}

async fn api_group_has(client: &Client, api_version: &str, plural: &str) -> bool {
    match client.list_api_group_resources(api_version).await {
        Ok(list) => list.resources.iter().any(|r| r.name == plural),
        Err(_) => false,
    }
}

/// Shared state for the admin endpoints.
struct AdminState {
    metrics: Arc<ControllerMetrics>,
    readiness: Arc<Readiness>,
}

async fn serve_admin(
    addr: SocketAddr,
    state: Arc<AdminState>,
    shutdown: CancellationToken,
    on_bound: Option<Arc<dyn Fn(SocketAddr) + Send + Sync>>,
) -> anyhow::Result<()> {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    if let Some(f) = on_bound {
        f(listener.local_addr()?);
    }
    let m = Arc::clone(&state);
    let r = Arc::clone(&state);
    let app = Router::new()
        .route(
            "/metrics",
            get(move || {
                let m = Arc::clone(&m);
                async move {
                    (
                        [(
                            "content-type",
                            "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        )],
                        m.metrics.encode(),
                    )
                }
            }),
        )
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let r = Arc::clone(&r);
                async move {
                    match r.readiness.problem() {
                        None => (StatusCode::OK, "ready".to_owned()),
                        Some(why) => (StatusCode::SERVICE_UNAVAILABLE, why),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await;
    });
    Ok(())
}

struct LeaderRun {
    pusher: SnapshotPusher,
    epoch: u64,
    sequence: u64,
    published: Option<(Vec<Digest>, Digest, Digest)>,
    last_objects: HashSet<Digest>,
}

struct Last {
    analysis: Analysis,
    resolutions: BTreeMap<PolicyKey, PolicyResolution>,
    plan: Plan,
}

/// A stored accepted Enterprise subset (ConfigMap `fastwaf-ee-accepted-<uid>`).
#[derive(Clone)]
struct Accepted {
    subset: EnterpriseSubset,
    recovery: BTreeMap<Digest, Digest>,
    data: BTreeMap<String, String>,
}

struct Ctl {
    client: Client,
    /// The Helm configuration.
    base: ControllerConfig,
    /// The configuration in force: `base` with the `FastWafInstallation` applied.
    cfg: ControllerConfig,
    /// What the installation object changes for the data plane.
    in_force: InForce,
    /// The last accepted installation spec.
    installation: Option<FastWafInstallationSpec>,
    /// Uid and generation of the installation object that was applied last.
    installation_read: Option<(Option<String>, Option<i64>)>,
    /// Why the current installation object is not in force.
    installation_issue: Option<String>,
    last_good: LastGoodStore,
    /// The stored last good state was read during this leadership.
    state_loaded: bool,
    /// Statuses of rule sets and API specs by uid: generation and status.
    object_status: HashMap<String, (i64, serde_json::Value)>,
    /// Gateway kinds whose glue may exist: not turned off in the Helm values and with their
    /// CRDs installed.
    present: BTreeSet<GatewayKind>,
    plugins: ControllerPlugins,
    entitlements: Arc<dyn Entitlements>,
    resolver: Resolver,
    metrics: Arc<ControllerMetrics>,
    watches: Watches,
    leader: watch::Receiver<LeaderStatus>,
    run: Option<LeaderRun>,
    tls: Option<ClientTls>,
    recorder: Recorder,
    cluster_uid: Option<String>,
    license: (Option<Instant>, Option<Vec<u8>>),
    enabled: (Option<Instant>, BTreeSet<GatewayKind>),
    last: Option<Last>,
    written: HashMap<String, FastWafPolicyStatus>,
    events: HashMap<String, BTreeMap<String, String>>,
    /// Last Event message per fail-open user extension (`namespace/name`).
    extension_events: HashMap<String, String>,
    ready_pods: BTreeSet<String>,
    license_state: Option<Arc<dyn LicenseStateStore>>,
    license_state_stored: Option<Option<Vec<u8>>>,
    clock: Option<ClockFn>,
    gateway: Option<Arc<GatewayWaf>>,
    accepted: Option<HashMap<String, Accepted>>,
    lost: BTreeSet<PolicyKey>,
    entitlement: Option<EntitlementState>,
    license_time_floor: Option<DateTime<Utc>>,
    /// Entitlement summary known to be stored during this leadership, and when that was
    /// last confirmed (re-read once per resync interval, so a deleted or edited ConfigMap is
    /// restored).
    summary_written: Option<(EntitlementSummary, Instant)>,
    /// Client-address counts summed over the pods, and when they were summed (refreshed at most
    /// every [`CLIENT_IP_REFRESH`], so the counts in status warnings do not rewrite status on
    /// every tick).
    client_ip: Option<(Instant, crate::clientip::Totals)>,
    /// Problems of the rule feed that were logged.
    feed_problems: Vec<String>,
    /// Packs of the rule feed that were logged as left behind with rules that count.
    left_counting: BTreeSet<String>,
}

/// How often the client-address counts of the data-plane pods are summed again.
const CLIENT_IP_REFRESH: Duration = Duration::from_secs(30);

/// The latest API server timestamp on an object: `creationTimestamp` and the
/// `managedFields[].time` of its writes (set by the API server, not by the writer's clock).
fn server_time(
    meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
) -> Option<DateTime<Utc>> {
    let micros = |t: &k8s_openapi::jiff::Timestamp| {
        DateTime::<Utc>::from_timestamp_micros(t.as_microsecond())
    };
    meta.creation_timestamp
        .iter()
        .map(|t| &t.0)
        .chain(
            meta.managed_fields
                .iter()
                .flatten()
                .filter_map(|f| f.time.as_ref().map(|t| &t.0)),
        )
        .filter_map(micros)
        .max()
}

fn group_kind_label(api_version: &str) -> &'static str {
    let group = api_version.split('/').next().unwrap_or_default();
    match group {
        "gateway.envoyproxy.io" => "envoy-gateway",
        "gateway.kgateway.dev" => "kgateway",
        "networking.istio.io" => "istio",
        "traefik.io" => "traefik",
        _ => "gateway-api",
    }
}

/// Policies named at most in a Gateway's `FastWafPolicyAffected` message.
const MAX_AFFECTED_NAMED: usize = 20;

/// The `FastWafPolicyAffected` message: the policies by `namespace/name`, sorted, at most
/// [`MAX_AFFECTED_NAMED`] of them followed by the number of the others.
fn affected_message(policies: &[String]) -> String {
    let mut ps = policies.to_vec();
    ps.sort();
    ps.dedup();
    let rest = ps.len().saturating_sub(MAX_AFFECTED_NAMED);
    ps.truncate(MAX_AFFECTED_NAMED);
    let mut msg = format!("affected by FastWafPolicy {}", ps.join(", "));
    if rest > 0 {
        msg.push_str(&format!(" and {rest} more"));
    }
    msg
}

/// `(apiVersion, kind, namespace, name)` of a glue object.
type GlueKey = (String, String, String, String);

fn object_key(o: &DynamicObject) -> GlueKey {
    let t = o.types.clone().unwrap_or_default();
    (
        t.api_version,
        t.kind,
        o.metadata.namespace.clone().unwrap_or_default(),
        o.metadata.name.clone().unwrap_or_default(),
    )
}

fn glue_hash(o: &DynamicObject) -> String {
    let mut v = serde_json::to_value(o).unwrap_or_default();
    if let Some(meta) = v.get_mut("metadata").and_then(|m| m.as_object_mut()) {
        meta.remove("annotations");
    }
    let bytes = fastwaf_ir::canonical::value_to_canonical_vec(&v).unwrap_or_default();
    Digest::sha256(&bytes).to_hex()[..32].to_owned()
}

impl Ctl {
    fn leading(&self) -> bool {
        self.leader.borrow().leading
    }

    fn resources(&self) -> HashMap<(String, String), ApiResource> {
        let mut out = HashMap::new();
        for g in &self.plugins.glue {
            for r in g.required_crds() {
                out.insert(
                    (r.api_version(), r.kind.to_owned()),
                    ApiResource {
                        group: r.group.to_owned(),
                        version: r.version.to_owned(),
                        api_version: r.api_version(),
                        kind: r.kind.to_owned(),
                        plural: r.plural.to_owned(),
                    },
                );
            }
        }
        let rg = gateway_api_resource("ReferenceGrant");
        out.insert((rg.api_version.clone(), rg.kind.clone()), rg);
        out
    }

    /// Lists glue of one kind where this controller has rights: cluster-wide, or in each
    /// namespace of [`crate::rbac::GlueScope::namespaces_for`] (ReferenceGrants are read
    /// cluster-wide in both modes). A failed list yields nothing for its namespace, so nothing
    /// there is treated as orphaned.
    async fn list_glue(&self, ar: &ApiResource, lp: &ListParams) -> Vec<DynamicObject> {
        let scopes: Vec<Option<String>> = if ar.kind == "ReferenceGrant" {
            vec![None]
        } else {
            match self.cfg.glue_scope().namespaces_for(&ar.kind) {
                None => vec![None],
                Some(v) => v.into_iter().map(Some).collect(),
            }
        };
        let mut out = Vec::new();
        for ns in scopes {
            let api: Api<DynamicObject> = match &ns {
                Some(ns) => Api::namespaced_with(self.client.clone(), ns, ar),
                None => Api::all_with(self.client.clone(), ar),
            };
            match api.list(lp).await {
                Ok(list) => out.extend(list.items),
                Err(e) => {
                    tracing::debug!(kind = %ar.kind, namespace = ?ns, error = %e, "listing glue failed")
                }
            }
        }
        out
    }

    async fn enabled_kinds(&mut self) -> BTreeSet<GatewayKind> {
        if let (Some(at), set) = &self.enabled
            && at.elapsed() < Duration::from_secs(self.cfg.reconcile.resync_seconds.max(1))
        {
            return set.clone();
        }
        let mut set = BTreeSet::new();
        self.present.clear();
        for g in self.plugins.glue.clone() {
            let kind = g.gateway_kind();
            let switch = |cfg: &ControllerConfig| match kind {
                GatewayKind::EnvoyGateway => cfg.gateways.envoy_gateway,
                GatewayKind::Kgateway => cfg.gateways.kgateway,
                GatewayKind::Istio => cfg.gateways.istio,
                GatewayKind::Traefik => cfg.gateways.traefik,
                _ => Switch::Auto,
            };
            if switch(&self.base) == Switch::Off {
                continue;
            }
            let mut crds = true;
            for r in g.required_crds() {
                if !api_group_has(&self.client, &r.api_version(), r.plural).await {
                    crds = false;
                    break;
                }
            }
            if crds {
                self.present.insert(kind);
            }
            match switch(&self.cfg) {
                Switch::Off => {}
                Switch::Auto if !crds => {}
                Switch::On | Switch::Auto => {
                    set.insert(kind);
                }
            }
        }
        self.enabled = (Some(Instant::now()), set.clone());
        set
    }

    async fn entitlement_state(&mut self) -> EntitlementState {
        if self.cluster_uid.is_none() {
            let api: Api<Namespace> = Api::all(self.client.clone());
            match api.get_opt("kube-system").await {
                Ok(ns) => {
                    self.cluster_uid = ns.and_then(|n| n.metadata.uid);
                }
                Err(e) => {
                    tracing::warn!(error = %short_error(&e), "reading the cluster UID failed; retrying on the next pass");
                }
            }
        }
        if !self.entitlements.reads_license() {
            self.license = (Some(Instant::now()), None);
        } else if let Some(store) = &self.watches.license {
            let secret = store
                .state()
                .iter()
                .find(|s| s.metadata.name.as_deref() == Some(self.cfg.license.secret_name.as_str()))
                .cloned();
            if let Some(t) = secret.as_ref().and_then(|s| server_time(&s.metadata)) {
                self.raise_license_time_floor(t);
            }
            let bytes = secret
                .as_ref()
                .and_then(|s| s.data.as_ref())
                .and_then(|d| d.get(&self.cfg.license.key).map(|b| b.0.clone()));
            self.license = (Some(Instant::now()), bytes);
        } else {
            let stale = self.license.0.is_none_or(|t| {
                t.elapsed() > Duration::from_secs(self.cfg.reconcile.resync_seconds.max(1))
            });
            if stale {
                let api: Api<Secret> =
                    Api::namespaced(self.client.clone(), &self.cfg.pod.namespace);
                let secret = api
                    .get_opt(&self.cfg.license.secret_name)
                    .await
                    .ok()
                    .flatten();
                if let Some(t) = secret.as_ref().and_then(|s| server_time(&s.metadata)) {
                    self.raise_license_time_floor(t);
                }
                let bytes = secret
                    .and_then(|s| s.data)
                    .and_then(|d| d.get(&self.cfg.license.key).map(|b| b.0.clone()));
                self.license = (Some(Instant::now()), bytes);
            }
        }
        if self.license_state.is_some() && self.license_state_stored.is_none() {
            self.restore_license_state().await;
        }
        let clock = self.clock.as_ref().map_or_else(crate::now, |c| c());
        let now = match self.license_time_floor {
            Some(floor) if floor > clock && self.clock.is_none() => floor,
            _ => clock,
        };
        let cluster_uid = self.cluster_uid.clone().unwrap_or_default();
        let state = self
            .entitlements
            .evaluate(self.license.1.as_deref(), &cluster_uid, now);
        self.persist_license_state().await;
        let details =
            self.entitlements
                .license_details(self.license.1.as_deref(), &cluster_uid, now);
        self.write_entitlement_summary(EntitlementSummary::from_state(&state, &details))
            .await;
        self.metrics.license_state.clear();
        self.metrics
            .license_state
            .get_or_create(&StateLabels {
                state: state.status.as_str(),
            })
            .set(1);
        if let Some(e) = state.expires_at {
            self.metrics.license_expiry.set(e.timestamp() as f64);
        }
        self.entitlement = Some(state.clone());
        state
    }

    /// Licensing never evaluates at a time earlier than an API server timestamp seen on the
    /// license Secret or the license state ConfigMap.
    fn raise_license_time_floor(&mut self, t: DateTime<Utc>) {
        if self.license_time_floor.is_none_or(|f| t > f) {
            self.license_time_floor = Some(t);
        }
    }

    fn state_api(&self) -> Api<ConfigMap> {
        Api::namespaced(self.client.clone(), &self.cfg.pod.namespace)
    }

    /// Reads `fastwaf-license-state` and hands it to the license state store; returns the
    /// stored bytes and the ConfigMap (`None` when the read failed).
    async fn read_license_state(&mut self) -> Option<(Option<Vec<u8>>, Option<ConfigMap>)> {
        match self.state_api().get_opt(LICENSE_STATE_CONFIG_MAP).await {
            Ok(cm) => {
                if let Some(t) = cm.as_ref().and_then(|c| server_time(&c.metadata)) {
                    self.raise_license_time_floor(t);
                }
                let bytes = cm
                    .as_ref()
                    .and_then(|c| c.data.as_ref())
                    .and_then(|d| d.get(LICENSE_STATE_KEY))
                    .map(|v| v.as_bytes().to_vec())
                    .filter(|b| b.len() <= MAX_LICENSE_STATE_BYTES);
                Some((bytes, cm))
            }
            Err(e) => {
                tracing::warn!(error = %short_error(&e), "reading the persisted license state failed");
                None
            }
        }
    }

    async fn restore_license_state(&mut self) {
        let Some(store) = self.license_state.clone() else {
            return;
        };
        if let Some((bytes, _)) = self.read_license_state().await {
            store.restore(bytes.as_deref());
            self.license_state_stored = Some(bytes);
        }
    }

    /// Writes the license state when it changed (leader only; `resourceVersion`
    /// precondition; one retry after merging a concurrent write).
    async fn persist_license_state(&mut self) {
        let Some(store) = self.license_state.clone() else {
            return;
        };
        if !self.leading() {
            return;
        }
        let Some(stored) = self.license_state_stored.clone() else {
            return;
        };
        let mut want = store.persist();
        if want.len() > MAX_LICENSE_STATE_BYTES {
            tracing::warn!(
                bytes = want.len(),
                "persisted license state too large; not stored"
            );
            return;
        }
        if stored.as_deref() == Some(want.as_slice()) {
            return;
        }
        for _ in 0..2 {
            let Some((current, cm)) = self.read_license_state().await else {
                return;
            };
            if current != stored {
                store.restore(current.as_deref());
                want = store.persist();
            }
            let text = String::from_utf8_lossy(&want).into_owned();
            let api = self.state_api();
            let result = match cm {
                Some(mut cm) => {
                    cm.data
                        .get_or_insert_with(BTreeMap::new)
                        .insert(LICENSE_STATE_KEY.to_owned(), text);
                    api.replace(LICENSE_STATE_CONFIG_MAP, &Default::default(), &cm)
                        .await
                }
                None => {
                    let cm: ConfigMap = match serde_json::from_value(json!({
                        "metadata": {"name": LICENSE_STATE_CONFIG_MAP,
                                     "labels": {"app.kubernetes.io/managed-by": "fastwaf"}},
                        "data": {LICENSE_STATE_KEY: text},
                    })) {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    api.create(&Default::default(), &cm).await
                }
            };
            match result {
                Ok(written) => {
                    if let Some(t) = server_time(&written.metadata) {
                        self.raise_license_time_floor(t);
                    }
                    self.license_state_stored = Some(Some(want));
                    return;
                }
                Err(kube::Error::Api(e)) if e.code == 409 => continue,
                Err(e) => {
                    tracing::warn!(error = %short_error(&e), "storing the persisted license state failed");
                    return;
                }
            }
        }
    }

    /// Writes the entitlement summary when its content differs from what is stored (leader
    /// only; `resourceVersion` precondition, one retry on a conflict). `updatedAt` changes only
    /// with the content. The stored copy is re-read at most once per resync interval.
    async fn write_entitlement_summary(&mut self, summary: EntitlementSummary) {
        if !self.leading() {
            return;
        }
        let recheck = Duration::from_secs(self.cfg.reconcile.resync_seconds.max(1));
        if self
            .summary_written
            .as_ref()
            .is_some_and(|(w, at)| w.same_content(&summary) && at.elapsed() < recheck)
        {
            return;
        }
        let api = self.state_api();
        for _ in 0..2 {
            let current = match api.get_opt(ENTITLEMENTS_CONFIG_MAP).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %short_error(&e), "reading the entitlement summary failed");
                    return;
                }
            };
            if let Some(stored) = current
                .as_ref()
                .and_then(|c| EntitlementSummary::from_data(c.data.as_ref()))
                && stored.same_content(&summary)
            {
                self.summary_written = Some((stored, Instant::now()));
                return;
            }
            let text = summary.stamped(crate::now()).to_json();
            let result = match current {
                Some(mut cm) => {
                    cm.data
                        .get_or_insert_with(BTreeMap::new)
                        .insert(SUMMARY_KEY.to_owned(), text);
                    api.replace(ENTITLEMENTS_CONFIG_MAP, &Default::default(), &cm)
                        .await
                }
                None => {
                    let cm: ConfigMap = match serde_json::from_value(json!({
                        "metadata": {"name": ENTITLEMENTS_CONFIG_MAP,
                                     "labels": {"app.kubernetes.io/managed-by": "fastwaf"}},
                        "data": {SUMMARY_KEY: text},
                    })) {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    api.create(&Default::default(), &cm).await
                }
            };
            match result {
                Ok(_) => {
                    tracing::info!(
                        edition = %summary.edition,
                        state = %summary.state,
                        "entitlement summary written"
                    );
                    self.summary_written = Some((summary, Instant::now()));
                    return;
                }
                Err(kube::Error::Api(e)) if e.code == 409 => continue,
                Err(e) => {
                    tracing::warn!(error = %short_error(&e), "writing the entitlement summary failed");
                    return;
                }
            }
        }
    }

    /// Loads the accepted Enterprise subsets of this namespace once per leadership. Without them
    /// settings that apply now would be dropped, so a failed read ends the pass.
    async fn load_accepted(&mut self) -> anyhow::Result<()> {
        if self.accepted.is_some() {
            return Ok(());
        }
        let lp = ListParams::default().labels(&format!("{LABEL_STATE}={STATE_ACCEPTED_SUBSET}"));
        let list = self.state_api().list(&lp).await.map_err(|e| {
            anyhow::anyhow!("listing accepted Enterprise subsets: {}", short_error(&e))
        })?;
        let mut out = HashMap::new();
        for cm in list {
            let Some(uid) = cm.labels().get(LABEL_POLICY_UID).cloned() else {
                continue;
            };
            let data = cm.data.clone().unwrap_or_default();
            let subset = data
                .get(SUBSET_KEY)
                .and_then(|s| EnterpriseSubset::from_stored(s.as_bytes()));
            let Some(subset) = subset else {
                tracing::warn!(configmap = ?cm.metadata.name, "unreadable accepted Enterprise subset ignored");
                continue;
            };
            let recovery = data
                .get(RECOVERY_KEY)
                .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
                .and_then(|v| v.get("apiModels").cloned())
                .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v).ok())
                .map(|m| {
                    m.into_iter()
                        .filter_map(|(k, v)| Some((k.parse().ok()?, v.parse().ok()?)))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                uid,
                Accepted {
                    subset,
                    recovery,
                    data,
                },
            );
        }
        self.accepted = Some(out);
        Ok(())
    }

    /// Writes (or deletes) the accepted Enterprise subset of every policy whose current
    /// generation resolved, and deletes the subsets of deleted policies (§8.3).
    async fn store_accepted(
        &mut self,
        world: &World,
        resolutions: &BTreeMap<PolicyKey, PolicyResolution>,
        warnings: &mut BTreeMap<PolicyKey, Vec<String>>,
    ) {
        let Some(mut accepted) = self.accepted.take() else {
            return;
        };
        let api = self.state_api();
        let ns = self.cfg.pod.namespace.clone();
        for p in &world.policies {
            if !self.leading() {
                break;
            }
            let Some(r) = resolutions.get(&p.key) else {
                continue;
            };
            let (crate::build::Resolution::Ok(rp), Some(subset)) = (&r.current, &r.store) else {
                continue;
            };
            let name = format!("{ACCEPTED_CONFIG_MAP_PREFIX}{}", p.uid);
            if subset.is_empty() {
                if accepted.remove(&p.uid).is_some() {
                    match api.delete(&name, &DeleteParams::default()).await {
                        Ok(_) | Err(kube::Error::Api(_)) => {}
                        Err(e) => tracing::debug!(error = %e, "deleting an accepted subset failed"),
                    }
                }
                continue;
            }
            let lists: Vec<Vec<crate::crd::OpenApiSourceSpec>> =
                [&rp.spec.defaults, &rp.spec.overrides]
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.openapi.as_ref().and_then(|o| o.sources.clone()))
                    .filter(|l| {
                        l.iter().any(|x| {
                            x.url.is_some()
                                || x.git.is_some()
                                || x.oci.is_some()
                                || x.refresh_interval.is_some()
                                || x.signature.is_some()
                        })
                    })
                    .collect();
            let recovery = self.resolver.api_models_for(&lists);
            let recovery_json = json!({"apiModels": recovery
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v.to_string())))
                .collect::<serde_json::Map<String, serde_json::Value>>()});
            let mut data = BTreeMap::new();
            data.insert(
                SUBSET_KEY.to_owned(),
                String::from_utf8_lossy(&subset.to_stored()).into_owned(),
            );
            data.insert(
                RECOVERY_KEY.to_owned(),
                String::from_utf8_lossy(
                    &fastwaf_ir::canonical::value_to_canonical_vec(&recovery_json)
                        .unwrap_or_default(),
                )
                .into_owned(),
            );
            let size: usize = data.iter().map(|(k, v)| k.len() + v.len()).sum();
            if size > MAX_SUBSET_BYTES {
                warnings.entry(p.key.clone()).or_default().push(format!(
                    "the Enterprise subset is {size} bytes, over the 64 KiB limit; it is not stored and would not survive a license freeze"
                ));
                continue;
            }
            if accepted.get(&p.uid).is_some_and(|a| a.data == data) {
                continue;
            }
            let mut meta = json!({
                "name": name,
                "namespace": ns,
                "labels": {
                    fastwaf_glue::names::LABEL_MANAGED_BY: fastwaf_glue::names::MANAGED_BY,
                    LABEL_STATE: STATE_ACCEPTED_SUBSET,
                    LABEL_POLICY_UID: p.uid,
                },
                "annotations": {
                    "fastwaf.franshub.io/policy": format!("{}/{}", p.key.namespace, p.key.name),
                    "fastwaf.franshub.io/subset-digest": subset.digest().to_string(),
                },
            });
            if p.key.namespace == ns {
                meta["ownerReferences"] = json!([{
                    "apiVersion": crd::API_VERSION, "kind": crd::KIND,
                    "name": p.key.name, "uid": p.uid,
                }]);
            }
            let body =
                json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": data});
            let Ok(cm) = serde_json::from_value::<ConfigMap>(body) else {
                continue;
            };
            let result = if accepted.contains_key(&p.uid) {
                match api.replace(&name, &Default::default(), &cm).await {
                    Err(kube::Error::Api(e)) if e.code == 404 => {
                        api.create(&Default::default(), &cm).await
                    }
                    other => other,
                }
            } else {
                api.create(&Default::default(), &cm).await
            };
            match result {
                Ok(_) => {
                    accepted.insert(
                        p.uid.clone(),
                        Accepted {
                            subset: subset.clone(),
                            recovery,
                            data,
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(policy = %format!("{}/{}", p.key.namespace, p.key.name), error = %short_error(&e), "storing the accepted Enterprise subset failed")
                }
            }
        }
        let live: HashSet<&String> = world.policies.iter().map(|p| &p.uid).collect();
        let orphans: Vec<String> = accepted
            .keys()
            .filter(|u| !live.contains(u))
            .cloned()
            .collect();
        for uid in orphans {
            if !self.leading() {
                break;
            }
            let name = format!("{ACCEPTED_CONFIG_MAP_PREFIX}{uid}");
            match api.delete(&name, &DeleteParams::default()).await {
                Ok(_) => {
                    accepted.remove(&uid);
                    tracing::info!(configmap = %name, "deleted the accepted Enterprise subset of a deleted policy");
                }
                Err(kube::Error::Api(e)) if e.code == 404 => {
                    accepted.remove(&uid);
                }
                Err(e) => {
                    tracing::debug!(error = %e, "deleting an orphaned accepted subset failed")
                }
            }
        }
        self.accepted = Some(accepted);
    }

    /// §5.5: fetches API models from data-plane pods that report them in `cached`.
    async fn recover(&mut self, digests: Vec<Digest>) -> HashMap<Digest, Arc<[u8]>> {
        let pods = self.pods();
        let Some(run) = self.run.as_ref() else {
            return HashMap::new();
        };
        run.pusher.set_pods(pods.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = run.pusher.pods();
            let settled = status
                .iter()
                .all(|p| p.info.is_some() || (!p.connected && p.connects > 0));
            if (settled && !status.is_empty()) || Instant::now() >= deadline || pods.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let found = run.pusher.fetch(&digests).await;
        tracing::info!(
            wanted = digests.len(),
            recovered = found.len(),
            "recovering frozen Enterprise objects from data-plane pods"
        );
        found
    }

    async fn user_policies(&self, enabled: &BTreeSet<GatewayKind>) -> UserPolicies {
        let mut out = UserPolicies::default();
        let lp = ListParams::default().labels("app.kubernetes.io/managed-by!=fastwaf");
        let res = self.resources();
        for (kind, av, k, ptr, listener) in USER_POLICY_KINDS {
            if !enabled.contains(&kind) {
                continue;
            }
            let Some(ar) = res.get(&(av.to_owned(), k.to_owned())) else {
                continue;
            };
            let items = self.list_glue(ar, &lp).await;
            out.scan(items, ptr, listener);
        }
        if enabled.contains(&GatewayKind::Kgateway) {
            let installation = self.cfg.installation_id();
            let lp =
                ListParams::default().labels(&crate::failopen::not_own_selector(&installation));
            let av = fastwaf_glue::kgateway::API_VERSION.to_owned();
            if let Some(ar) = res.get(&(av.clone(), "GatewayExtension".to_owned())) {
                let items = self.list_glue(ar, &lp).await;
                out.kgateway.scan_extensions(items, &installation);
            }
            if let Some(ar) = res.get(&(av, "TrafficPolicy".to_owned())) {
                let items = self.list_glue(ar, &lp).await;
                out.kgateway.scan_traffic_policies(items, &installation);
            }
        }
        out
    }

    /// Reports user kgateway extensions that send traffic to the data plane fail-open: the
    /// gauge, a log line and a Warning Event on the extension when its report changes.
    async fn report_fail_open(&mut self, plan: &Plan) {
        use fastwaf_glue::kgateway::ExtensionFilter;
        for filter in ExtensionFilter::ALL {
            let n = plan
                .fail_open_extensions
                .iter()
                .filter(|f| f.extension.filter == filter)
                .count();
            self.metrics
                .fail_open_extensions
                .get_or_create(&crate::metrics::FailOpenLabels {
                    gateway: GatewayKind::Kgateway.as_str(),
                    filter: filter.label(),
                })
                .set(i64::try_from(n).unwrap_or(i64::MAX));
        }
        let mut current: HashMap<String, String> = HashMap::new();
        for f in &plan.fail_open_extensions {
            let e = &f.extension;
            let id = format!("{}/{}", e.namespace, e.name);
            let message = f.message();
            current.insert(id.clone(), message.clone());
            if self.extension_events.get(&id) == Some(&message) {
                continue;
            }
            tracing::warn!(extension = %id, filter = e.filter.field(), "{message}");
            let reference = ObjectReference {
                api_version: Some(fastwaf_glue::kgateway::API_VERSION.into()),
                kind: Some("GatewayExtension".into()),
                name: Some(e.name.clone()),
                namespace: Some(e.namespace.clone()),
                uid: (!e.uid.is_empty()).then(|| e.uid.clone()),
                ..ObjectReference::default()
            };
            let ev = Event {
                type_: EventType::Warning,
                reason: crate::failopen::REASON.into(),
                note: Some(message.chars().take(1000).collect()),
                action: "Check".into(),
                secondary: None,
            };
            if let Err(err) = self.recorder.publish(&ev, &reference).await {
                tracing::debug!(error = %err, "event publish failed");
            }
        }
        self.extension_events = current;
    }

    async fn reconcile(&mut self) -> anyhow::Result<()> {
        let started = Instant::now();
        if !self.state_loaded {
            let set =
                self.last_good.load().await.map_err(|e| {
                    anyhow::anyhow!("reading the last good state: {}", short_error(&e))
                })?;
            self.installation = set.installation.clone();
            self.resolver.restore(set);
            self.state_loaded = true;
        }
        self.apply_installation();
        let world = self.watches.world();
        let enabled = self.enabled_kinds().await;
        let ent = self.entitlement_state().await;
        let analysis = analyze(&world);
        let api_specs = self.watches.api_specs();
        let mut rule_sets = self.watches.rule_sets();
        self.install_packs(&mut rule_sets).await;
        self.report_left_counting(&rule_sets);
        self.report_feed().await;
        let env = FetchEnv {
            client: Some(self.client.clone()),
            grants: Arc::new(world.grants.clone()),
            api_specs: Arc::new(api_specs),
            rule_sets: Arc::new(rule_sets),
        };
        let live: HashSet<String> = world.policies.iter().map(|p| p.uid.clone()).collect();
        let licensed = ent.freeze || !ent.granted.is_empty();
        if licensed {
            self.load_accepted().await?;
        }
        let stored: HashMap<String, EnterpriseSubset> = if licensed {
            self.accepted
                .iter()
                .flatten()
                .map(|(u, a)| (u.clone(), a.subset.clone()))
                .collect()
        } else {
            HashMap::new()
        };
        let recovery: HashMap<Digest, Digest> = if licensed {
            self.accepted
                .iter()
                .flatten()
                .flat_map(|(_, a)| a.recovery.iter().map(|(k, v)| (*k, *v)))
                .collect()
        } else {
            HashMap::new()
        };
        self.resolver.set_recovery(recovery);
        let now = crate::now();
        let mut resolutions = self
            .resolve_all(&world, &ent, &stored, &env, &live, now)
            .instrument(phase_span("fastwaf.reconcile.resolve"))
            .await;
        let wanted: Vec<Digest> = self.resolver.wanted().keys().copied().collect();
        if !wanted.is_empty() && self.leading() {
            let found = self.recover(wanted).await;
            if !found.is_empty() {
                self.resolver.add_recovered(found);
                resolutions = self
                    .resolve_all(&world, &ent, &stored, &env, &live, now)
                    .await;
            }
        }
        let lost: BTreeSet<PolicyKey> = resolutions
            .iter()
            .filter(|(_, r)| r.state_lost)
            .map(|(k, _)| k.clone())
            .collect();
        if lost != self.lost {
            for k in lost.difference(&self.lost) {
                tracing::warn!(policy = %format!("{}/{}", k.namespace, k.name), "frozen Enterprise state lost: not rebuildable and no data-plane pod holds it");
            }
            self.lost = lost.clone();
        }
        let user = self.user_policies(&enabled).await;
        let glue: Vec<Arc<dyn GlueGenerator>> = self.plugins.glue.clone();
        let own = match &self.gateway {
            Some(_) => world.own_gateways(),
            None => BTreeSet::new(),
        };
        let others = analysis.without(&own);
        let input = PlanInput {
            world: &world,
            analysis: &others,
            resolutions: &resolutions,
            glue: &glue,
            enabled: &enabled,
            data_plane: self.cfg.data_plane_endpoint(),
            traefik: self.cfg.traefik.route_attachment,
            unmapped: self.cfg.unmapped.action,
            user: &user,
            env: &env,
            now,
            max_tenant_body_bytes: self.cfg.max_tenant_body_bytes,
        };
        let compile_started = Instant::now();
        let mut plan = plan(&input, &mut self.resolver)
            .instrument(phase_span("fastwaf.reconcile.compile"))
            .await;
        if let Some(gateway) = self.gateway.clone() {
            plan.set_ancestors(&world, &analysis);
            for request in gateway.requests(&world) {
                let key = request.gateway.clone();
                if !own.contains(&key) {
                    continue;
                }
                let Some(covers) = request.known(&world) else {
                    continue;
                };
                let routes = covers.iter().map(|r| (r.key.clone(), r.listeners.clone()));
                let of_gateway = analysis.for_gateway(&key, routes);
                let input = PlanInput {
                    analysis: &of_gateway,
                    ..input.clone()
                };
                let made = plan_gateway(&input, &mut self.resolver).await;
                if lost.is_empty() && self.leading() {
                    let part = made
                        .snapshot_contents(
                            self.resolver.objects(),
                            self.cfg.unmapped.action,
                            self.in_force.runtime.clone(),
                        )
                        .map(|contents| GatewayPart {
                            uid: request.uid,
                            contents,
                            covers,
                        });
                    gateway.answer(&key, part.map_err(|e| e.to_string()));
                }
                plan.absorb(&key, made);
            }
        }
        self.metrics
            .compile_duration
            .get_or_create(&crate::metrics::KindLabels { kind: "POLICY" })
            .observe(compile_started.elapsed().as_secs_f64());
        if !self.leading() {
            return Ok(());
        }
        self.apply_glue(&mut plan)
            .instrument(phase_span("fastwaf.reconcile.glue"))
            .await;
        if !self.leading() {
            return Ok(());
        }
        self.report_fail_open(&plan).await;
        self.store_last_good().await;
        let mut published = Ok(());
        if lost.is_empty() {
            published = self
                .publish(&plan)
                .instrument(phase_span("fastwaf.reconcile.publish"))
                .await;
        } else {
            tracing::warn!(
                policies = lost.len(),
                "publishing held: data-plane pods keep the last snapshot until the frozen Enterprise state is available again"
            );
        }
        if licensed && published.is_ok() {
            self.store_accepted(&world, &resolutions, &mut plan.warnings)
                .await;
        }
        self.last = Some(Last {
            analysis,
            resolutions,
            plan,
        });
        self.write_statuses(&world)
            .instrument(phase_span("fastwaf.reconcile.status"))
            .await;
        self.target_conditions(&world).await;
        self.write_object_statuses(&env).await;
        self.write_installation_status().await;
        // The statuses come first: they may name the policy that is in the way.
        published?;
        self.metrics
            .reconcile_duration
            .get_or_create(&KindResultLabels {
                kind: "full",
                result: "ok",
            })
            .observe(started.elapsed().as_secs_f64());
        Ok(())
    }

    /// Applies the `FastWafInstallation` over the Helm configuration. An object that does not
    /// validate leaves the last accepted settings in force.
    fn apply_installation(&mut self) {
        let object = self.watches.installations.state().into_iter().find(|o| {
            o.metadata.name.as_deref() == Some(installation::NAME)
                && o.metadata.deletion_timestamp.is_none()
        });
        self.installation_read = object.as_ref().map(|o| version_of_object(&o.metadata));
        let mut issue = None;
        let in_force = match &object {
            None => {
                self.installation = None;
                InForce::helm(&self.base)
            }
            Some(o) => match installation::apply(&self.base, &o.spec) {
                Ok(f) => {
                    self.installation = Some(o.spec.clone());
                    f
                }
                Err(message) => {
                    let kept = self
                        .installation
                        .as_ref()
                        .and_then(|s| installation::apply(&self.base, s).ok());
                    if kept.is_none() {
                        self.installation = None;
                    }
                    issue = Some(message);
                    kept.unwrap_or_else(|| InForce::helm(&self.base))
                }
            },
        };
        if issue != self.installation_issue {
            if let Some(m) = &issue {
                tracing::warn!(problem = %m, "FastWafInstallation refused; the last good settings stay in force");
            }
            self.installation_issue = issue;
        }
        if in_force != self.in_force {
            tracing::info!("installation settings changed");
            self.enabled.0 = None;
            self.cfg = in_force.config.clone();
            self.in_force = in_force;
        }
    }

    /// Stores the last good state before a snapshot built from it is published. A failure is
    /// reported and does not hold the snapshot.
    async fn store_last_good(&mut self) {
        let mut set = self.resolver.last_good_set();
        set.installation.clone_from(&self.installation);
        if let Err(e) = self.last_good.save(&set).await {
            tracing::warn!(error = %short_error(&e), "storing the last good state failed; a restart now would start from an older one");
        }
    }

    /// Keeps the built-in CVE rule packs as `FastWafRuleSet` objects of the controller
    /// namespace; [`ruleset::pack_steps`] says which. `rule_sets` gets the written objects, so
    /// the pass uses them before the watch reports them. An object that changed since it was read
    /// is left for the next pass.
    async fn install_packs(&mut self, rule_sets: &mut HashMap<NsName, Arc<FastWafRuleSet>>) {
        if !self.leading() {
            return;
        }
        let ns = self.cfg.pod.namespace.clone();
        let have: BTreeMap<&str, &FastWafRuleSet> = rule_sets
            .iter()
            .filter(|((n, _), _)| *n == ns)
            .map(|((_, name), o)| (name.as_str(), &**o))
            .collect();
        for step in ruleset::pack_steps(&self.cfg.cve_packs, &have) {
            let (name, done) = match step {
                PackStep::Create(o) => (
                    o.name_any(),
                    create_pack(&self.client, &ns, &o).await.map(Some),
                ),
                PackStep::Replace(o) => {
                    let name = o.name_any();
                    let Some(old) = rule_sets.get(&(ns.clone(), name.clone())).cloned() else {
                        continue;
                    };
                    let done = replace_pack(&self.client, &ns, &old, &o).await;
                    (name, done.map(Some))
                }
                PackStep::Delete(name) => {
                    let api: Api<FastWafRuleSet> = Api::namespaced(self.client.clone(), &ns);
                    let done = api.delete(&name, &DeleteParams::default()).await;
                    (name, done.map(|_| None))
                }
            };
            match done {
                Ok(Some(written)) => {
                    tracing::info!(rule_set = %name, version = ?written.spec.version, "built-in CVE rule pack installed");
                    rule_sets.insert((ns.clone(), name), Arc::new(written));
                }
                Ok(None) => {
                    tracing::info!(rule_set = %name, "deleted a CVE rule pack that is no longer installed");
                    rule_sets.remove(&(ns.clone(), name));
                }
                Err(kube::Error::Api(e)) if [404, 409].contains(&e.code) => {
                    tracing::debug!(rule_set = %name, "a CVE rule pack changed meanwhile; the next pass looks again");
                }
                Err(e) => {
                    tracing::warn!(rule_set = %name, error = %short_error(&e), "writing a built-in CVE rule pack failed")
                }
            }
        }
    }

    /// Logs once which packs of the rule feed nobody updates any more while some of their rules
    /// still count.
    fn report_left_counting(&mut self, rule_sets: &HashMap<NsName, Arc<FastWafRuleSet>>) {
        if !self.leading() {
            return;
        }
        let have: BTreeMap<&str, &FastWafRuleSet> = rule_sets
            .iter()
            .filter(|((n, _), _)| *n == self.cfg.pod.namespace)
            .map(|((_, name), o)| (name.as_str(), &**o))
            .collect();
        let left = ruleset::left_counting(&self.cfg.cve_packs.feed, &have);
        for name in left.difference(&self.left_counting) {
            tracing::warn!(rule_set = %name, "the rule feed does not update this rule set any more, and some of its rules still count; they do not block until you remove their stage or delete the rule set");
        }
        self.left_counting = left;
    }

    /// Reports what the client of the rule feed saved after its last check, as metrics and, when
    /// its problems change, in the log.
    async fn report_feed(&mut self) {
        if !self.leading() || !self.cfg.cve_packs.feed.enabled {
            return;
        }
        let cm = match self.state_api().get_opt(FEED_STATE_CONFIG_MAP).await {
            Ok(Some(cm)) => cm,
            Ok(None) => return,
            Err(e) => {
                tracing::debug!(error = %short_error(&e), "reading the state of the rule feed failed");
                return;
            }
        };
        let report = FeedReport::of(&cm);
        self.metrics.feed_last_success.set(report.last_success());
        self.metrics
            .feed_problems
            .set(i64::try_from(report.problems.len()).unwrap_or(i64::MAX));
        if self.feed_problems != report.problems {
            for p in &report.problems {
                tracing::warn!(problem = %p, "the rule feed has a problem; the installed rules stay in force");
            }
            if report.problems.is_empty() {
                tracing::info!("the rule feed works again");
            }
            self.feed_problems = report.problems;
        }
    }

    /// Writes the status of every `FastWafApiSpec` and `FastWafRuleSet` whose generation has
    /// not been checked yet, or whose stored status differs.
    async fn write_object_statuses(&mut self, env: &FetchEnv) {
        let mut live = HashSet::new();
        for ((ns, name), o) in env.api_specs.iter() {
            let (uid, generation) = identity(&o.metadata);
            live.insert(uid.clone());
            let known = self
                .object_status
                .get(&uid)
                .filter(|(g, _)| *g == generation);
            let status = match known {
                Some((_, s)) => s.clone(),
                None => {
                    let old = o.status.as_ref().map(|s| s.conditions.as_slice());
                    let r = self.resolver.check_api_spec(o);
                    to_json(&apispec::status(r, generation, old.unwrap_or_default()))
                }
            };
            if to_json(&o.status) != status || known.is_none() {
                let api: Api<FastWafApiSpec> = Api::namespaced(self.client.clone(), ns);
                if !self
                    .patch_object_status(&api, apispec::KIND, name, to_json(&o.status), &status)
                    .await
                {
                    continue;
                }
            }
            self.object_status.insert(uid, (generation, status));
        }
        for ((ns, name), o) in env.rule_sets.iter() {
            let (uid, generation) = identity(&o.metadata);
            live.insert(uid.clone());
            let known = self
                .object_status
                .get(&uid)
                .filter(|(g, _)| *g == generation);
            let status = match known {
                Some((_, s)) => s.clone(),
                None => {
                    let old = o.status.as_ref().map(|s| s.conditions.as_slice());
                    let r = self.resolver.check_rule_set(o).await;
                    to_json(&ruleset::status(
                        r,
                        o.spec.r#type,
                        generation,
                        old.unwrap_or_default(),
                    ))
                }
            };
            if to_json(&o.status) != status || known.is_none() {
                let api: Api<FastWafRuleSet> = Api::namespaced(self.client.clone(), ns);
                if !self
                    .patch_object_status(&api, ruleset::KIND, name, to_json(&o.status), &status)
                    .await
                {
                    continue;
                }
            }
            self.object_status.insert(uid, (generation, status));
        }
        self.object_status.retain(|uid, _| live.contains(uid));
    }

    /// Applies a status that differs from `stored`; false when it could not be written.
    async fn patch_object_status<K>(
        &self,
        api: &Api<K>,
        kind: &str,
        name: &str,
        stored: serde_json::Value,
        status: &serde_json::Value,
    ) -> bool
    where
        K: Clone + DeserializeOwned + Debug,
    {
        if stored == *status {
            return true;
        }
        if !self.leading() {
            return false;
        }
        let body = json!({"apiVersion": crd::API_VERSION, "kind": kind, "status": status});
        let pp = PatchParams::apply(FIELD_MANAGER).force();
        match api.patch_status(name, &pp, &Patch::Apply(&body)).await {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(kind, name, error = %short_error(&e), "status update failed");
                false
            }
        }
    }

    async fn write_installation_status(&mut self) {
        let Some(o) = self
            .watches
            .installations
            .state()
            .into_iter()
            .find(|o| o.metadata.name.as_deref() == Some(installation::NAME))
        else {
            return;
        };
        // The object changed during this pass; the next one applies it and reports on it.
        if self.installation_read.as_ref() != Some(&version_of_object(&o.metadata)) {
            return;
        }
        let generation = o.metadata.generation.unwrap_or_default();
        let old = o.status.clone().unwrap_or_default();
        let (ok, reason, message) = match &self.installation_issue {
            None => (true, "Accepted", "the settings are in force".to_owned()),
            Some(m) => (
                false,
                "Invalid",
                format!("{m}; the last good settings stay in force"),
            ),
        };
        let summary = self.summary_written.as_ref().map(|(s, _)| s.clone());
        let status = FastWafInstallationStatus {
            conditions: vec![accepted(ok, reason, &message, generation, &old.conditions)],
            observed_generation: Some(generation),
            settings: installation::effective_settings(
                &self.base,
                &self.in_force,
                self.installation.as_ref(),
            ),
            edition: summary
                .as_ref()
                .map_or(old.edition, |s| Some(s.edition.clone())),
            license: summary
                .as_ref()
                .map_or(old.license, installation::license_status),
        };
        let api: Api<FastWafInstallation> = Api::all(self.client.clone());
        self.patch_object_status(
            &api,
            installation::KIND,
            installation::NAME,
            to_json(&o.status),
            &to_json(&status),
        )
        .await;
    }

    async fn resolve_all(
        &mut self,
        world: &World,
        ent: &EntitlementState,
        stored: &HashMap<String, EnterpriseSubset>,
        env: &FetchEnv,
        live: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> BTreeMap<PolicyKey, PolicyResolution> {
        self.resolver.begin(live);
        self.resolver
            .refresh_installed_packs(&self.cfg.cve_packs, &self.cfg.pod.namespace, env)
            .await;
        let mut resolutions = Box::pin(self.resolve_each(world, ent, stored, env, now)).await;
        if self.resolver.fetches_started() {
            let wait = self.resolver.fetch_wait();
            Box::pin(self.resolver.wait_for_fetches(wait)).await;
            resolutions = Box::pin(self.resolve_each(world, ent, stored, env, now)).await;
        }
        for r in resolutions.values() {
            let result = match &r.current {
                crate::build::Resolution::Ok(_) => "ok",
                crate::build::Resolution::RefsFailed { .. } => "error",
                crate::build::Resolution::Invalid { .. } => "invalid",
            };
            self.metrics
                .source_fetch
                .get_or_create(&KindResultLabels {
                    kind: "policy",
                    result,
                })
                .inc();
        }
        self.record_fetches();
        resolutions
    }

    /// Resolves every policy once (remote documents from the cache; due fetches start in the
    /// background).
    async fn resolve_each(
        &mut self,
        world: &World,
        ent: &EntitlementState,
        stored: &HashMap<String, EnterpriseSubset>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> BTreeMap<PolicyKey, PolicyResolution> {
        let mut resolutions = BTreeMap::new();
        for p in &world.policies {
            let r = self
                .resolver
                .resolve_policy(p, ent, stored.get(&p.uid), env, now)
                .await;
            resolutions.insert(p.key.clone(), r);
        }
        resolutions
    }

    /// Moves the resolver's per-kind fetch outcomes and durations into the metrics.
    fn record_fetches(&mut self) {
        let (counts, seconds) = self.resolver.take_fetch_counts();
        for ((kind, result), n) in counts {
            self.metrics
                .source_fetch
                .get_or_create(&KindResultLabels { kind, result })
                .inc_by(n);
        }
        for (kind, s) in seconds {
            self.metrics
                .source_fetch_duration
                .get_or_create(&crate::metrics::KindLabels { kind })
                .observe(s);
        }
    }

    async fn apply_glue(&mut self, plan: &mut Plan) {
        let res = self.resources();
        let mut kinds: Vec<ApiResource> = Vec::new();
        for g in &self.plugins.glue {
            let kind = g.gateway_kind();
            if !self.enabled.1.contains(&kind) && !self.present.contains(&kind) {
                continue;
            }
            for r in g.required_crds() {
                if let Some(ar) = res.get(&(r.api_version(), r.kind.to_owned())) {
                    kinds.push(ar.clone());
                }
            }
        }
        if let Some(rg) = res.get(&(
            gateway_api_resource("ReferenceGrant").api_version,
            "ReferenceGrant".to_owned(),
        )) {
            kinds.push(rg.clone());
        }
        let installation = self.cfg.installation_id();
        let mut existing: HashMap<GlueKey, (Option<String>, Option<String>)> = HashMap::new();
        let lp = ListParams::default().labels(&format!(
            "{}={},{}={}",
            fastwaf_glue::names::LABEL_MANAGED_BY,
            fastwaf_glue::names::MANAGED_BY,
            fastwaf_glue::names::LABEL_INSTALLATION,
            installation
        ));
        for ar in &kinds {
            for mut o in self.list_glue(ar, &lp).await {
                o.types = Some(kube::core::TypeMeta {
                    api_version: ar.api_version.clone(),
                    kind: ar.kind.clone(),
                });
                let hash = o.annotations().get(GLUE_HASH_ANNOTATION).cloned();
                let version = o.metadata.resource_version.clone();
                existing.insert(object_key(&o), (hash, version));
            }
        }
        let uid_to_policy: HashMap<String, PolicyKey> = self
            .watches
            .world()
            .policies
            .iter()
            .map(|p| (fastwaf_glue::truncate_name(&p.uid), p.key.clone()))
            .collect();
        let mut desired: HashSet<(String, String, String, String)> = HashSet::new();
        let mut counts: BTreeMap<(String, String), i64> = BTreeMap::new();
        let objects = std::mem::take(&mut plan.glue_objects);
        for mut o in objects {
            o.metadata.labels.get_or_insert_with(BTreeMap::new).insert(
                fastwaf_glue::names::LABEL_INSTALLATION.to_owned(),
                installation.clone(),
            );
            let key = object_key(&o);
            desired.insert(key.clone());
            *counts
                .entry((group_kind_label(&key.0).to_owned(), key.1.clone()))
                .or_default() += 1;
            let hash = glue_hash(&o);
            let unchanged_version = existing
                .get(&key)
                .filter(|(h, _)| h.as_deref() == Some(hash.as_str()))
                .and_then(|(_, v)| v.clone());
            o.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(GLUE_HASH_ANNOTATION.to_owned(), hash);
            let Some(ar) = res.get(&(key.0.clone(), key.1.clone())) else {
                tracing::warn!(kind = %key.1, "glue kind without API resource");
                continue;
            };
            if !self.leading() {
                return;
            }
            let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), &key.2, ar);
            let pp = PatchParams::apply(FIELD_MANAGER).force();
            match api.patch(&key.3, &pp, &Patch::Apply(&o)).await {
                Ok(applied) => {
                    if let Some(before) = unchanged_version
                        && applied.metadata.resource_version.as_ref() != Some(&before)
                    {
                        tracing::warn!(kind = %key.1, namespace = %key.2, name = %key.3, "glue edited outside the controller; restored the desired state");
                    }
                }
                Err(e) => {
                    let owner = o
                        .labels()
                        .get(fastwaf_glue::names::LABEL_POLICY_UID)
                        .and_then(|u| uid_to_policy.get(u))
                        .cloned();
                    tracing::warn!(kind = %key.1, namespace = %key.2, name = %key.3, error = %e, "applying glue failed");
                    if let Some(p) = owner {
                        let ancestors: Vec<_> = plan
                            .ancestors
                            .get(&p)
                            .map(|m| m.keys().cloned().collect())
                            .unwrap_or_default();
                        for anc in ancestors {
                            plan.issues
                                .entry(p.clone())
                                .or_default()
                                .entry(anc)
                                .or_default()
                                .insert(Issue {
                                    reason: "ApplyFailed",
                                    message: format!(
                                        "applying {} {}/{} failed: {}",
                                        key.1,
                                        key.2,
                                        key.3,
                                        short_error(&e)
                                    ),
                                });
                        }
                    }
                }
            }
            plan.glue_objects.push(o);
        }
        for key in existing.keys() {
            if desired.contains(key) {
                continue;
            }
            let Some(ar) = res.get(&(key.0.clone(), key.1.clone())) else {
                continue;
            };
            if !self.leading() {
                return;
            }
            let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), &key.2, ar);
            match api.delete(&key.3, &DeleteParams::default()).await {
                Ok(_) => {
                    tracing::info!(kind = %key.1, namespace = %key.2, name = %key.3, "deleted orphaned glue")
                }
                Err(kube::Error::Api(s)) if s.code == 404 => {}
                Err(e) => {
                    tracing::warn!(kind = %key.1, error = %e, "deleting orphaned glue failed")
                }
            }
        }
        let route_ar = gateway_api_resource("HTTPRoute");
        for patch in &plan.route_patches {
            if !self.leading() {
                return;
            }
            let (Some(ns), Some(name)) = (&patch.metadata.namespace, &patch.metadata.name) else {
                continue;
            };
            let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), ns, &route_ar);
            if let Err(e) = api
                .patch(
                    name,
                    &PatchParams::apply(FIELD_MANAGER).force(),
                    &Patch::Apply(patch),
                )
                .await
            {
                tracing::warn!(namespace = %ns, name = %name, error = %e, "patching HTTPRoute filters failed");
            }
        }
        self.metrics.glue_objects.clear();
        for ((gateway, kind), n) in counts {
            self.metrics
                .glue_objects
                .get_or_create(&GlueLabels { gateway, kind })
                .set(n);
        }
    }

    fn pods(&mut self) -> Vec<PodEndpoint> {
        let mut ready = BTreeSet::new();
        let mut out = Vec::new();
        for p in self.watches.pods.state() {
            if p.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let Some(name) = p.metadata.name.clone() else {
                continue;
            };
            let status = p.status.clone().unwrap_or_default();
            let Some(ip) = status
                .pod_ip
                .as_deref()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            else {
                continue;
            };
            if status.phase.as_deref().is_some_and(|ph| ph != "Running") {
                continue;
            }
            let port = p
                .spec
                .as_ref()
                .into_iter()
                .flat_map(|s| s.containers.iter())
                .flat_map(|c| c.ports.iter().flatten())
                .find(|cp| cp.name.as_deref() == Some("snapshot"))
                .and_then(|cp| u16::try_from(cp.container_port).ok())
                .unwrap_or(self.cfg.data_plane.snapshot_port);
            let is_ready = status
                .conditions
                .iter()
                .flatten()
                .any(|c| c.type_ == "Ready" && c.status == "True");
            if is_ready {
                ready.insert(name.clone());
            }
            out.push(PodEndpoint {
                name,
                addr: SocketAddr::new(ip, port),
            });
        }
        self.ready_pods = ready;
        out
    }

    async fn publish(&mut self, plan: &Plan) -> anyhow::Result<()> {
        let pods = self.pods();
        let Some(run) = self.run.as_mut() else {
            return Ok(());
        };
        run.pusher.set_pods(pods.clone());
        let all = self.resolver.take_objects();
        let SnapshotContents {
            settings: settings_digest,
            bindings: bindings_digest,
            list,
            objects,
        } = plan.snapshot_contents(
            &all,
            self.cfg.unmapped.action,
            self.in_force.runtime.clone(),
        )?;
        let content: Vec<Digest> = list.iter().map(|o| o.digest).collect();
        let key = (content, settings_digest, bindings_digest);
        if run.published.as_ref() == Some(&key) {
            return Ok(());
        }
        run.sequence += 1;
        let manifest = Manifest {
            format: fastwaf_snapshot::MANIFEST_FORMAT,
            epoch: run.epoch,
            sequence: run.sequence,
            created_at: crate::now(),
            controller: env!("CARGO_PKG_VERSION").to_owned(),
            settings: settings_digest,
            bindings: bindings_digest,
            objects: list.clone(),
            digest: settings_digest,
        }
        .seal()?;
        let new_bytes: u64 = list
            .iter()
            .filter(|o| !run.last_objects.contains(&o.digest))
            .map(|o| o.size)
            .sum();
        run.pusher
            .publish(manifest.clone(), &objects)
            .await
            .map_err(|e| anyhow::anyhow!("publishing the snapshot: {e}"))?;
        self.metrics
            .push_bytes
            .inc_by(new_bytes.saturating_mul(pods.len() as u64));
        run.last_objects = list.iter().map(|o| o.digest).collect();
        run.published = Some(key);
        tracing::info!(
            event = fastwaf_core::names::audit::SNAPSHOT_PUBLISHED,
            epoch = manifest.epoch,
            sequence = manifest.sequence,
            digest = %manifest.digest,
            objects = manifest.objects.len(),
            "snapshot published"
        );
        Ok(())
    }

    fn delivery(
        &self,
        ancestor: &crd::ParentReference,
        own: &BTreeSet<NsName>,
        contributions: &BTreeSet<Digest>,
    ) -> DeliveryState {
        if let Some(gateway) = &self.gateway
            && ancestor.kind.as_deref() == Some("Gateway")
        {
            let key = (
                ancestor.namespace.clone().unwrap_or_default(),
                ancestor.name.clone(),
            );
            if own.contains(&key) {
                return gateway.delivery(&key, contributions);
            }
        }
        let Some(run) = &self.run else {
            return DeliveryState::Pending {
                message: "not the leader".into(),
            };
        };
        let pods: Vec<_> = run
            .pusher
            .pods()
            .into_iter()
            .filter(|p| self.ready_pods.contains(&p.name) || p.connected)
            .collect();
        if pods.is_empty() {
            return DeliveryState::NoDataPlane;
        }
        let failed: Vec<_> = pods.iter().filter(|p| p.failure.is_some()).collect();
        if let Some(first) = failed.first() {
            let code = first
                .failure
                .as_ref()
                .and_then(|f| f.errors.first())
                .map(|e| e.code.clone())
                .unwrap_or_default();
            return DeliveryState::ApplyFailed {
                message: format!(
                    "{} of {} data-plane pods failed to apply; first error {code}",
                    failed.len(),
                    pods.len()
                ),
            };
        }
        let done = pods
            .iter()
            .filter(|p| contributions.iter().all(|d| p.objects.contains(d)))
            .count();
        if done == pods.len() {
            DeliveryState::Programmed {
                message: format!(
                    "{done}/{} data-plane pods at sequence {}",
                    pods.len(),
                    run.sequence
                ),
            }
        } else {
            DeliveryState::Pending {
                message: format!(
                    "{done}/{} data-plane pods at sequence {}",
                    pods.len(),
                    run.sequence
                ),
            }
        }
    }

    async fn write_statuses(&mut self, world: &World) {
        let Some(last) = self.last.take() else {
            return;
        };
        let now = crate::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut states: BTreeMap<&'static str, i64> = BTreeMap::new();
        let mut dp_state: BTreeMap<&'static str, i64> = BTreeMap::new();
        if let Some(run) = &self.run {
            for p in run.pusher.pods() {
                let s = if !p.connected {
                    "disconnected"
                } else if p.failure.is_some() {
                    "apply_failed"
                } else if p
                    .current
                    .as_ref()
                    .is_some_and(|c| c.1 == run.sequence && c.0 == run.epoch)
                {
                    "in_sync"
                } else {
                    "out_of_sync"
                };
                *dp_state.entry(s).or_default() += 1;
            }
        }
        let installed_packs = !self.resolver.installed_packs().is_empty();
        let client_ip = self.client_ip_report(&last.plan);
        self.metrics
            .client_ip_suspect_bindings
            .set(i64::try_from(client_ip.suspect_bindings).unwrap_or(i64::MAX));
        let own = world.own_gateways();
        for p in &world.policies {
            let status = {
                let delivery =
                    |a: &crd::ParentReference, c: &BTreeSet<Digest>| self.delivery(a, &own, c);
                let input = StatusInput {
                    controller_name: &self.cfg.controller_name,
                    analysis: &last.analysis,
                    resolutions: &last.resolutions,
                    plan: &last.plan,
                    delivery: &delivery,
                    now: now.clone(),
                    installed_packs,
                    client_ip: &client_ip,
                };
                policy_status(p, &input)
            };
            *states.entry(policy_state(&status)).or_default() += 1;
            let prev = self.written.get(&p.uid).or(p.status.as_ref());
            if !status_changed(prev, &status) {
                continue;
            }
            if !self.leading() {
                break;
            }
            let api: Api<FastWafPolicy> = Api::namespaced(self.client.clone(), &p.key.namespace);
            let body = json!({"apiVersion": crd::API_VERSION, "kind": crd::KIND, "status": status});
            match api
                .patch_status(
                    &p.key.name,
                    &PatchParams::apply(FIELD_MANAGER).force(),
                    &Patch::Apply(&body),
                )
                .await
            {
                Ok(_) => {
                    self.events_for(p, &status).await;
                    self.written.insert(p.uid.clone(), status);
                }
                Err(e) => {
                    tracing::warn!(policy = %format!("{}/{}", p.key.namespace, p.key.name), error = %short_error(&e), "status update failed")
                }
            }
        }
        let live: HashSet<&String> = world.policies.iter().map(|p| &p.uid).collect();
        self.written.retain(|k, _| live.contains(k));
        self.events.retain(|k, _| live.contains(k));
        self.metrics.policies.clear();
        for (s, n) in states {
            self.metrics
                .policies
                .get_or_create(&StateLabels { state: s })
                .set(n);
        }
        self.metrics.dataplanes.clear();
        for (s, n) in dp_state {
            self.metrics
                .dataplanes
                .get_or_create(&StateLabels { state: s })
                .set(n);
        }
        self.last = Some(last);
    }

    /// The client-address hint for `plan`, from the pods' reports summed at most
    /// [`CLIENT_IP_REFRESH`] ago (none when not leading).
    fn client_ip_report(&mut self, plan: &Plan) -> crate::clientip::ClientIpReport {
        let Some(run) = &self.run else {
            self.client_ip = None;
            return crate::clientip::ClientIpReport::default();
        };
        let now = Instant::now();
        if self
            .client_ip
            .as_ref()
            .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= CLIENT_IP_REFRESH)
        {
            let totals = crate::clientip::aggregate(&run.pusher.pods(), now);
            self.client_ip = Some((now, totals));
        }
        let totals = self.client_ip.as_ref().map(|(_, t)| t);
        totals.map_or_else(Default::default, |t| {
            crate::clientip::report(t, &plan.bindings, &plan.contributions)
        })
    }

    async fn events_for(&mut self, p: &PolicyView, status: &FastWafPolicyStatus) {
        let mut current: BTreeMap<String, String> = BTreeMap::new();
        for a in &status.ancestors {
            for c in &a.conditions {
                if c.r#type == crate::status::ACCEPTED
                    || c.r#type == crate::status::PROGRAMMED
                    || c.r#type == crate::status::GATEWAY_FAIL_MODE
                    || c.r#type == crate::status::CLIENT_IP
                    || c.r#type == crate::status::ROUTE_POLICIES
                {
                    let k = format!("{}|{}", c.r#type, a.ancestor_ref.name);
                    current.insert(k, format!("{}|{}|{}", c.status, c.reason, c.message));
                }
            }
        }
        let prev = self
            .events
            .insert(p.uid.clone(), current.clone())
            .unwrap_or_default();
        let reference = ObjectReference {
            api_version: Some(crd::API_VERSION.into()),
            kind: Some(crd::KIND.into()),
            name: Some(p.key.name.clone()),
            namespace: Some(p.key.namespace.clone()),
            uid: Some(p.uid.clone()),
            ..ObjectReference::default()
        };
        for (k, v) in &current {
            if prev.get(k) == Some(v) {
                continue;
            }
            let mut parts = v.splitn(3, '|');
            let (st, reason, message) = (
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            );
            let ev = Event {
                type_: if st == "True" {
                    EventType::Normal
                } else {
                    EventType::Warning
                },
                reason: reason.chars().take(128).collect(),
                note: Some(message.chars().take(1000).collect()),
                action: if k.starts_with("Accepted") {
                    "Accept".into()
                } else if k.starts_with(crate::status::GATEWAY_FAIL_MODE)
                    || k.starts_with(crate::status::CLIENT_IP)
                    || k.starts_with(crate::status::ROUTE_POLICIES)
                {
                    "Check".into()
                } else {
                    "Program".into()
                },
                secondary: None,
            };
            if let Err(e) = self.recorder.publish(&ev, &reference).await {
                tracing::debug!(error = %e, "event publish failed");
            }
            let event = if st == "True" {
                fastwaf_core::names::audit::POLICY_ACCEPTED
            } else {
                fastwaf_core::names::audit::POLICY_REJECTED
            };
            if k.starts_with("Accepted") {
                tracing::info!(event, policy = %format!("{}/{}", p.key.namespace, p.key.name), reason, "policy condition changed");
            }
        }
    }

    async fn target_conditions(&mut self, world: &World) {
        if !self.cfg.target_conditions || !self.leading() {
            return;
        }
        let Some(last) = &self.last else {
            return;
        };
        let mut affected: BTreeMap<NsName, Vec<String>> = BTreeMap::new();
        for (p, ancs) in &last.plan.contributions {
            for anc in ancs.keys() {
                if anc.kind.as_deref() == Some("Gateway") {
                    let key = (anc.namespace.clone().unwrap_or_default(), anc.name.clone());
                    affected
                        .entry(key)
                        .or_default()
                        .push(format!("{}/{}", p.namespace, p.name));
                }
            }
        }
        let ar = gateway_api_resource("Gateway");
        let now = crate::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let gws = self.watches.gateways.state();
        for g in gws {
            let (Some(ns), Some(name)) = (g.metadata.namespace.clone(), g.metadata.name.clone())
            else {
                continue;
            };
            let key = (ns.clone(), name.clone());
            let ours = g
                .data
                .pointer("/status/conditions")
                .and_then(|c| c.as_array())
                .and_then(|cs| {
                    cs.iter()
                        .find(|c| c.get("type").and_then(|t| t.as_str()) == Some(AFFECTED))
                        .cloned()
                });
            let want = affected.get(&key).map(|ps| affected_message(ps));
            let conditions = match (&want, &ours) {
                (None, None) => continue,
                (Some(msg), Some(o))
                    if o.get("message").and_then(|m| m.as_str()) == Some(msg.as_str()) =>
                {
                    continue;
                }
                (Some(msg), o) => {
                    let ltt = o
                        .as_ref()
                        .filter(|o| o.get("status").and_then(|s| s.as_str()) == Some("True"))
                        .and_then(|o| {
                            o.get("lastTransitionTime")
                                .and_then(|t| t.as_str())
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| now.clone());
                    json!([{
                        "type": AFFECTED,
                        "status": "True",
                        "reason": "Affected",
                        "message": msg,
                        "lastTransitionTime": ltt,
                        "observedGeneration": g.metadata.generation.unwrap_or(0),
                    }])
                }
                (None, Some(_)) => json!([]),
            };
            let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), &ns, &ar);
            let body = json!({
                "apiVersion": ar.api_version, "kind": "Gateway",
                "metadata": {"name": name, "namespace": ns},
                "status": {"conditions": conditions},
            });
            if let Err(e) = api
                .patch_status(
                    &name,
                    &PatchParams::apply(FIELD_MANAGER).force(),
                    &Patch::Apply(&body),
                )
                .await
            {
                tracing::debug!(gateway = %format!("{ns}/{name}"), error = %short_error(&e), "target condition update failed");
            }
        }
        let _ = world;
    }

    async fn status_tick(&mut self) {
        if !self.leading() || self.last.is_none() {
            return;
        }
        let pods = self.pods();
        if let Some(run) = &self.run {
            run.pusher.set_pods(pods);
        }
        let world = self.watches.world();
        self.write_statuses(&world).await;
    }

    fn on_leader(&mut self, status: &LeaderStatus) -> anyhow::Result<()> {
        self.metrics.leader.set(i64::from(status.leading));
        if !status.leading
            && let Some(g) = &self.gateway
        {
            g.lead(status);
        }
        match (status.leading, &self.run) {
            (true, Some(r)) if r.epoch == status.epoch => {}
            (true, _) => {
                let tls = match &self.tls {
                    Some(t) => t.clone(),
                    None => {
                        let t = &self.cfg.tls.snapshot;
                        let tls = ClientTls::new(
                            TlsFiles::new(&t.cert_file, &t.key_file, &t.ca_file),
                            self.cfg.data_plane_server_name(),
                            fastwaf_snapshot::tls::DEFAULT_RELOAD_INTERVAL,
                        )
                        .map_err(|e| anyhow::anyhow!("snapshot client TLS: {e}"))?;
                        self.tls = Some(tls.clone());
                        tls
                    }
                };
                let mut pc = PusherConfig::new(status.epoch);
                pc.controller_version = env!("CARGO_PKG_VERSION").to_owned();
                self.run = Some(LeaderRun {
                    pusher: SnapshotPusher::new(pc, tls),
                    epoch: status.epoch,
                    sequence: 0,
                    published: None,
                    last_objects: HashSet::new(),
                });
                self.written.clear();
                self.object_status.clear();
                self.state_loaded = false;
                self.accepted = None;
                self.license_state_stored = None;
                self.summary_written = None;
                if let Some(g) = &self.gateway {
                    g.lead(status);
                }
                tracing::info!(epoch = status.epoch, "became leader");
            }
            (false, Some(_)) => {
                self.run = None;
                self.last = None;
                self.accepted = None;
                self.license_state_stored = None;
                self.summary_written = None;
                tracing::info!("lost leadership; stopped writing and pushing");
            }
            (false, None) => {}
        }
        Ok(())
    }
}

fn to_json<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or_default()
}

/// Uid and generation of an object.
fn identity(m: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> (String, i64) {
    (
        m.uid.clone().unwrap_or_default(),
        m.generation.unwrap_or_default(),
    )
}

/// The `Accepted` condition of a FastWAF object; the transition time stays while the status
/// does.
pub(crate) fn accepted(
    ok: bool,
    reason: &str,
    message: &str,
    generation: i64,
    old: &[Condition],
) -> Condition {
    let status = if ok { "True" } else { "False" };
    let since = old
        .iter()
        .find(|c| c.r#type == crate::status::ACCEPTED && c.status == status)
        .map(|c| c.last_transition_time.clone());
    Condition {
        r#type: crate::status::ACCEPTED.to_owned(),
        status: status.to_owned(),
        reason: reason.to_owned(),
        message: message.chars().take(1024).collect(),
        observed_generation: Some(generation),
        last_transition_time: since
            .unwrap_or_else(|| crate::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    }
}

fn short_error(e: &kube::Error) -> String {
    match e {
        kube::Error::Api(s) => format!(
            "{} ({})",
            s.message.chars().take(300).collect::<String>(),
            s.code
        ),
        other => other.to_string().chars().take(300).collect(),
    }
}

/// [`run_controller`] with an explicit client and options.
pub async fn run_controller_with(
    client: Client,
    plugins: ControllerPlugins,
    entitlements: Arc<dyn Entitlements>,
    cfg: ControllerConfig,
    shutdown: CancellationToken,
    options: ControllerOptions,
) -> anyhow::Result<()> {
    cfg.check()
        .map_err(|e| anyhow::anyhow!("{}: {}", e.path, e.message))?;
    cfg.check_identity()
        .map_err(|e| anyhow::anyhow!("{}: {}", e.path, e.message))?;
    let edition = options.edition.unwrap_or("community");
    let metrics = Arc::new(ControllerMetrics::new(edition));
    if entitlements.accepts_dev_keys() {
        metrics.license_dev_keys.set(1);
        tracing::warn!(
            "this build accepts development license keys; it is for development only and must not run in production"
        );
    }
    let readiness = Arc::new(Readiness::new(options.gateway.clone()));
    if options.serve_admin {
        serve_admin(
            cfg.listen.admin,
            Arc::new(AdminState {
                metrics: Arc::clone(&metrics),
                readiness: Arc::clone(&readiness),
            }),
            shutdown.clone(),
            options.on_admin.clone(),
        )
        .await?;
    }
    let builtin = match options.builtin_rules {
        Some(b) => b,
        None => tokio::task::spawn_blocking(BuiltinRules::crs).await??,
    };
    let notify = Arc::new(Notify::new());
    let gw_version = "gateway.networking.k8s.io/v1";
    loop {
        if api_group_has(&client, gw_version, "gateways").await {
            break;
        }
        tracing::warn!("Gateway API CRDs not found; waiting");
        tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
    for plural in [
        "fastwafpolicies",
        "fastwafapispecs",
        "fastwafrulesets",
        "fastwafinstallations",
    ] {
        while !api_group_has(&client, crd::API_VERSION, plural).await {
            tracing::warn!(crd = %format!("{plural}.{}", crd::GROUP), "FastWAF CRD not found; waiting");
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }
    let has_grpc = api_group_has(&client, gw_version, "grpcroutes").await;
    let has_grants = api_group_has(
        &client,
        "gateway.networking.k8s.io/v1beta1",
        "referencegrants",
    )
    .await;
    let namespaces: Vec<Option<String>> = if cfg.watch_namespaces.is_empty() {
        vec![None]
    } else {
        cfg.watch_namespaces.iter().cloned().map(Some).collect()
    };
    let own = Some(cfg.pod.namespace.clone());
    let mut rule_namespaces = namespaces.clone();
    if !rule_namespaces.contains(&None) && !rule_namespaces.contains(&own) {
        rule_namespaces.push(own);
    }
    let identity = leader::identity_for(&cfg.pod.name);
    let le = &cfg.leader_election;
    let timing = ElectionTiming {
        lease_duration: Duration::from_secs(le.lease_seconds),
        renew_deadline: Duration::from_secs(le.renew_seconds),
        retry_period: Duration::from_secs(le.retry_seconds),
    };
    let recorder = Recorder::new(
        client.clone(),
        Reporter {
            controller: FIELD_MANAGER.into(),
            instance: Some(cfg.pod.name.clone()),
        },
    );
    let kinds: Vec<Stored> = crate::crds()
        .iter()
        .filter_map(|(_, c)| Stored::from_crd(&to_json(c)))
        .map(|k| match k.kind() {
            installation::KIND => k,
            crate::ruleset::KIND => k.within(rule_namespaces.clone()),
            _ => k.within(namespaces.clone()),
        })
        .collect();
    let conversion = Conversion {
        client: &client,
        kinds: &kinds,
        namespace: &cfg.pod.namespace,
        packs: &cfg.cve_packs,
        lease: &le.lease_name,
        leader: Elector::new(identity.clone(), timing.clone(), SystemClock::default()),
        readiness: &readiness,
        told: Told::new(recorder.clone(), &cfg.pod.namespace, &cfg.pod.name),
    };
    if !Box::pin(conversion.wait(&shutdown)).await {
        return Ok(());
    }
    drop(kinds);
    readiness.set(Some("caches not synced"));
    let dyn_stores = |kind: &'static str| -> Stores<DynamicObject> {
        Stores {
            stores: namespaces
                .iter()
                .map(|ns| {
                    spawn_dyn_watch(
                        &client,
                        &gateway_api_resource(kind),
                        ns.as_deref(),
                        watcher::Config::default(),
                        Arc::clone(&notify),
                        shutdown.clone(),
                        kind,
                    )
                })
                .collect(),
        }
    };
    let policies = Stores {
        stores: namespaces
            .iter()
            .map(|ns| {
                let api: Api<FastWafPolicy> = match ns {
                    Some(ns) => Api::namespaced(client.clone(), ns),
                    None => Api::all(client.clone()),
                };
                spawn_watch(
                    api,
                    watcher::Config::default(),
                    Arc::clone(&notify),
                    shutdown.clone(),
                    "fastwafpolicies",
                )
            })
            .collect(),
    };
    let api_specs = Stores {
        stores: namespaces
            .iter()
            .map(|ns| {
                let api: Api<FastWafApiSpec> = match ns {
                    Some(ns) => Api::namespaced(client.clone(), ns),
                    None => Api::all(client.clone()),
                };
                spawn_watch(
                    api,
                    watcher::Config::default(),
                    Arc::clone(&notify),
                    shutdown.clone(),
                    "fastwafapispecs",
                )
            })
            .collect(),
    };
    let rule_sets = Stores {
        stores: rule_namespaces
            .iter()
            .map(|ns| {
                let api: Api<FastWafRuleSet> = match ns {
                    Some(ns) => Api::namespaced(client.clone(), ns),
                    None => Api::all(client.clone()),
                };
                spawn_watch(
                    api,
                    watcher::Config::default(),
                    Arc::clone(&notify),
                    shutdown.clone(),
                    "fastwafrulesets",
                )
            })
            .collect(),
    };
    let installations = spawn_watch(
        Api::<FastWafInstallation>::all(client.clone()),
        watcher::Config::default(),
        Arc::clone(&notify),
        shutdown.clone(),
        "fastwafinstallations",
    );
    let namespace_labels = Stores {
        stores: namespaces
            .iter()
            .map(|ns| {
                let api: Api<PartialObjectMeta<Namespace>> = Api::all(client.clone());
                let config = match ns {
                    Some(ns) => watcher::Config::default().fields(&format!("metadata.name={ns}")),
                    None => watcher::Config::default(),
                };
                spawn_watch(
                    api,
                    config,
                    Arc::clone(&notify),
                    shutdown.clone(),
                    "namespaces",
                )
            })
            .collect(),
    };
    let pods_api: Api<Pod> = Api::namespaced(client.clone(), &cfg.pod.namespace);
    let pods = spawn_watch(
        pods_api,
        watcher::Config::default().labels(&cfg.pod_selector()),
        Arc::clone(&notify),
        shutdown.clone(),
        "pods",
    );
    let license = options
        .license_state
        .as_ref()
        .filter(|_| entitlements.reads_license())
        .map(|_| {
            let api: Api<Secret> = Api::namespaced(client.clone(), &cfg.pod.namespace);
            spawn_watch(
                api,
                watcher::Config::default()
                    .fields(&format!("metadata.name={}", cfg.license.secret_name)),
                Arc::clone(&notify),
                shutdown.clone(),
                "license-secret",
            )
        });
    let watches = Watches {
        license,
        namespaces: namespace_labels,
        policies,
        classes: spawn_dyn_watch(
            &client,
            &gateway_api_resource("GatewayClass"),
            None,
            watcher::Config::default(),
            Arc::clone(&notify),
            shutdown.clone(),
            "gatewayclasses",
        ),
        gateways: dyn_stores("Gateway"),
        http_routes: dyn_stores("HTTPRoute"),
        grpc_routes: has_grpc.then(|| dyn_stores("GRPCRoute")),
        grants: has_grants.then(|| Stores {
            stores: vec![spawn_dyn_watch(
                &client,
                &gateway_api_resource("ReferenceGrant"),
                None,
                watcher::Config::default(),
                Arc::clone(&notify),
                shutdown.clone(),
                "referencegrants",
            )],
        }),
        api_specs,
        rule_sets,
        installations,
        pods,
    };
    tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        () = watches.ready() => {}
    }
    readiness.set(None);
    tracing::info!("caches synced");

    let (tx, rx) = watch::channel(LeaderStatus::default());
    let leader_notify = Arc::clone(&notify);
    let on_change: Arc<dyn Fn(&LeaderStatus) + Send + Sync> = Arc::new(move |s: &LeaderStatus| {
        tracing::info!(leading = s.leading, epoch = s.epoch, "leadership changed");
        leader_notify.notify_one();
    });
    let lease_api: Api<Lease> = Api::namespaced(client.clone(), &cfg.pod.namespace);
    let election_stop = CancellationToken::new();
    let epochs = EpochStore::new(
        Api::namespaced(client.clone(), &cfg.pod.namespace),
        leader::STATE_CONFIG_MAP,
    );
    let election = tokio::spawn(leader::run(
        lease_api,
        le.lease_name.clone(),
        Some(epochs),
        Elector::new(identity.clone(), timing, SystemClock::default()),
        tx,
        election_stop.clone(),
        on_change,
    ));
    let limits = SourceLimits {
        max_document_bytes: cfg.sources.max_spec_bytes,
        ..SourceLimits::default()
    };
    let mut ctl = Ctl {
        client: client.clone(),
        resolver: {
            let mut r = Resolver::new(plugins.clone(), builtin, limits);
            r.set_wake(Arc::clone(&notify));
            r.set_distributed_rate_limits(cfg.data_plane.distributed_rate_limits);
            r.set_geo_databases(cfg.data_plane.geo);
            r.set_webhook_secrets(cfg.data_plane.webhook_secrets.clone());
            r.set_file_scan(cfg.data_plane.file_scan_seconds);
            r.set_payload_keys(cfg.payload_capture.validate().unwrap_or_default());
            r
        },
        base: cfg.clone(),
        in_force: InForce::helm(&cfg),
        cfg: cfg.clone(),
        installation: None,
        installation_issue: None,
        installation_read: None,
        last_good: LastGoodStore::new(client.clone(), &cfg.pod.namespace),
        state_loaded: false,
        object_status: HashMap::new(),
        present: BTreeSet::new(),
        plugins,
        entitlements,
        metrics: Arc::clone(&metrics),
        watches,
        leader: rx.clone(),
        run: None,
        tls: None,
        recorder,
        cluster_uid: None,
        license: (None, None),
        enabled: (None, BTreeSet::new()),
        last: None,
        written: HashMap::new(),
        events: HashMap::new(),
        extension_events: HashMap::new(),
        ready_pods: BTreeSet::new(),
        license_state: options.license_state.clone(),
        license_state_stored: None,
        clock: options.clock.clone(),
        gateway: options.gateway.clone(),
        accepted: None,
        lost: BTreeSet::new(),
        entitlement: None,
        license_time_floor: None,
        summary_written: None,
        client_ip: None,
        feed_problems: Vec::new(),
        left_counting: BTreeSet::new(),
    };
    let debounce = Duration::from_millis(cfg.reconcile.debounce_millis);
    let resync = Duration::from_secs(cfg.reconcile.resync_seconds.max(1));
    let status_every = Duration::from_millis(cfg.reconcile.status_millis.max(100));
    let mut leader_rx = rx;
    let mut next_full = Instant::now();
    let mut backoff = Duration::from_millis(500);
    let failures = Arc::new(Mutex::new(0u32));
    loop {
        let status = leader_rx.borrow().clone();
        if let Err(e) = ctl.on_leader(&status) {
            tracing::error!(error = %e, "cannot lead");
        }
        if ctl.leading() && Instant::now() >= next_full {
            let started = Instant::now();
            let span = reconcile_span();
            let result = ctl.reconcile().instrument(span.clone()).await;
            if let Err(e) = &result {
                span.record("otel.status_code", "ERROR");
                span.record("otel.status_description", e.to_string().as_str());
            }
            let _entered = span.enter();
            match result {
                Ok(()) => {
                    ctl.metrics
                        .reconcile
                        .get_or_create(&KindResultLabels {
                            kind: "full",
                            result: "ok",
                        })
                        .inc();
                    next_full = next_reconcile(resync, ctl.resolver.next_remote_due());
                    backoff = Duration::from_millis(500);
                    *failures.lock().unwrap_or_else(|e| e.into_inner()) = 0;
                }
                Err(e) => {
                    ctl.metrics
                        .reconcile
                        .get_or_create(&KindResultLabels {
                            kind: "full",
                            result: "error",
                        })
                        .inc();
                    tracing::warn!(error = %e, elapsed_ms = started.elapsed().as_millis() as u64, "reconcile failed; retrying");
                    next_full = Instant::now() + backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        let wait_full = next_full.saturating_duration_since(Instant::now());
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = async {
                match &options.gateway {
                    Some(g) => tokio::select! {
                        () = notify.notified() => {}
                        () = g.asked() => {}
                    },
                    None => notify.notified().await,
                }
            } => {
                tokio::time::sleep(debounce).await;
                next_full = Instant::now();
            }
            changed = leader_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                next_full = Instant::now();
            }
            () = tokio::time::sleep(status_every.min(wait_full.max(Duration::from_millis(10)))) => {
                ctl.status_tick().await;
            }
        }
    }
    ctl.run = None;
    election_stop.cancel();
    let _ = election.await;
    Ok(())
}

/// The span of one full reconcile when OTLP trace export is on, else a disabled span (no cost,
/// and stdout log lines stay as they are).
fn reconcile_span() -> tracing::Span {
    if fastwaf_observe::traces_active() {
        tracing::info_span!(
            "reconcile",
            otel.name = "fastwaf.reconcile",
            otel.status_code = tracing::field::Empty,
            otel.status_description = tracing::field::Empty,
        )
    } else {
        tracing::Span::none()
    }
}

/// A child span of [`reconcile_span`] for one phase.
fn phase_span(name: &'static str) -> tracing::Span {
    if fastwaf_observe::traces_active() {
        tracing::info_span!("reconcile_phase", otel.name = name)
    } else {
        tracing::Span::none()
    }
}

/// When the next full reconcile runs after a successful one: after `resync`, or earlier when a
/// remote spec source is due (at least one second from now).
fn next_reconcile(resync: Duration, remote_due: Option<Instant>) -> Instant {
    let now = Instant::now();
    let full = now + resync;
    match remote_due {
        Some(due) => full.min(due.max(now + Duration::from_secs(1))),
        None => full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ManagedFieldsEntry, ObjectMeta, Time};

    #[test]
    fn objects_in_another_format_are_named() {
        let policy = |name: &str, mode: &str| {
            serde_json::json!({
                "apiVersion": crd::API_VERSION, "kind": crd::KIND,
                "metadata": {"name": name, "namespace": "shop"},
                "spec": {"targetRefs": [], "defaults": {"mode": mode}},
            })
        };
        let list = serde_json::json!({
            "items": [policy("new", "EnforceKnown"), policy("old", "enforce-known")]
        });
        let list: RawList = serde_json::from_value(list).unwrap();
        let bad = misfits::<FastWafPolicy>(&list.items);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("shop/old: unknown variant"), "{bad:?}");
    }

    #[test]
    fn remote_sources_bring_the_next_reconcile_forward() {
        let resync = Duration::from_secs(60);
        let now = Instant::now();
        assert!(next_reconcile(resync, None) >= now + resync);
        let soon = next_reconcile(resync, Some(now + Duration::from_secs(5)));
        assert!(soon <= Instant::now() + Duration::from_secs(5));
        let past = next_reconcile(resync, Some(now));
        assert!(past >= now + Duration::from_secs(1));
        assert!(
            next_reconcile(resync, Some(now + Duration::from_secs(600))) <= Instant::now() + resync
        );
    }

    fn at(s: &str) -> Time {
        Time(s.parse().unwrap())
    }

    #[test]
    fn affected_message_is_bounded() {
        let few = vec![
            "shop/b".to_owned(),
            "infra/a".to_owned(),
            "shop/b".to_owned(),
        ];
        assert_eq!(
            affected_message(&few),
            "affected by FastWafPolicy infra/a, shop/b"
        );
        let many: Vec<String> = (0..500).map(|i| format!("ns-{i:03}/policy")).collect();
        let msg = affected_message(&many);
        assert!(msg.ends_with(" and 480 more"), "{msg}");
        assert!(msg.len() < 1024, "{}", msg.len());
    }

    #[test]
    fn server_time_is_the_latest_api_server_timestamp() {
        assert_eq!(server_time(&ObjectMeta::default()), None);
        let meta = ObjectMeta {
            creation_timestamp: Some(at("2026-01-01T00:00:00Z")),
            managed_fields: Some(vec![
                ManagedFieldsEntry {
                    time: Some(at("2026-12-01T10:00:00Z")),
                    ..Default::default()
                },
                ManagedFieldsEntry {
                    time: None,
                    ..Default::default()
                },
                ManagedFieldsEntry {
                    time: Some(at("2026-06-01T00:00:00Z")),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        assert_eq!(
            server_time(&meta).map(|t| t.to_rfc3339()),
            Some("2026-12-01T10:00:00+00:00".to_owned())
        );
    }
}
