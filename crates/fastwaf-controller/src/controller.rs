//! The controller runtime: watches (kube-runtime reflectors), leader election, the level-triggered
//! reconcile loop, glue apply, snapshot delivery, status and events (contract §0, §5, §6, §7).
//!
//! Every replica runs the reflectors (caches stay warm, ADR-30). Only the leader reconciles:
//! it rebuilds the whole desired state from the caches on every change (debounced) and at
//! least every `reconcile.resyncSeconds`, applies glue with server-side apply, deletes orphaned
//! glue by label, pushes snapshots and writes status. A status tick refreshes `Programmed`
//! while data-plane pods apply.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Debug;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fastwaf_core::{Digest, GatewayKind, PolicyKey, RouteKind};
use fastwaf_glue::GlueGenerator;
use fastwaf_ir::{PolicyIr, SettingsIr, TestModeIr};
use fastwaf_snapshot::{
    ClientTls, Manifest, ObjectKind, ObjectRef, PodEndpoint, PusherConfig, SnapshotPusher, TlsFiles,
};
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
use tokio::sync::{Notify, watch};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::analyze::{Analysis, analyze};
use crate::build::{BuiltinRules, FetchEnv, PolicyResolution, Resolver};
use crate::config::{ControllerConfig, Switch};
use crate::crd::{self, FastWafPolicy, FastWafPolicyStatus};
use crate::entitlements::{EntitlementState, Entitlements};
use crate::leader::{self, ElectionTiming, Elector, LeaderStatus, SystemClock};
use crate::metrics::{ControllerMetrics, GlueLabels, KindResultLabels, StateLabels};
use crate::model::{
    ClassView, GatewayView, NsName, PolicyView, RouteView, World, gateway_api_resource,
};
use crate::plan::{Issue, Plan, PlanInput, UserPolicies, plan};
use crate::plugin::{ControllerPlugins, ReferenceGrantIndex, SourceLimits};
use crate::status::{
    AFFECTED, DeliveryState, StatusInput, policy_state, policy_status, status_changed,
};

/// Field manager of every write.
pub const FIELD_MANAGER: &str = "fastwaf-controller";
/// Annotation carrying the hash of the applied glue content.
pub const GLUE_HASH_ANNOTATION: &str = "fastwaf.franshub.io/glue-hash";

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
    config_maps: Stores<PartialObjectMeta<ConfigMap>>,
    pods: Store<Pod>,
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
        self.config_maps.ready().await;
        let _ = self.pods.wait_until_ready().await;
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
        w
    }

    fn config_map_versions(&self) -> HashMap<NsName, String> {
        self.config_maps
            .state()
            .iter()
            .filter_map(|m| {
                Some((
                    (m.metadata.namespace.clone()?, m.metadata.name.clone()?),
                    m.metadata.resource_version.clone()?,
                ))
            })
            .collect()
    }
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
    ready: Arc<std::sync::atomic::AtomicBool>,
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
                    if r.ready.load(std::sync::atomic::Ordering::Relaxed) {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "caches not synced")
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

struct Ctl {
    client: Client,
    cfg: ControllerConfig,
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
    ready_pods: BTreeSet<String>,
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

fn object_key(o: &DynamicObject) -> (String, String, String, String) {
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

    async fn enabled_kinds(&mut self) -> BTreeSet<GatewayKind> {
        if let (Some(at), set) = &self.enabled
            && at.elapsed() < Duration::from_secs(self.cfg.reconcile.resync_seconds.max(1))
        {
            return set.clone();
        }
        let mut set = BTreeSet::new();
        for g in self.plugins.glue.clone() {
            let kind = g.gateway_kind();
            let switch = match kind {
                GatewayKind::EnvoyGateway => self.cfg.gateways.envoy_gateway,
                GatewayKind::Kgateway => self.cfg.gateways.kgateway,
                GatewayKind::Istio => self.cfg.gateways.istio,
                GatewayKind::Traefik => self.cfg.gateways.traefik,
                _ => Switch::Auto,
            };
            let on = match switch {
                Switch::Off => false,
                Switch::On => true,
                Switch::Auto => {
                    let mut all = true;
                    for r in g.required_crds() {
                        if !api_group_has(&self.client, &r.api_version(), r.plural).await {
                            all = false;
                            break;
                        }
                    }
                    all
                }
            };
            if on {
                set.insert(kind);
            }
        }
        self.enabled = (Some(Instant::now()), set.clone());
        set
    }

    async fn entitlement_state(&mut self) -> EntitlementState {
        if self.cluster_uid.is_none() {
            let api: Api<Namespace> = Api::all(self.client.clone());
            self.cluster_uid = Some(
                api.get_opt("kube-system")
                    .await
                    .ok()
                    .flatten()
                    .and_then(|n| n.metadata.uid)
                    .unwrap_or_default(),
            );
        }
        let stale = self.license.0.is_none_or(|t| {
            t.elapsed() > Duration::from_secs(self.cfg.reconcile.resync_seconds.max(1))
        });
        if stale {
            let api: Api<Secret> = Api::namespaced(self.client.clone(), &self.cfg.pod.namespace);
            let bytes = api
                .get_opt(&self.cfg.license.secret_name)
                .await
                .ok()
                .flatten()
                .and_then(|s| s.data)
                .and_then(|d| d.get(&self.cfg.license.key).map(|b| b.0.clone()));
            self.license = (Some(Instant::now()), bytes);
        }
        let state = self.entitlements.evaluate(
            self.license.1.as_deref(),
            self.cluster_uid.as_deref().unwrap_or_default(),
            crate::now(),
        );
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
        state
    }

    async fn user_policies(&self, enabled: &BTreeSet<GatewayKind>) -> UserPolicies {
        let mut out = UserPolicies::default();
        let lp = ListParams::default().labels("app.kubernetes.io/managed-by!=fastwaf");
        let scan =
            |list: Vec<DynamicObject>, buffer_ptr: &str, listener: bool, out: &mut UserPolicies| {
                for o in list {
                    let ns = o.metadata.namespace.clone().unwrap_or_default();
                    let targets = o
                        .data
                        .pointer("/spec/targetRefs")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    for t in targets {
                        if t.get("kind").and_then(|k| k.as_str()) != Some("Gateway") {
                            continue;
                        }
                        let Some(name) = t.get("name").and_then(|n| n.as_str()) else {
                            continue;
                        };
                        let key = (ns.clone(), name.to_owned());
                        if listener {
                            let limit = o.data.pointer(buffer_ptr).and_then(|v| match v {
                                serde_json::Value::Number(n) => n.as_u64(),
                                serde_json::Value::String(s) => crd::parse_quantity(s),
                                _ => None,
                            });
                            out.listener.insert(
                                key,
                                fastwaf_glue::UserListenerPolicy {
                                    namespace: ns.clone(),
                                    name: o.metadata.name.clone().unwrap_or_default(),
                                    buffer_limit_bytes: limit,
                                },
                            );
                        } else {
                            out.backend_traffic.insert(key);
                        }
                    }
                }
            };
        let res = self.resources();
        let lists: Vec<(GatewayKind, &str, &str, &str, bool)> = vec![
            (
                GatewayKind::EnvoyGateway,
                "gateway.envoyproxy.io/v1alpha1",
                "ClientTrafficPolicy",
                "/spec/connection/bufferLimit",
                true,
            ),
            (
                GatewayKind::EnvoyGateway,
                "gateway.envoyproxy.io/v1alpha1",
                "BackendTrafficPolicy",
                "",
                false,
            ),
            (
                GatewayKind::Kgateway,
                "gateway.kgateway.dev/v1alpha1",
                "ListenerPolicy",
                "/spec/default/perConnectionBufferLimitBytes",
                true,
            ),
        ];
        for (kind, av, k, ptr, listener) in lists {
            if !enabled.contains(&kind) {
                continue;
            }
            let Some(ar) = res.get(&(av.to_owned(), k.to_owned())) else {
                continue;
            };
            let api: Api<DynamicObject> = Api::all_with(self.client.clone(), ar);
            if let Ok(list) = api.list(&lp).await {
                scan(list.items, ptr, listener, &mut out);
            }
        }
        out
    }

    async fn reconcile(&mut self) -> anyhow::Result<()> {
        let started = Instant::now();
        let world = self.watches.world();
        let enabled = self.enabled_kinds().await;
        let ent = self.entitlement_state().await;
        let analysis = analyze(&world);
        let env = FetchEnv {
            client: Some(self.client.clone()),
            grants: Arc::new(world.grants.clone()),
            config_maps: Arc::new(self.watches.config_map_versions()),
        };
        let live: HashSet<String> = world.policies.iter().map(|p| p.uid.clone()).collect();
        self.resolver.begin(&live);
        let now = crate::now();
        let mut resolutions = BTreeMap::new();
        for p in &world.policies {
            let r = self.resolver.resolve_policy(p, &ent, &env, now).await;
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
            resolutions.insert(p.key.clone(), r);
        }
        let user = self.user_policies(&enabled).await;
        let glue: Vec<Arc<dyn GlueGenerator>> = self.plugins.glue.clone();
        let input = PlanInput {
            world: &world,
            analysis: &analysis,
            resolutions: &resolutions,
            glue: &glue,
            enabled: &enabled,
            data_plane: self.cfg.data_plane_endpoint(),
            traefik: self.cfg.traefik.route_attachment,
            unmapped: self.cfg.unmapped.action,
            user: &user,
            env: &env,
            now,
        };
        let compile_started = Instant::now();
        let mut plan = plan(&input, &mut self.resolver).await;
        self.metrics
            .compile_duration
            .get_or_create(&crate::metrics::KindLabels { kind: "POLICY" })
            .observe(compile_started.elapsed().as_secs_f64());
        if !self.leading() {
            return Ok(());
        }
        self.apply_glue(&mut plan).await;
        if !self.leading() {
            return Ok(());
        }
        self.publish(&plan).await?;
        self.last = Some(Last {
            analysis,
            resolutions,
            plan,
        });
        self.write_statuses(&world).await;
        self.target_conditions(&world).await;
        self.metrics
            .reconcile_duration
            .get_or_create(&KindResultLabels {
                kind: "full",
                result: "ok",
            })
            .observe(started.elapsed().as_secs_f64());
        Ok(())
    }

    async fn apply_glue(&mut self, plan: &mut Plan) {
        let res = self.resources();
        let enabled = self.enabled.1.clone();
        let mut kinds: Vec<ApiResource> = Vec::new();
        for g in &self.plugins.glue {
            if !enabled.contains(&g.gateway_kind()) {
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
        let mut existing: HashMap<(String, String, String, String), Option<String>> =
            HashMap::new();
        let lp = ListParams::default().labels(&format!(
            "{}={}",
            fastwaf_glue::names::LABEL_MANAGED_BY,
            fastwaf_glue::names::MANAGED_BY
        ));
        let mut listed_ok: HashSet<(String, String)> = HashSet::new();
        for ar in &kinds {
            let api: Api<DynamicObject> = Api::all_with(self.client.clone(), ar);
            match api.list(&lp).await {
                Ok(list) => {
                    listed_ok.insert((ar.api_version.clone(), ar.kind.clone()));
                    for mut o in list.items {
                        o.types = Some(kube::core::TypeMeta {
                            api_version: ar.api_version.clone(),
                            kind: ar.kind.clone(),
                        });
                        let hash = o.annotations().get(GLUE_HASH_ANNOTATION).cloned();
                        existing.insert(object_key(&o), hash);
                    }
                }
                Err(e) => tracing::debug!(kind = %ar.kind, error = %e, "listing glue failed"),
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
            let key = object_key(&o);
            desired.insert(key.clone());
            *counts
                .entry((group_kind_label(&key.0).to_owned(), key.1.clone()))
                .or_default() += 1;
            let hash = glue_hash(&o);
            if existing
                .get(&key)
                .is_some_and(|h| h.as_deref() == Some(hash.as_str()))
            {
                plan.glue_objects.push(o);
                continue;
            }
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
            if let Err(e) = api.patch(&key.3, &pp, &Patch::Apply(&o)).await {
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
            plan.glue_objects.push(o);
        }
        for key in existing.keys() {
            if desired.contains(key) || !listed_ok.contains(&(key.0.clone(), key.1.clone())) {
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
        let mut all = self.resolver.take_objects();
        let settings = SettingsIr {
            unmapped_action: self.cfg.unmapped.action,
            baseline_policy: plan.baseline,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
        };
        let settings_bytes = fastwaf_ir::to_canonical_vec(&settings)?;
        let settings_digest = Digest::sha256(&settings_bytes);
        let bindings_bytes = fastwaf_ir::to_canonical_vec(&plan.bindings)?;
        let bindings_digest = Digest::sha256(&bindings_bytes);
        let mut wanted: BTreeSet<Digest> = plan.bindings.policy_digests().copied().collect();
        wanted.insert(plan.baseline);
        let mut refs: BTreeSet<Digest> = BTreeSet::new();
        for d in &wanted {
            if let Some((_, bytes)) = all.get(d)
                && let Ok(ir) = serde_json::from_slice::<PolicyIr>(bytes)
            {
                refs.insert(ir.signatures.rule_set);
                refs.extend(ir.api);
            }
        }
        let mut objects: HashMap<Digest, Arc<[u8]>> = HashMap::new();
        let mut list: Vec<ObjectRef> = Vec::new();
        for d in wanted.iter().chain(refs.iter()) {
            if let Some((kind, bytes)) = all.remove(d) {
                list.push(ObjectRef {
                    digest: *d,
                    kind,
                    format: 1,
                    size: bytes.len() as u64,
                    plugin: None,
                });
                objects.insert(*d, bytes);
            }
        }
        list.push(ObjectRef {
            digest: settings_digest,
            kind: ObjectKind::Settings,
            format: 1,
            size: settings_bytes.len() as u64,
            plugin: None,
        });
        objects.insert(settings_digest, settings_bytes.into());
        if bindings_digest != settings_digest {
            list.push(ObjectRef {
                digest: bindings_digest,
                kind: ObjectKind::Bindings,
                format: 1,
                size: bindings_bytes.len() as u64,
                plugin: None,
            });
            objects.insert(bindings_digest, bindings_bytes.into());
        }
        list.sort_by_key(|a| a.digest);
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

    fn delivery(&self, contributions: &BTreeSet<Digest>) -> DeliveryState {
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
        for p in &world.policies {
            let status = {
                let delivery = |c: &BTreeSet<Digest>| self.delivery(c);
                let input = StatusInput {
                    controller_name: &self.cfg.controller_name,
                    analysis: &last.analysis,
                    resolutions: &last.resolutions,
                    plan: &last.plan,
                    delivery: &delivery,
                    now: now.clone(),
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

    async fn events_for(&mut self, p: &PolicyView, status: &FastWafPolicyStatus) {
        let mut current: BTreeMap<String, String> = BTreeMap::new();
        for a in &status.ancestors {
            for c in &a.conditions {
                if c.r#type == crate::status::ACCEPTED || c.r#type == crate::status::PROGRAMMED {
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
            let want = affected.get(&key).map(|ps| {
                let mut ps = ps.clone();
                ps.sort();
                ps.dedup();
                format!("affected by FastWafPolicy {}", ps.join(", "))
            });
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
                tracing::info!(epoch = status.epoch, "became leader");
            }
            (false, Some(_)) => {
                self.run = None;
                self.last = None;
                tracing::info!("lost leadership; stopped writing and pushing");
            }
            (false, None) => {}
        }
        Ok(())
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
    let edition = "community";
    let metrics = Arc::new(ControllerMetrics::new(edition));
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if options.serve_admin {
        serve_admin(
            cfg.listen.admin,
            Arc::new(AdminState {
                metrics: Arc::clone(&metrics),
                ready: Arc::clone(&ready),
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
    let config_maps = Stores {
        stores: namespaces
            .iter()
            .map(|ns| {
                let api: Api<PartialObjectMeta<ConfigMap>> = match ns {
                    Some(ns) => Api::namespaced(client.clone(), ns),
                    None => Api::all(client.clone()),
                };
                spawn_watch(
                    api,
                    watcher::Config::default(),
                    Arc::clone(&notify),
                    shutdown.clone(),
                    "configmaps",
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
    let watches = Watches {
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
        config_maps,
        pods,
    };
    tokio::select! {
        () = shutdown.cancelled() => return Ok(()),
        () = watches.ready() => {}
    }
    ready.store(true, std::sync::atomic::Ordering::Relaxed);
    tracing::info!("caches synced");

    let identity = leader::identity_for(&cfg.pod.name);
    let le = &cfg.leader_election;
    let timing = ElectionTiming {
        lease_duration: Duration::from_secs(le.lease_seconds),
        renew_deadline: Duration::from_secs(le.renew_seconds),
        retry_period: Duration::from_secs(le.retry_seconds),
    };
    let (tx, rx) = watch::channel(LeaderStatus::default());
    let leader_notify = Arc::clone(&notify);
    let on_change: Arc<dyn Fn(&LeaderStatus) + Send + Sync> = Arc::new(move |s: &LeaderStatus| {
        tracing::info!(leading = s.leading, epoch = s.epoch, "leadership changed");
        leader_notify.notify_one();
    });
    let lease_api: Api<Lease> = Api::namespaced(client.clone(), &cfg.pod.namespace);
    let election_stop = CancellationToken::new();
    let election = tokio::spawn(leader::run(
        lease_api,
        le.lease_name.clone(),
        Elector::new(identity.clone(), timing, SystemClock::default()),
        tx,
        election_stop.clone(),
        on_change,
    ));
    let limits = SourceLimits {
        max_document_bytes: cfg.sources.max_spec_bytes,
        ..SourceLimits::default()
    };
    let recorder = Recorder::new(
        client.clone(),
        Reporter {
            controller: FIELD_MANAGER.into(),
            instance: Some(cfg.pod.name.clone()),
        },
    );
    let mut ctl = Ctl {
        client: client.clone(),
        resolver: Resolver::new(plugins.clone(), builtin, limits),
        cfg: cfg.clone(),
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
        ready_pods: BTreeSet::new(),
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
            match ctl.reconcile().await {
                Ok(()) => {
                    ctl.metrics
                        .reconcile
                        .get_or_create(&KindResultLabels {
                            kind: "full",
                            result: "ok",
                        })
                        .inc();
                    next_full = Instant::now() + resync;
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
            () = notify.notified() => {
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
