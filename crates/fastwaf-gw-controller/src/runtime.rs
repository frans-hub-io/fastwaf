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

use crate::metrics::{ControllerMetrics, override_series};
use crate::model::{
    BrokerPolicyView, ClassView, FASTWAF_GROUP, GATEWAY_GROUP, GatewayView, GrantView,
    ListenerOverrideView, ListenerPolicyView, RouteView, SecretView, ServiceView,
};
use crate::plan::{
    CONTROLLER_NAME, DataPlaneObservation, GatewayPlan, GatewaySnapshotInput, GwWorld, NsName,
    PolicyKind, RouteKey, plan_class, plan_gateway, plan_policy_statuses,
};
use crate::provision::{self, GATEWAY_HASH_LABEL, MANAGED_BY, PROXY_NAME};
use crate::rbac::{LEASE, STATE_CONFIG_MAP};
use crate::status::{RouteParentStatusPatch, render_route_status};
use crate::{GatewayControllerConfig, rbac};

/// Field manager of every write.
const FIELD_MANAGER: &str = "fastwaf-gateway-controller";
/// Annotation on the Gateway API CRDs naming the bundle.
const BUNDLE_ANNOTATION: &str = "gateway.networking.k8s.io/bundle-version";
/// How often the leader re-plans without a watch event (pusher status, pod readiness).
const TICK: Duration = Duration::from_secs(2);
/// Provisioned objects are re-applied at least this often.
const REAPPLY: Duration = Duration::from_secs(300);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Fills template settings that `fastwaf gateway controller` has no flag for from the
/// environment, then from defaults.
pub(crate) fn with_env_defaults(mut cfg: GatewayControllerConfig) -> GatewayControllerConfig {
    let ns = cfg.namespace.clone();
    let t = &mut cfg.dataplane;
    if t.tls_secret.is_empty() {
        t.tls_secret = env("FASTWAF_GATEWAY_PROXY_TLS_SECRET")
            .unwrap_or_else(|| "fastwaf-gateway-proxy-tls".into());
    }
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
    cfg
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
    secrets: Vec<Store<Secret>>,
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
        for s in &self.secrets {
            let _ = s.wait_until_ready().await;
        }
        let _ = self.pods.wait_until_ready().await;
        let _ = self.deployments.wait_until_ready().await;
        let _ = self.network_policies.wait_until_ready().await;
        let _ = self.pdbs.wait_until_ready().await;
    }
}

fn to_value<T: serde::Serialize>(o: &T) -> Value {
    serde_json::to_value(o).unwrap_or(Value::Null)
}

fn secret_view(s: &Secret) -> Option<SecretView> {
    let data = s.data.as_ref()?;
    Some(SecretView {
        key: NsName::new(s.namespace()?, s.name_any()),
        uid: s.uid().unwrap_or_default(),
        resource_version: s.resource_version().unwrap_or_default(),
        type_: s.type_.clone().unwrap_or_default(),
        cert_pem: data.get("tls.crt").map(|b| b.0.clone()).unwrap_or_default(),
        key_pem: data.get("tls.key").map(|b| b.0.clone()).unwrap_or_default(),
    })
}

fn pod_ready(p: &Pod) -> bool {
    p.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| cs.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
}

struct GwPusher {
    pusher: SnapshotPusher,
    sequence: u64,
    published: Option<BTreeSet<Digest>>,
    error: Option<String>,
}

struct Leading {
    epoch: u64,
    salt_key: Vec<u8>,
    pushers: HashMap<NsName, GwPusher>,
    applied: HashMap<(String, String), (Value, Instant)>,
    events: HashSet<(String, String, String, String)>,
}

struct Ctl {
    client: Client,
    cfg: GatewayControllerConfig,
    watches: Watches,
    identity: String,
    tls: Option<Result<ClientTls, String>>,
    bundle: (Option<String>, Option<Instant>),
    leading: Option<Leading>,
    recorder: Recorder,
    metrics: Arc<ControllerMetrics>,
}

impl Ctl {
    fn tls(&mut self) -> Result<ClientTls, String> {
        if self.tls.is_none() {
            self.tls = Some(
                ClientTls::new(
                    self.cfg.snapshot_tls.clone(),
                    self.cfg.dataplane.proxy_san.clone(),
                    fastwaf_snapshot::tls::DEFAULT_RELOAD_INTERVAL,
                )
                .map_err(|e| format!("snapshot client TLS: {e}")),
            );
        }
        match self.tls.as_ref() {
            Some(Ok(t)) => Ok(t.clone()),
            Some(Err(e)) => Err(e.clone()),
            None => Err("snapshot client TLS not loaded".into()),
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
        for store in &w.secrets {
            for s in store.state() {
                if let Some(v) = secret_view(&s) {
                    world.secrets.insert(v.key.clone(), v);
                }
            }
        }
        let pods = w.pods.state();
        for key in world.our_gateways() {
            let hash = provision::hash10(&key);
            let name = provision::object_name(&key);
            let mut obs = DataPlaneObservation::default();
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

    fn pod_endpoints(&self, key: &NsName) -> Vec<PodEndpoint> {
        let hash = provision::hash10(key);
        self.watches
            .pods
            .state()
            .iter()
            .filter(|p| p.labels().get(GATEWAY_HASH_LABEL) == Some(&hash))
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
        let world = self.world(&leading, bundle);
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

    async fn provision(&self, leading: &mut Leading, plans: &[(NsName, GatewayPlan)]) {
        let ns = &self.cfg.namespace;
        let mut wanted: HashSet<(String, String)> = HashSet::new();
        for (_, plan) in plans {
            let Some(p) = &plan.provision else { continue };
            for obj in p.objects() {
                let kind = obj["kind"].as_str().unwrap_or_default().to_owned();
                let key = (kind.clone(), p.name.clone());
                wanted.insert(key.clone());
                let present =
                    match kind.as_str() {
                        "Deployment" => self
                            .watches
                            .deployments
                            .state()
                            .iter()
                            .any(|o| o.name_any() == p.name),
                        "Service" => self.watches.services.state().iter().any(|o| {
                            o.name_any() == p.name && o.namespace().as_deref() == Some(ns)
                        }),
                        "NetworkPolicy" => self
                            .watches
                            .network_policies
                            .state()
                            .iter()
                            .any(|o| o.name_any() == p.name),
                        "PodDisruptionBudget" => self
                            .watches
                            .pdbs
                            .state()
                            .iter()
                            .any(|o| o.name_any() == p.name),
                        _ => false,
                    };
                let fresh = leading
                    .applied
                    .get(&key)
                    .is_some_and(|(v, t)| v == obj && t.elapsed() < REAPPLY);
                if present && fresh {
                    continue;
                }
                match apply(&self.client, ns, obj).await {
                    Ok(()) => {
                        leading.applied.insert(key, (obj.clone(), Instant::now()));
                    }
                    Err(e) => {
                        tracing::warn!(kind = %kind, name = %p.name, error = %e, "apply failed")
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
        let tls = self.tls();
        for (key, plan) in plans.iter() {
            let Some(input) = &plan.snapshot else {
                continue;
            };
            let tls = match &tls {
                Ok(t) => t.clone(),
                Err(e) => {
                    tracing::warn!(error = %e, "cannot push snapshots");
                    continue;
                }
            };
            let epoch = leading.epoch;
            let gp = leading.pushers.entry(key.clone()).or_insert_with(|| {
                let mut pc = PusherConfig::new(epoch);
                pc.formats = vec![fastwaf_snapshot::manifest::GATEWAY_MANIFEST_FORMAT];
                GwPusher {
                    pusher: SnapshotPusher::new(pc, tls),
                    sequence: 0,
                    published: None,
                    error: None,
                }
            });
            gp.pusher.set_pods(self.pod_endpoints(key));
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

async fn apply(client: &Client, namespace: &str, obj: &Value) -> anyhow::Result<()> {
    let api_version = obj["apiVersion"].as_str().unwrap_or_default();
    let kind = obj["kind"].as_str().unwrap_or_default();
    let name = obj["metadata"]["name"].as_str().unwrap_or_default();
    let (group, version) = match api_version.split_once('/') {
        Some((g, v)) => (g, v),
        None => ("", api_version),
    };
    let ar = ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind));
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &ar);
    api.patch(
        name,
        &PatchParams::apply(FIELD_MANAGER).force(),
        &Patch::Apply(obj),
    )
    .await?;
    Ok(())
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
        secrets: cfg
            .gateway_namespaces
            .iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|gns| {
                spawn_watch(
                    Api::<Secret>::namespaced(client.clone(), gns),
                    watcher::Config::default().fields("type=kubernetes.io/tls"),
                    n(),
                    s(),
                    "secrets",
                )
            })
            .collect(),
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
        tls: None,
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
                ctl.leading = Some(Leading {
                    epoch: st.epoch,
                    salt_key,
                    pushers: HashMap::new(),
                    applied: HashMap::new(),
                    events: HashSet::new(),
                });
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
        });
        assert_eq!(cfg.dataplane.replicas, 2);
        assert_eq!(cfg.dataplane.service_type, "LoadBalancer");
        assert!(cfg.dataplane.proxy_san.ends_with(".fastwaf-system.svc"));
        assert!(!cfg.dataplane.controller_pod_labels.is_empty());
    }
}
