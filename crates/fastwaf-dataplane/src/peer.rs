//! Services that plugins add to the internal listener (9444, contract §15.10) and the read-only
//! snapshot view they may use.
//!
//! A [`PeerService`] declares every gRPC method it serves together with the one
//! [`PeerIdentity`] allowed to call it; the listener's per-call authorization
//! (`fastwaf_snapshot::peer`) denies everything else before the service sees it. Community
//! registers none, so the Community listener serves the `SnapshotSink` only.
//!
//! [`SnapshotView`] is what a plugin may read about the applied snapshot: positions, object
//! references, the binding table with origins, the unmapped action and the operation catalogues.
//! It never exposes rule bodies, spec documents or extension configuration.

use std::sync::Arc;
use std::time::SystemTime;

use fastwaf_core::{Feature, PluginId, PluginRegistry, RouteKind};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::{RoutePolicyIr, UnmappedAction};
use fastwaf_snapshot::{EngineStore, PeerExtra};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::registry::Registry;
use tonic::service::RoutesBuilder;

pub use fastwaf_snapshot::PeerIdentity;

use crate::config::DataPlaneConfig;
use crate::live::LiveTap;
use crate::metrics::{ExporterLabels, Metrics};
use crate::sink::PodIdentity;

/// What a plugin service gets when the listener starts.
#[derive(Clone)]
pub struct PeerContext {
    /// The pod.
    pub pod: PodIdentity,
    /// When this process started (the incarnation with the pod UID).
    pub process_start: SystemTime,
    /// Data-plane version.
    pub version: &'static str,
    /// `community` or `enterprise`.
    pub edition: &'static str,
    /// Registered plugins as advertised to the controller.
    pub plugins: Vec<PluginId>,
    /// The applied snapshot, read-only.
    pub snapshot: SnapshotView,
    /// The plugin's object from `plugins.<id>` of the data-plane configuration.
    pub config: Option<serde_json::Value>,
    /// `fastwaf_audit_dropped_total{exporter="<id with _ for ->"}`.
    pub audit_dropped: Counter,
    /// `shutdown.drainSeconds`.
    pub drain_seconds: u64,
    /// Every decision as it is made, for a service that lets operators watch.
    pub live: LiveTap,
}

impl std::fmt::Debug for PeerContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerContext")
            .field("pod", &self.pod)
            .field("edition", &self.edition)
            .finish_non_exhaustive()
    }
}

/// A plugin service on the internal listener.
pub trait PeerService: Send + Sync + 'static {
    /// Plugin id (a key of `plugins` in the data-plane configuration).
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Every method path (`/<package>.<Service>/<Method>`) and the identity allowed to call it.
    fn methods(&self) -> &[(&'static str, PeerIdentity)];
    /// Adds the gRPC services; called once when the listener starts.
    fn routes(&self, ctx: &PeerContext, routes: &mut RoutesBuilder);
    /// Registers the plugin's metric families on the data plane's `/metrics`. The default
    /// registers none.
    fn register_metrics(&self, registry: &mut Registry) {
        let _ = registry;
    }
    /// The CA of `identity` changed: close that identity's open streams so they reconnect
    /// under the new trust. The default does nothing.
    fn trust_changed(&self, identity: PeerIdentity) {
        let _ = identity;
    }
}

/// What the internal listener serves for `services`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn listener_extras(
    services: &[Arc<dyn PeerService>],
    pod: &PodIdentity,
    process_start: SystemTime,
    edition: &'static str,
    registry: &PluginRegistry,
    store: &Arc<EngineStore>,
    metrics: &Metrics,
    cfg: &DataPlaneConfig,
    live: &LiveTap,
) -> Vec<PeerExtra> {
    services
        .iter()
        .map(|svc| {
            let ctx = PeerContext {
                pod: pod.clone(),
                process_start,
                version: env!("CARGO_PKG_VERSION"),
                edition,
                plugins: registry.plugin_ids(),
                snapshot: SnapshotView::new(Arc::clone(store)),
                config: cfg.plugins.get(svc.id()).cloned(),
                audit_dropped: metrics
                    .audit_dropped
                    .get_or_create(&ExporterLabels {
                        exporter: svc.id().replace('-', "_"),
                    })
                    .clone(),
                drain_seconds: cfg.shutdown.drain_seconds,
                live: live.clone(),
            };
            let routes_svc = Arc::clone(svc);
            let trust_svc = Arc::clone(svc);
            PeerExtra {
                methods: svc.methods().to_vec(),
                add_routes: Arc::new(move |b| routes_svc.routes(&ctx, b)),
                on_trust_change: Some(Arc::new(move |id| trust_svc.trust_changed(id))),
            }
        })
        .collect()
}

/// Applied snapshot position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSummary {
    /// Controller epoch.
    pub epoch: u64,
    /// Sequence within the epoch.
    pub sequence: u64,
    /// Manifest digest.
    pub digest: String,
    /// When this process applied it.
    pub applied_at: Option<SystemTime>,
    /// Object references.
    pub objects: Vec<ObjectSummary>,
}

/// One object reference of the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSummary {
    /// Digest.
    pub digest: String,
    /// Kind (`POLICY`, `RULESET`, ...).
    pub kind: String,
    /// Format version.
    pub format: u32,
    /// Size in bytes.
    pub size: u64,
}

/// One binding of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingSummary {
    /// Reference as in the audit event (`httproute/shop/orders/rule/0`, `middleware/shop/x`).
    pub reference: String,
    /// `route` or `glue`.
    pub kind: &'static str,
    /// Effective policy name (`<ns>/<name>` of the most specific origin).
    pub policy: String,
    /// Effective policy digest.
    pub policy_digest: String,
    /// Contributing policies with their generations.
    pub origins: Vec<(String, i64)>,
    /// API model digests of the effective policy.
    pub api_model_digests: Vec<String>,
}

/// One operation of an API model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationSummary {
    /// Method.
    pub method: String,
    /// Path template.
    pub path_template: String,
    /// Operation id.
    pub operation_id: String,
}

/// One API model and its operation catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiModelSummary {
    /// Digest.
    pub digest: String,
    /// Spec source names.
    pub source: String,
    /// Operations.
    pub operations: Vec<OperationSummary>,
}

/// Read-only view of the applied snapshot for plugins.
#[derive(Clone)]
pub struct SnapshotView {
    store: Arc<EngineStore>,
    applied_at: Arc<std::sync::Mutex<Option<(u64, SystemTime)>>>,
}

impl std::fmt::Debug for SnapshotView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotView").finish_non_exhaustive()
    }
}

fn policy_name(p: &CompiledPolicy) -> String {
    p.ir.origins
        .first()
        .map_or_else(|| "unmapped".to_owned(), |o| o.key.to_string())
}

fn route_ref(kind: RouteKind, namespace: &str, name: &str, rule: Option<u32>) -> String {
    let k = match kind {
        RouteKind::HttpRoute => "httproute",
        RouteKind::GrpcRoute => "grpcroute",
    };
    match rule {
        Some(r) => format!("{k}/{namespace}/{name}/rule/{r}"),
        None => format!("{k}/{namespace}/{name}"),
    }
}

impl SnapshotView {
    /// A view over the store.
    pub fn new(store: Arc<EngineStore>) -> Self {
        SnapshotView {
            store,
            applied_at: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn applied_at(&self, generation: u64) -> SystemTime {
        let mut g = self
            .applied_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *g {
            Some((gen_seen, at)) if gen_seen == generation => at,
            _ => {
                let now = SystemTime::now();
                *g = Some((generation, now));
                now
            }
        }
    }

    /// The applied snapshot's position and objects; `None` before the first snapshot.
    pub fn summary(&self) -> Option<SnapshotSummary> {
        let s = self.store.load()?;
        let generation = self.store.stats().generation;
        Some(SnapshotSummary {
            epoch: s.manifest.epoch,
            sequence: s.manifest.sequence,
            digest: s.manifest.digest.to_string(),
            applied_at: Some(self.applied_at(generation)),
            objects: s
                .manifest
                .objects
                .iter()
                .map(|o| ObjectSummary {
                    digest: o.digest.to_string(),
                    kind: serde_json::to_value(o.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    format: o.format,
                    size: o.size,
                })
                .collect(),
        })
    }

    /// The binding table.
    pub fn bindings(&self) -> Vec<BindingSummary> {
        let Some(s) = self.store.load() else {
            return Vec::new();
        };
        let mk = |reference: String, kind: &'static str, digest: &fastwaf_core::Digest| {
            let p = s.policies.get(digest);
            BindingSummary {
                reference,
                kind,
                policy: p.map(|p| policy_name(p)).unwrap_or_default(),
                policy_digest: digest.to_string(),
                origins: p
                    .map(|p| {
                        p.ir.origins
                            .iter()
                            .map(|o| (o.key.to_string(), o.generation))
                            .collect()
                    })
                    .unwrap_or_default(),
                api_model_digests: p
                    .and_then(|p| p.ir.api)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default(),
            }
        };
        let mut out: Vec<BindingSummary> = s
            .bindings
            .routes
            .iter()
            .map(|r| {
                mk(
                    route_ref(r.kind, &r.namespace, &r.name, r.rule),
                    "route",
                    &r.policy,
                )
            })
            .collect();
        out.extend(
            s.bindings
                .glue
                .iter()
                .flat_map(|g| &g.envoy_routes)
                .filter_map(|e| match (&e.route, &e.policy) {
                    (Some(r), RoutePolicyIr::Policy(p)) => Some(mk(
                        route_ref(r.kind, &r.namespace, &r.name, r.rule),
                        "route",
                        p,
                    )),
                    _ => None,
                }),
        );
        out.extend(s.bindings.glue.iter().filter_map(|g| {
            Some(mk(
                format!(
                    "{}/{}/{}",
                    g.glue_kind.to_ascii_lowercase(),
                    g.namespace,
                    g.name
                ),
                "glue",
                g.policy.as_ref()?,
            ))
        }));
        out
    }

    /// The unmapped action (`baseline`, `failClosed`, `allow`) and the baseline policy digest.
    pub fn unmapped(&self) -> Option<(&'static str, String)> {
        let s = self.store.load()?;
        let action = match s.bindings.unmapped.action {
            UnmappedAction::Baseline => "baseline",
            UnmappedAction::FailClosed => "failClosed",
            UnmappedAction::Allow => "allow",
        };
        Some((action, s.unmapped.digest.to_string()))
    }

    /// Every API model of the bound policies with its operation catalogue.
    pub fn api_models(&self) -> Vec<ApiModelSummary> {
        let Some(s) = self.store.load() else {
            return Vec::new();
        };
        let mut out: Vec<ApiModelSummary> = Vec::new();
        for p in s.policies.values().chain(std::iter::once(&s.unmapped)) {
            let (Some(digest), Some(api)) = (p.ir.api, p.api.as_ref()) else {
                continue;
            };
            let digest = digest.to_string();
            if out.iter().any(|m| m.digest == digest) {
                continue;
            }
            out.push(ApiModelSummary {
                digest,
                source: String::new(),
                operations: api
                    .operations
                    .iter()
                    .map(|o| OperationSummary {
                        method: o.method.as_str().to_owned(),
                        path_template: o.template.clone(),
                        operation_id: o.id.clone(),
                    })
                    .collect(),
            });
        }
        out.sort_by(|a, b| a.digest.cmp(&b.digest));
        out
    }
}
