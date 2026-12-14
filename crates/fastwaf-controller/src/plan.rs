//! One reconcile's desired state: effective policies, the binding table (§7.2), gateway glue
//! (§7.3–7.7) and per-ancestor contributions and issues for status (§5.4, §6.5).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use fastwaf_core::{BindingKey, Diagnostic, Digest, GatewayKind, PolicyKey, RouteKind};
use fastwaf_glue::istio::{GatewayFilterEntry, gateway_envoy_filter};
use fastwaf_glue::{
    DataPlaneEndpoint, GatewayGlueInput, GlueError, GlueGenerator, GlueInput, GlueSettings,
    GlueTarget, GrantFrom, PolicyRef, RouteRef, TargetKind, TargetRef, UserListenerPolicy,
    glue_name, reference_grants, truncate_name,
};
use fastwaf_ir::{
    BindingTableIr, ForwardSource, GlueBindingIr, Level, PolicyIr, RouteBindingIr, SettingsIr,
    TestModeIr, UnmappedAction, UnmappedBindingIr,
};
use fastwaf_snapshot::{ObjectKind, ObjectRef};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::core::DynamicObject;
use serde_json::Value;

use crate::analyze::{Analysis, Anchor, AttachKey, TargetResult};
use crate::build::{
    Effective, FetchEnv, Objects, PolicyResolution, Resolver, serving_chain, summarize,
};
use crate::config::RouteAttachment;
use crate::crd::ParentReference;
use crate::failopen::{Bound, FailOpenExtension};
use crate::model::{GATEWAY_GROUP, NsName, RouteKey, World, kind_str};

/// A reason that keeps `fastwaf.franshub.io/Programmed` False for an ancestor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Issue {
    /// Condition reason.
    pub reason: &'static str,
    /// Message.
    pub message: String,
}

/// User-owned gateway-level objects found on Gateways (EG ClientTrafficPolicy, kgateway
/// ListenerPolicy, EG BackendTrafficPolicy).
#[derive(Clone, Debug, Default)]
pub struct UserPolicies {
    /// User listener policy per Gateway.
    pub listener: BTreeMap<NsName, UserListenerPolicy>,
    /// Gateways with a user BackendTrafficPolicy.
    pub backend_traffic: BTreeSet<NsName>,
    /// User kgateway `GatewayExtension`s and `TrafficPolicy` objects (fail-open check).
    pub kgateway: crate::failopen::UserExtensions,
}

/// User-owned gateway-level kinds the controller reads: gateway kind, `apiVersion`, kind, JSON
/// pointer of the listener buffer limit, and whether it is a listener policy.
pub const USER_POLICY_KINDS: [(GatewayKind, &str, &str, &str, bool); 3] = [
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

impl UserPolicies {
    /// Records the Gateway targets of user objects of one [`USER_POLICY_KINDS`] kind.
    pub fn scan(
        &mut self,
        list: impl IntoIterator<Item = DynamicObject>,
        buffer_ptr: &str,
        listener: bool,
    ) {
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
                        Value::Number(n) => n.as_u64(),
                        Value::String(s) => crate::crd::parse_quantity(s),
                        _ => None,
                    });
                    self.listener.insert(
                        key,
                        UserListenerPolicy {
                            namespace: ns.clone(),
                            name: o.metadata.name.clone().unwrap_or_default(),
                            buffer_limit_bytes: limit,
                        },
                    );
                } else {
                    self.backend_traffic.insert(key);
                }
            }
        }
    }
}

/// Inputs of [`plan`].
pub struct PlanInput<'a> {
    /// Watched objects.
    pub world: &'a World,
    /// Targets, winners, attachments.
    pub analysis: &'a Analysis,
    /// Per-policy resolution.
    pub resolutions: &'a BTreeMap<PolicyKey, PolicyResolution>,
    /// Glue generators.
    pub glue: &'a [Arc<dyn GlueGenerator>],
    /// Gateway kinds whose integration is on (config and CRD presence).
    pub enabled: &'a BTreeSet<GatewayKind>,
    /// Data-plane Service.
    pub data_plane: DataPlaneEndpoint,
    /// Traefik attachment mode.
    pub traefik: RouteAttachment,
    /// Unmapped action.
    pub unmapped: UnmappedAction,
    /// User-owned gateway-level objects.
    pub user: &'a UserPolicies,
    /// Fetch environment.
    pub env: &'a FetchEnv,
    /// Now.
    pub now: DateTime<Utc>,
    /// Ceiling for route-level contributions to a Gateway's buffer when the Gateway's own policy
    /// sets no `overrides.bodyLimits.maxBodyBytes` (`maxTenantBodyBytes`).
    pub max_tenant_body_bytes: u64,
}

/// Traefik patch mode: Middlewares (and rule selections) to attach per HTTPRoute.
type PatchTargets = BTreeMap<RouteKey, Vec<(String, Option<Vec<u32>>)>>;
/// Routes (and rule selections) covered by a policy, per gateway kind.
type CoveredRoutes = BTreeMap<GatewayKind, Vec<(RouteKey, Option<Vec<u32>>)>>;

/// The desired state.
#[derive(Clone, Debug)]
pub struct Plan {
    /// Effective policies by contributing chain.
    pub effective: BTreeMap<Vec<(Level, PolicyKey)>, Effective>,
    /// Merged policies that failed, blamed on their most specific contributor.
    pub merge_errors: BTreeMap<PolicyKey, Vec<String>>,
    /// Binding table.
    pub bindings: BindingTableIr,
    /// Baseline policy.
    pub baseline: Digest,
    /// `POLICY` digests each policy contributes to, per ancestor.
    pub contributions: BTreeMap<PolicyKey, BTreeMap<ParentReference, BTreeSet<Digest>>>,
    /// Programmed blockers per policy and ancestor.
    pub issues: BTreeMap<PolicyKey, BTreeMap<ParentReference, BTreeSet<Issue>>>,
    /// Warnings per policy (status, events).
    pub warnings: BTreeMap<PolicyKey, Vec<String>>,
    /// Ancestors per policy with the targets behind each.
    pub ancestors: BTreeMap<PolicyKey, BTreeMap<ParentReference, Vec<TargetResult>>>,
    /// Glue objects to apply.
    pub glue_objects: Vec<DynamicObject>,
    /// Traefik patch mode: HTTPRoute patches.
    pub route_patches: Vec<DynamicObject>,
    /// Gateways with at least one policy, by kind (target conditions, metrics).
    pub gateways: BTreeMap<NsName, Option<GatewayKind>>,
    /// User kgateway extensions that send traffic to the data plane fail-open.
    pub fail_open_extensions: Vec<FailOpenExtension>,
    /// `GatewayFailMode` condition messages per policy and Gateway.
    pub fail_mode: BTreeMap<PolicyKey, BTreeMap<NsName, Vec<String>>>,
    /// `RoutePolicies` condition messages per Gateway-owner policy and ancestor: routes
    /// served without their route-level policies because the merge failed.
    pub merge_fallbacks: BTreeMap<PolicyKey, BTreeMap<ParentReference, Vec<String>>>,
}

impl Plan {
    /// A plan with nothing in it.
    pub fn empty() -> Self {
        let placeholder = Digest::sha256(b"");
        Plan {
            effective: BTreeMap::new(),
            merge_errors: BTreeMap::new(),
            bindings: BindingTableIr {
                routes: Vec::new(),
                glue: Vec::new(),
                unmapped: UnmappedBindingIr {
                    action: UnmappedAction::Baseline,
                    policy: None,
                },
            },
            baseline: placeholder,
            contributions: BTreeMap::new(),
            issues: BTreeMap::new(),
            warnings: BTreeMap::new(),
            ancestors: BTreeMap::new(),
            glue_objects: Vec::new(),
            route_patches: Vec::new(),
            gateways: BTreeMap::new(),
            fail_open_extensions: Vec::new(),
            fail_mode: BTreeMap::new(),
            merge_fallbacks: BTreeMap::new(),
        }
    }
}

/// What one snapshot holds: the installation objects and every object the bound policies and
/// the baseline reference, listed by digest (manifest order).
#[derive(Clone, Debug)]
pub struct SnapshotContents {
    /// `SETTINGS` digest.
    pub settings: Digest,
    /// `BINDINGS` digest.
    pub bindings: Digest,
    /// Manifest object list, sorted by digest.
    pub list: Vec<ObjectRef>,
    /// Object bytes by digest.
    pub objects: HashMap<Digest, Arc<[u8]>>,
}

impl Plan {
    /// Takes from `all` (the resolver's objects of this pass) what the snapshot of this plan
    /// needs: every bound `POLICY`, the baseline, the rule sets, API models and extensions
    /// they reference, plus the `SETTINGS` and `BINDINGS` objects.
    pub fn snapshot_contents(
        &self,
        all: &mut Objects,
        unmapped: UnmappedAction,
    ) -> anyhow::Result<SnapshotContents> {
        let settings = SettingsIr {
            unmapped_action: unmapped,
            baseline_policy: self.baseline,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
        };
        let settings_bytes = fastwaf_ir::to_canonical_vec(&settings)?;
        let settings_digest = Digest::sha256(&settings_bytes);
        let bindings_bytes = fastwaf_ir::to_canonical_vec(&self.bindings)?;
        let bindings_digest = Digest::sha256(&bindings_bytes);
        let mut wanted: BTreeSet<Digest> = self.bindings.policy_digests().copied().collect();
        wanted.insert(self.baseline);
        let mut refs: BTreeSet<Digest> = BTreeSet::new();
        let mut plugins: HashMap<Digest, String> = HashMap::new();
        for d in &wanted {
            if let Some((_, bytes)) = all.get(d)
                && let Ok(ir) = serde_json::from_slice::<PolicyIr>(bytes)
            {
                refs.insert(ir.signatures.rule_set);
                refs.extend(ir.api);
                for e in &ir.extensions {
                    refs.insert(e.digest);
                    plugins.insert(e.digest, e.plugin.clone());
                }
            }
        }
        let mut objects: HashMap<Digest, Arc<[u8]>> = HashMap::new();
        let mut list: Vec<ObjectRef> = Vec::new();
        for d in wanted.iter().chain(refs.iter()) {
            if let Some((kind, bytes)) = all.remove(d) {
                let plugin = if kind == ObjectKind::Extension {
                    plugins.get(d).cloned()
                } else {
                    None
                };
                list.push(ObjectRef {
                    digest: *d,
                    kind,
                    format: 1,
                    size: bytes.len() as u64,
                    plugin,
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
        Ok(SnapshotContents {
            settings: settings_digest,
            bindings: bindings_digest,
            list,
            objects,
        })
    }
}

/// `Gateway` ancestor reference.
pub fn gateway_ref(g: &NsName, section: Option<&str>) -> ParentReference {
    ParentReference {
        group: Some(GATEWAY_GROUP.into()),
        kind: Some("Gateway".into()),
        namespace: Some(g.0.clone()),
        name: g.1.clone(),
        section_name: section.map(str::to_owned),
    }
}

fn route_ref(r: &RouteKey) -> ParentReference {
    ParentReference {
        group: Some(GATEWAY_GROUP.into()),
        kind: Some(kind_str(r.kind).into()),
        namespace: Some(r.namespace.clone()),
        name: r.name.clone(),
        section_name: None,
    }
}

/// One effective policy's share of a Gateway's gateway-level glue.
#[derive(Clone, Debug)]
struct GatewayContribution {
    /// The most specific contributor.
    blame: PolicyKey,
    /// The most specific route-level contributor that sets `bodyLimits.maxBodyBytes`.
    tenant_body: Option<PolicyKey>,
    /// Gateway-facing settings.
    settings: GlueSettings,
}

/// True when the serving generation of `key` sets `bodyLimits.maxBodyBytes` in `defaults` or
/// `overrides`.
fn sets_max_body(resolutions: &BTreeMap<PolicyKey, PolicyResolution>, key: &PolicyKey) -> bool {
    let Some(rp) = resolutions.get(key).and_then(|r| r.serving.as_ref()) else {
        return false;
    };
    [&rp.spec.defaults, &rp.spec.overrides]
        .into_iter()
        .flatten()
        .any(|s| {
            s.body_limits
                .as_ref()
                .is_some_and(|b| b.max_body_bytes.is_some())
        })
}

struct Planner<'a, 'r> {
    input: &'a PlanInput<'a>,
    resolver: &'r mut Resolver,
    plan: Plan,
    /// Glue settings of effective policies per (policy, gateway kind).
    settings: BTreeMap<(PolicyKey, GatewayKind), Vec<GlueSettings>>,
    /// First effective digest per (policy, gateway kind) and overall.
    primary: BTreeMap<(PolicyKey, Option<GatewayKind>), Digest>,
    /// Glue settings of effective policies per Gateway: the most specific contributor (blamed
    /// for the settings), the most specific route-level contributor that sets
    /// `bodyLimits.maxBodyBytes` (if any), and the settings.
    per_gateway: BTreeMap<NsName, Vec<GatewayContribution>>,
    failed: BTreeSet<Vec<(Level, PolicyKey)>>,
    kinds: HashMap<NsName, Result<Arc<dyn GlueGenerator>, Issue>>,
}

impl Planner<'_, '_> {
    fn issue(
        &mut self,
        p: &PolicyKey,
        anc: ParentReference,
        reason: &'static str,
        message: String,
    ) {
        self.plan
            .issues
            .entry(p.clone())
            .or_default()
            .entry(anc)
            .or_default()
            .insert(Issue { reason, message });
    }

    fn warn(&mut self, p: &PolicyKey, message: String) {
        let w = self.plan.warnings.entry(p.clone()).or_default();
        if !w.contains(&message) {
            w.push(message);
        }
    }

    fn generator(&mut self, g: &NsName) -> Result<Arc<dyn GlueGenerator>, Issue> {
        if let Some(r) = self.kinds.get(g) {
            return r.clone();
        }
        let w = self.input.world;
        let r = (|| {
            let gw = w.gateways.get(g).ok_or_else(|| Issue {
                reason: "GatewayUnsupported",
                message: "Gateway not found".into(),
            })?;
            let controller = w.controller_of(g).ok_or_else(|| Issue {
                reason: "GatewayUnsupported",
                message: format!("GatewayClass {} not found", gw.class),
            })?;
            let generator = self
                .input
                .glue
                .iter()
                .find(|x| x.controller_names().contains(&controller))
                .ok_or_else(|| Issue {
                    reason: "GatewayUnsupported",
                    message: format!("no FastWAF integration for controllerName {controller}"),
                })?;
            if !self.input.enabled.contains(&generator.gateway_kind()) {
                return Err(Issue {
                    reason: "GatewayUnsupported",
                    message: format!(
                        "{} integration is off (gateways setting or missing CRDs)",
                        generator.gateway_kind().as_str()
                    ),
                });
            }
            Ok(Arc::clone(generator))
        })();
        self.kinds.insert(g.clone(), r.clone());
        r
    }

    fn kind_of(&mut self, g: &NsName) -> Option<GatewayKind> {
        self.generator(g).ok().map(|x| x.gateway_kind())
    }

    /// The effective policy of a chain. When the merge of the whole serving chain fails, the
    /// most specific layers are dropped one at a time until a merge succeeds: a route-level
    /// policy that cannot merge with the Gateway owner's policies never takes the route out of
    /// those policies (the route keeps the owner's `defaults` and `overrides`).
    async fn effective(&mut self, chain: &[(Level, PolicyKey)]) -> Option<Effective> {
        let serving = serving_chain(chain, self.input.resolutions);
        let key: Vec<(Level, PolicyKey)> =
            serving.iter().map(|(l, rp)| (*l, rp.key.clone())).collect();
        for n in (1..=key.len()).rev() {
            if let Some(e) = Box::pin(self.effective_exact(&key[..n])).await {
                return Some(e);
            }
        }
        None
    }

    /// The merge of exactly the serving chain `key` (no fallback); failures are recorded on
    /// the most specific member.
    async fn effective_exact(&mut self, key: &[(Level, PolicyKey)]) -> Option<Effective> {
        if let Some(e) = self.plan.effective.get(key) {
            return Some(e.clone());
        }
        if self.failed.contains(key) {
            return None;
        }
        let owned: Vec<(Level, crate::build::ResolvedPolicy)> = key
            .iter()
            .filter_map(|(l, k)| {
                self.input
                    .resolutions
                    .get(k)
                    .and_then(|r| r.serving.as_ref())
                    .map(|rp| (*l, rp.clone()))
            })
            .collect();
        let refs: Vec<(Level, &crate::build::ResolvedPolicy)> =
            owned.iter().map(|(l, rp)| (*l, rp)).collect();
        let chain_s = key
            .iter()
            .map(|(_, k)| format!("{}/{}", k.namespace, k.name))
            .collect::<Vec<_>>()
            .join(" + ");
        let blame = key.last().map(|(_, k)| k.clone());
        let failure = match self
            .resolver
            .effective(&refs, self.input.env, self.input.now)
            .await
        {
            Ok((eff, ir, warnings)) => {
                if let Some(b) = &blame {
                    for w in warnings {
                        self.warn(b, w.to_string());
                    }
                }
                let checks = self.resolver.compile_checks(vec![(eff.digest, ir)]).await;
                match checks.get(&eff.digest) {
                    Some(Err(d)) => d.clone(),
                    other => {
                        if let (Some(b), Some(Ok(ws))) = (&blame, other) {
                            for w in ws {
                                self.warn(b, w.to_string());
                            }
                        }
                        self.plan.effective.insert(key.to_vec(), eff.clone());
                        return Some(eff);
                    }
                }
            }
            Err(d) => d,
        };
        if let Some(b) = blame {
            self.plan
                .merge_errors
                .entry(b)
                .or_default()
                .push(summarize(&format!("merged policy {chain_s}"), &failure));
        }
        self.failed.insert(key.to_vec());
        None
    }

    /// Records, on the Gateway-owner policies that serve a route without its route-level
    /// policies (their merge failed), which route and policies were left out.
    fn note_fallback(&mut self, anchor: &Anchor, chain: &[(Level, PolicyKey)], eff: &Effective) {
        let (Some(g), Some(route)) = (&anchor.gateway, &anchor.route) else {
            return;
        };
        let serving: Vec<PolicyKey> = serving_chain(chain, self.input.resolutions)
            .into_iter()
            .map(|(_, rp)| rp.key.clone())
            .collect();
        if serving.len() <= eff.chain.len() {
            return;
        }
        let dropped: Vec<String> = serving[eff.chain.len()..]
            .iter()
            .map(|k| format!("{}/{}", k.namespace, k.name))
            .collect();
        let message = format!(
            "{}: route-level policy {} does not merge with the Gateway policies and is not applied; the route uses the Gateway policies without it",
            route.display(),
            dropped.join(", ")
        );
        for (level, p) in &eff.chain {
            let anc = match level {
                Level::Gateway => gateway_ref(g, None),
                Level::Listener => gateway_ref(g, anchor.listener.as_deref()),
                Level::Route | Level::RouteRule => continue,
            };
            let list = self
                .plan
                .merge_fallbacks
                .entry(p.clone())
                .or_default()
                .entry(anc)
                .or_default();
            if !list.contains(&message) {
                list.push(message.clone());
            }
        }
    }

    /// Records an effective policy computed at `anchor` for every policy of its chain.
    fn contribute(&mut self, anchor: &Anchor, chain: &[(Level, PolicyKey)], eff: &Effective) {
        let kind = anchor.gateway.as_ref().and_then(|g| self.kind_of(g));
        for (level, p) in chain {
            if !eff.chain.iter().any(|(_, k)| k == p) {
                continue;
            }
            let anc = match (&anchor.gateway, level) {
                (Some(g), Level::Listener) => gateway_ref(g, anchor.listener.as_deref()),
                (Some(g), _) => gateway_ref(g, None),
                (None, _) => match &anchor.route {
                    Some(r) => route_ref(r),
                    None => continue,
                },
            };
            self.plan
                .contributions
                .entry(p.clone())
                .or_default()
                .entry(anc)
                .or_default()
                .insert(eff.digest);
            self.primary.entry((p.clone(), None)).or_insert(eff.digest);
            if let Some(k) = kind {
                self.settings
                    .entry((p.clone(), k))
                    .or_default()
                    .push(eff.glue.clone());
                self.primary
                    .entry((p.clone(), Some(k)))
                    .or_insert(eff.digest);
            }
        }
        if let Some(g) = &anchor.gateway
            && let Some((_, p)) = eff.chain.last()
        {
            let tenant_body = eff
                .chain
                .iter()
                .rev()
                .find(|(l, k)| {
                    matches!(l, Level::Route | Level::RouteRule)
                        && sets_max_body(self.input.resolutions, k)
                })
                .map(|(_, k)| k.clone());
            self.per_gateway
                .entry(g.clone())
                .or_default()
                .push(GatewayContribution {
                    blame: p.clone(),
                    tenant_body,
                    settings: eff.glue.clone(),
                });
        }
    }

    async fn at(&mut self, anchor: Anchor) -> Option<Effective> {
        let chain = self.input.analysis.chain(&anchor);
        let eff = self.effective(&chain).await?;
        self.note_fallback(&anchor, &chain, &eff);
        self.contribute(&anchor, &chain, &eff);
        Some(eff)
    }
}

/// `overrides.bodyLimits.maxBodyBytes` of the policy attached to the whole Gateway `g`, when
/// it serves and sets one: the Gateway owner's ceiling for route-level buffer contributions.
fn gateway_body_ceiling(input: &PlanInput<'_>, g: &NsName) -> Option<u64> {
    let key = input.analysis.winners.get(&AttachKey::Gateway(g.clone()))?;
    let rp = input.resolutions.get(key)?.serving.as_ref()?;
    rp.spec
        .overrides
        .as_ref()?
        .body_limits
        .as_ref()?
        .max_body_bytes
        .as_ref()?
        .bytes()
}

fn ancestors_of(a: &Analysis, policy: &PolicyKey) -> BTreeMap<ParentReference, Vec<TargetResult>> {
    let mut out: BTreeMap<ParentReference, Vec<TargetResult>> = BTreeMap::new();
    for t in a.targets.get(policy).into_iter().flatten() {
        let refs: Vec<ParentReference> = match &t.key {
            Err(_) => vec![ParentReference {
                group: Some(t.target.group.clone()),
                kind: Some(t.target.kind.clone()),
                namespace: Some(policy.namespace.clone()),
                name: t.target.name.clone(),
                section_name: t.target.section_name.clone(),
            }],
            Ok(AttachKey::Gateway(g)) => vec![gateway_ref(g, None)],
            Ok(AttachKey::Listener(g, l)) => vec![gateway_ref(g, Some(l))],
            Ok(AttachKey::Route(r)) | Ok(AttachKey::Rule(r, _)) => {
                let gws: Vec<ParentReference> = a
                    .attachments
                    .get(r)
                    .into_iter()
                    .flatten()
                    .map(|att| gateway_ref(&att.gateway, None))
                    .collect();
                if gws.is_empty() {
                    vec![route_ref(r)]
                } else {
                    gws
                }
            }
        };
        for r in refs {
            out.entry(r).or_default().push(t.clone());
        }
    }
    out
}

fn has_extension_ref(
    world: &World,
    route: &RouteKey,
    rules: Option<&[u32]>,
    middleware: &str,
) -> bool {
    let Some(r) = world.routes.get(route) else {
        return false;
    };
    r.extension_refs.iter().enumerate().all(|(i, refs)| {
        let selected = rules.is_none_or(|sel| sel.contains(&(i as u32)));
        !selected
            || refs.iter().any(|e| {
                e.group == fastwaf_glue::traefik::GROUP
                    && e.kind == "Middleware"
                    && e.name == middleware
            })
    })
}

/// Removes ExtensionRef filters naming `fastwaf-*` Middlewares that are no longer desired.
fn strip_stale_filters(rules: &mut [Value], keep: &BTreeSet<String>) -> bool {
    let mut changed = false;
    for rule in rules.iter_mut() {
        if let Some(filters) = rule.get_mut("filters").and_then(Value::as_array_mut) {
            let before = filters.len();
            filters.retain(|f| {
                let ext = f.get("extensionRef");
                let stale = f.get("type").and_then(Value::as_str) == Some("ExtensionRef")
                    && ext.and_then(|e| e.get("group")).and_then(Value::as_str)
                        == Some(fastwaf_glue::traefik::GROUP)
                    && ext.and_then(|e| e.get("kind")).and_then(Value::as_str)
                        == Some("Middleware")
                    && ext
                        .and_then(|e| e.get("name"))
                        .and_then(Value::as_str)
                        .is_some_and(|n| {
                            n.starts_with(fastwaf_glue::names::NAME_PREFIX) && !keep.contains(n)
                        });
                !stale
            });
            changed |= filters.len() != before;
        }
    }
    changed
}

/// Computes the desired state.
pub async fn plan(input: &PlanInput<'_>, resolver: &mut Resolver) -> Plan {
    let mut pl = Planner {
        input,
        resolver,
        plan: Plan::empty(),
        settings: BTreeMap::new(),
        primary: BTreeMap::new(),
        per_gateway: BTreeMap::new(),
        failed: BTreeSet::new(),
        kinds: HashMap::new(),
    };
    let a = input.analysis;
    for p in &input.world.policies {
        pl.plan
            .ancestors
            .insert(p.key.clone(), ancestors_of(a, &p.key));
    }
    for g in &a.covered {
        let k = pl.kind_of(g);
        pl.plan.gateways.insert(g.clone(), k);
    }

    let winners: Vec<(AttachKey, PolicyKey)> = a
        .winners
        .iter()
        .map(|(k, p)| (k.clone(), p.clone()))
        .collect();
    for (key, _) in &winners {
        let anchors: Vec<Anchor> = match key {
            AttachKey::Gateway(g) => vec![Anchor {
                gateway: Some(g.clone()),
                ..Anchor::default()
            }],
            AttachKey::Listener(g, l) => vec![Anchor {
                gateway: Some(g.clone()),
                listener: Some(l.clone()),
                ..Anchor::default()
            }],
            AttachKey::Route(r) | AttachKey::Rule(r, _) => {
                let rule = if let AttachKey::Rule(_, i) = key {
                    Some(*i)
                } else {
                    None
                };
                let parents = a.parents(r);
                if parents.is_empty() {
                    vec![Anchor {
                        route: Some(r.clone()),
                        rule,
                        ..Anchor::default()
                    }]
                } else {
                    parents
                        .into_iter()
                        .map(|(g, l)| Anchor {
                            gateway: Some(g),
                            listener: l,
                            route: Some(r.clone()),
                            rule,
                        })
                        .collect()
                }
            }
        };
        for anchor in anchors {
            pl.at(anchor).await;
        }
    }

    let mut route_bindings = Vec::new();
    let routes: Vec<RouteKey> = a
        .attachments
        .iter()
        .filter(|(_, atts)| atts.iter().any(|x| a.covered.contains(&x.gateway)))
        .map(|(r, _)| r.clone())
        .collect();
    for r in &routes {
        let parents = a.parents(r);
        let mut first: Option<(NsName, Option<String>, Effective)> = None;
        let mut ambiguous: Vec<(NsName, Vec<(Level, PolicyKey)>)> = Vec::new();
        for (g, l) in &parents {
            let anchor = Anchor {
                gateway: Some(g.clone()),
                listener: l.clone(),
                route: Some(r.clone()),
                rule: None,
            };
            let chain = a.chain(&anchor);
            let Some(eff) = pl.at(anchor).await else {
                continue;
            };
            match &first {
                None => first = Some((g.clone(), l.clone(), eff)),
                Some((_, _, f)) if f.digest != eff.digest => ambiguous.push((g.clone(), chain)),
                Some(_) => {}
            }
        }
        let Some((g0, l0, route_eff)) = first else {
            continue;
        };
        for (g, chain) in ambiguous {
            for (_, p) in chain {
                pl.issue(
                    &p,
                    gateway_ref(&g, None),
                    "AmbiguousRoute",
                    format!("{} is attached to several Gateways with different effective policies; the policy of Gateway {}/{} is used", r.display(), g0.0, g0.1),
                );
            }
        }
        route_bindings.push(RouteBindingIr {
            kind: r.kind,
            namespace: r.namespace.clone(),
            name: r.name.clone(),
            rule: None,
            policy: route_eff.digest,
        });
        let rule_count = input.world.routes.get(r).map_or(0, |x| x.rule_names.len());
        for i in 0..rule_count {
            let Ok(i) = u32::try_from(i) else {
                break;
            };
            if !a.winners.contains_key(&AttachKey::Rule(r.clone(), i)) {
                continue;
            }
            let anchor = Anchor {
                gateway: Some(g0.clone()),
                listener: l0.clone(),
                route: Some(r.clone()),
                rule: Some(i),
            };
            if let Some(eff) = pl.at(anchor).await
                && eff.digest != route_eff.digest
            {
                route_bindings.push(RouteBindingIr {
                    kind: r.kind,
                    namespace: r.namespace.clone(),
                    name: r.name.clone(),
                    rule: Some(i),
                    policy: eff.digest,
                });
            }
        }
    }

    let mut glue_bindings: Vec<GlueBindingIr> = Vec::new();
    let mut grants: Vec<GrantFrom> = Vec::new();
    let mut desired_middlewares: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut patch_targets: PatchTargets = BTreeMap::new();
    let world = input.world;

    for policy in &world.policies {
        let p = &policy.key;
        let Some(res) = input.resolutions.get(p) else {
            continue;
        };
        if res.serving.is_none() || !a.wins_any(p) {
            continue;
        }
        let won: Vec<AttachKey> = a
            .winners
            .iter()
            .filter(|(_, w)| *w == p)
            .map(|(k, _)| k.clone())
            .collect();
        let mut groups: BTreeMap<GatewayKind, Vec<TargetRef>> = BTreeMap::new();
        let mut generators: BTreeMap<GatewayKind, Arc<dyn GlueGenerator>> = BTreeMap::new();
        let mut covered_routes: CoveredRoutes = BTreeMap::new();
        for key in &won {
            let gws: Vec<(NsName, Option<String>)> = match key {
                AttachKey::Gateway(g) => vec![(g.clone(), None)],
                AttachKey::Listener(g, l) => vec![(g.clone(), Some(l.clone()))],
                AttachKey::Route(r) | AttachKey::Rule(r, _) => a
                    .attachments
                    .get(r)
                    .into_iter()
                    .flatten()
                    .map(|att| (att.gateway.clone(), None))
                    .collect(),
            };
            for (g, listener) in gws {
                let generator = match pl.generator(&g) {
                    Ok(x) => x,
                    Err(issue) => {
                        pl.issue(
                            p,
                            gateway_ref(&g, listener.as_deref()),
                            issue.reason,
                            issue.message,
                        );
                        continue;
                    }
                };
                let kind = generator.gateway_kind();
                generators.insert(kind, Arc::clone(&generator));
                let attached: Vec<RouteRef> = a
                    .attachments
                    .iter()
                    .filter(|(_, atts)| {
                        atts.iter().any(|x| {
                            x.gateway == g
                                && listener.as_ref().is_none_or(|l| x.listeners.contains(l))
                        })
                    })
                    .map(|(r, _)| RouteRef {
                        kind: r.kind,
                        namespace: r.namespace.clone(),
                        name: r.name.clone(),
                    })
                    .collect();
                let gw = world.gateways.get(&g);
                let target = match key {
                    AttachKey::Gateway(_) => TargetRef::gateway(g.1.clone(), attached.clone()),
                    AttachKey::Listener(_, l) => TargetRef {
                        kind: TargetKind::Gateway,
                        name: g.1.clone(),
                        section_name: Some(l.clone()),
                        rule_index: None,
                        listener_port: gw
                            .and_then(|gw| gw.listeners.iter().find(|x| &x.name == l))
                            .map(|x| x.port),
                        attached_routes: attached.clone(),
                    },
                    AttachKey::Route(r) => TargetRef::route(r.kind, r.name.clone()),
                    AttachKey::Rule(r, i) => TargetRef {
                        section_name: world
                            .routes
                            .get(r)
                            .and_then(|x| x.rule_names.get(*i as usize).cloned().flatten()),
                        rule_index: Some(*i),
                        ..TargetRef::route(r.kind, r.name.clone())
                    },
                };
                let cr = covered_routes.entry(kind).or_default();
                match key {
                    AttachKey::Gateway(_) | AttachKey::Listener(..) => {
                        cr.extend(attached.iter().map(|x| {
                            (
                                RouteKey {
                                    kind: x.kind,
                                    namespace: x.namespace.clone(),
                                    name: x.name.clone(),
                                },
                                None,
                            )
                        }));
                    }
                    AttachKey::Route(r) => cr.push((r.clone(), None)),
                    AttachKey::Rule(r, i) => cr.push((r.clone(), Some(vec![*i]))),
                }
                let list = groups.entry(kind).or_default();
                if !list.contains(&target) {
                    list.push(target);
                }
            }
        }
        for (kind, targets) in groups {
            let generator = &generators[&kind];
            if kind == GatewayKind::Istio {
                for t in targets.iter().filter(|t| t.kind != TargetKind::Gateway) {
                    for att in a
                        .attachments
                        .get(&RouteKey {
                            kind: t.kind.route_kind().unwrap_or(RouteKind::HttpRoute),
                            namespace: p.namespace.clone(),
                            name: t.name.clone(),
                        })
                        .into_iter()
                        .flatten()
                    {
                        if pl.kind_of(&att.gateway) == Some(GatewayKind::Istio) {
                            pl.issue(
                                p,
                                gateway_ref(&att.gateway, None),
                                "GatewayUnsupported",
                                format!("{}: route-level policies on Istio wait for route-name confirmation (§12 I1)", t.display()),
                            );
                        }
                    }
                }
                continue;
            }
            let settings_list = pl
                .settings
                .get(&(p.clone(), kind))
                .cloned()
                .unwrap_or_default();
            let Some(settings) = GlueSettings::strictest_union(settings_list.iter()) else {
                continue;
            };
            let input_g = GlueInput::new(
                GlueTarget {
                    policy: PolicyRef {
                        namespace: p.namespace.clone(),
                        name: p.name.clone(),
                        uid: policy.uid.clone(),
                    },
                    targets: targets.clone(),
                },
                settings,
                input.data_plane.clone(),
            );
            let gws_of_kind: Vec<ParentReference> = pl
                .plan
                .ancestors
                .get(p)
                .map(|m| m.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
                .into_iter()
                .filter(|anc| {
                    anc.kind.as_deref() == Some("Gateway")
                        && pl
                            .kind_of(&(anc.namespace.clone().unwrap_or_default(), anc.name.clone()))
                            == Some(kind)
                })
                .collect();
            match generator.generate(&input_g) {
                Ok(out) => {
                    for w in &out.warnings {
                        pl.warn(p, w.to_string());
                    }
                    grants.extend(out.reference_grants.iter().cloned());
                    let primary = pl.primary.get(&(p.clone(), Some(kind))).copied();
                    for k in &out.binding_keys {
                        if let (BindingKey::Glue { namespace, name }, Some(policy_digest)) =
                            (k, primary)
                        {
                            let (glue_kind, forward_source) = match kind {
                                GatewayKind::Kgateway => ("TrafficPolicy", None),
                                GatewayKind::Traefik => {
                                    ("Middleware", Some(ForwardSource::XForwardedHeaders))
                                }
                                GatewayKind::Istio => ("EnvoyFilter", None),
                                _ => ("Glue", None),
                            };
                            glue_bindings.push(GlueBindingIr {
                                namespace: namespace.clone(),
                                name: name.clone(),
                                gateway_kind: kind,
                                glue_kind: glue_kind.to_owned(),
                                forward_source,
                                policy: policy_digest,
                            });
                        }
                    }
                    if kind == GatewayKind::Traefik {
                        for o in &out.objects {
                            if let (Some(ns), Some(name)) =
                                (&o.metadata.namespace, &o.metadata.name)
                            {
                                desired_middlewares
                                    .entry(ns.clone())
                                    .or_default()
                                    .insert(name.clone());
                            }
                        }
                        let mut missing: Vec<String> = Vec::new();
                        for (r, rules) in covered_routes.get(&kind).into_iter().flatten() {
                            if r.kind != RouteKind::HttpRoute {
                                continue;
                            }
                            match input.traefik {
                                RouteAttachment::Manual => {
                                    if !has_extension_ref(
                                        world,
                                        r,
                                        rules.as_deref(),
                                        &input_g.glue_name,
                                    ) {
                                        missing.push(r.display());
                                    }
                                }
                                RouteAttachment::Patch => patch_targets
                                    .entry(r.clone())
                                    .or_default()
                                    .push((input_g.glue_name.clone(), rules.clone())),
                            }
                        }
                        if !missing.is_empty() {
                            missing.sort();
                            missing.dedup();
                            let shown: Vec<String> = missing.iter().take(5).cloned().collect();
                            let more = missing.len().saturating_sub(5);
                            let msg = format!(
                                "routes lack the ExtensionRef filter to Middleware {}: {}{}",
                                input_g.glue_name,
                                shown.join(", "),
                                if more > 0 {
                                    format!(" and {more} more")
                                } else {
                                    String::new()
                                }
                            );
                            for anc in &gws_of_kind {
                                pl.issue(p, anc.clone(), "ExtensionRefMissing", msg.clone());
                            }
                        }
                    }
                    pl.plan.glue_objects.extend(out.objects);
                }
                Err(e) => {
                    let reason = e.condition_reason();
                    let message = e.to_string();
                    for anc in &gws_of_kind {
                        pl.issue(p, anc.clone(), reason, message.clone());
                    }
                    if gws_of_kind.is_empty() {
                        pl.warn(p, message);
                    }
                    if let GlueError::Invalid(_) = e {
                        tracing::warn!(policy = %format!("{}/{}", p.namespace, p.name), "glue generation failed");
                    }
                }
            }
        }
        if let Some(d) = pl.primary.get(&(p.clone(), None)).copied() {
            glue_bindings.push(GlueBindingIr {
                namespace: p.namespace.clone(),
                name: glue_name(&p.name),
                gateway_kind: GatewayKind::ExternalAuth,
                glue_kind: "ExternalAuth".to_owned(),
                forward_source: Some(ForwardSource::PathSuffix),
                policy: d,
            });
        }
    }

    let mut kinds_in_use: BTreeSet<GatewayKind> = BTreeSet::new();
    let covered: Vec<NsName> = a.covered.iter().cloned().collect();
    for g in &covered {
        let Ok(generator) = pl.generator(g) else {
            continue;
        };
        let kind = generator.gateway_kind();
        kinds_in_use.insert(kind);
        let contributions = pl.per_gateway.get(g).cloned().unwrap_or_default();
        if kind == GatewayKind::Istio {
            let gw = world.gateways.get(g).cloned();
            let has_listener_policies = a
                .winners
                .keys()
                .any(|k| matches!(k, AttachKey::Listener(x, _) if x == g));
            let mut entries: Vec<(GatewayFilterEntry, Digest)> = Vec::new();
            if has_listener_policies {
                let mut ports = BTreeSet::new();
                let mut listeners = gw.as_ref().map(|x| x.listeners.clone()).unwrap_or_default();
                listeners.sort_by(|x, y| x.name.cmp(&y.name));
                for l in listeners {
                    let anchor = Anchor {
                        gateway: Some(g.clone()),
                        listener: Some(l.name.clone()),
                        ..Anchor::default()
                    };
                    let Some(eff) = pl.at(anchor).await else {
                        continue;
                    };
                    if !ports.insert(l.port) {
                        if let Some((_, p)) = eff.chain.last() {
                            pl.warn(p, format!("Istio listener {} shares port {} with another listener; the first listener's policy applies", l.name, l.port));
                        }
                        continue;
                    }
                    entries.push((
                        GatewayFilterEntry {
                            port: Some(l.port),
                            binding: truncate_name(&format!("fastwaf-{}-{}", g.1, l.name)),
                            settings: eff.glue.clone(),
                        },
                        eff.digest,
                    ));
                }
            } else if let Some(eff) = pl
                .at(Anchor {
                    gateway: Some(g.clone()),
                    ..Anchor::default()
                })
                .await
            {
                entries.push((
                    GatewayFilterEntry {
                        port: None,
                        binding: fastwaf_glue::istio::gateway_filter_name(&g.1),
                        settings: eff.glue.clone(),
                    },
                    eff.digest,
                ));
            }
            let owner = gw
                .as_ref()
                .filter(|x| !x.uid.is_empty())
                .map(|x| OwnerReference {
                    api_version: format!("{GATEWAY_GROUP}/v1"),
                    kind: "Gateway".into(),
                    name: x.name.clone(),
                    uid: x.uid.clone(),
                    controller: None,
                    block_owner_deletion: None,
                });
            let only: Vec<GatewayFilterEntry> = entries.iter().map(|(e, _)| e.clone()).collect();
            let out = gateway_envoy_filter(&g.0, &g.1, &only, &input.data_plane, owner);
            for (e, d) in &entries {
                glue_bindings.push(GlueBindingIr {
                    namespace: g.0.clone(),
                    name: e.binding.clone(),
                    gateway_kind: GatewayKind::Istio,
                    glue_kind: "EnvoyFilter".to_owned(),
                    forward_source: None,
                    policy: *d,
                });
            }
            pl.plan.glue_objects.extend(out.objects);
            continue;
        }
        let (ceiling, ceiling_source) = match gateway_body_ceiling(input, g) {
            Some(c) => (
                c,
                "overrides.bodyLimits.maxBodyBytes of the Gateway's policy",
            ),
            None => (
                input.max_tenant_body_bytes,
                "the controller's maxTenantBodyBytes",
            ),
        };
        let mut buffered: Vec<u64> = Vec::with_capacity(contributions.len());
        for c in &contributions {
            let s = &c.settings;
            if let Some(tenant) = &c.tenant_body
                && s.max_body_bytes > ceiling
            {
                pl.issue(
                    tenant,
                    gateway_ref(g, None),
                    "BufferLimitTooSmall",
                    format!(
                        "maxBodyBytes {} is above the ceiling {} for route-level policies on Gateway {}/{} ({}); the Gateway buffer is not raised above it for this policy, so larger bodies may be rejected by the gateway",
                        s.max_body_bytes, ceiling, g.0, g.1, ceiling_source
                    ),
                );
                buffered.push(ceiling);
            } else {
                buffered.push(s.max_body_bytes);
            }
        }
        let max_body = buffered.into_iter().max().unwrap_or(1024 * 1024);
        let user_listener = input.user.listener.get(g).cloned();
        let gin = GatewayGlueInput {
            namespace: g.0.clone(),
            name: g.1.clone(),
            max_body_bytes: max_body,
            user_listener_policy: user_listener.clone(),
            user_backend_traffic_policy: input.user.backend_traffic.contains(g),
        };
        match generator.generate_gateway(&gin) {
            Ok(out) => {
                if out
                    .warnings
                    .iter()
                    .any(|w| w.code == fastwaf_glue::codes::BUFFER_LIMIT_TOO_SMALL)
                {
                    let limit = user_listener.as_ref().and_then(|u| u.buffer_limit_bytes);
                    for c in &contributions {
                        let s = &c.settings;
                        if limit.is_none_or(|l| s.max_body_bytes > l) {
                            pl.issue(
                                &c.blame,
                                gateway_ref(g, None),
                                "BufferLimitTooSmall",
                                format!(
                                    "the user-owned listener policy on Gateway {}/{} buffers less than maxBodyBytes {}",
                                    g.0, g.1, s.max_body_bytes
                                ),
                            );
                        }
                    }
                }
                for w in out
                    .warnings
                    .iter()
                    .filter(|w| w.code != fastwaf_glue::codes::BUFFER_LIMIT_TOO_SMALL)
                {
                    for c in &contributions {
                        pl.warn(&c.blame, w.to_string());
                    }
                }
                pl.plan.glue_objects.extend(out.objects);
            }
            Err(e) => {
                for c in &contributions {
                    pl.issue(
                        &c.blame,
                        gateway_ref(g, None),
                        e.condition_reason(),
                        e.to_string(),
                    );
                }
            }
        }
    }
    for generator in input.glue {
        if kinds_in_use.contains(&generator.gateway_kind()) {
            pl.plan
                .glue_objects
                .extend(generator.generate_data_plane(&input.data_plane).objects);
        }
    }
    let granted: BTreeSet<&GrantFrom> = grants
        .iter()
        .filter(|f| f.namespace != input.data_plane.namespace)
        .collect();
    let max = fastwaf_glue::REFERENCE_GRANT_MAX_FROM * fastwaf_glue::MAX_REFERENCE_GRANTS;
    if granted.len() > max {
        tracing::warn!(
            entries = granted.len(),
            max,
            "more namespaces reference the data plane than the controller-managed ReferenceGrants hold; the rest are not granted"
        );
    }
    pl.plan
        .glue_objects
        .extend(reference_grants(&input.data_plane, grants));

    if input.traefik == RouteAttachment::Patch {
        for (key, route) in &world.routes {
            if key.kind != RouteKind::HttpRoute {
                continue;
            }
            let wanted = patch_targets.get(key);
            let keep = desired_middlewares
                .get(&key.namespace)
                .cloned()
                .unwrap_or_default();
            let mut obj: DynamicObject = (*route.raw).clone();
            let Some(rules) = obj
                .data
                .pointer_mut("/spec/rules")
                .and_then(Value::as_array_mut)
            else {
                continue;
            };
            let mut changed = strip_stale_filters(rules, &keep);
            for (middleware, sel) in wanted.into_iter().flatten() {
                match fastwaf_glue::traefik::attachment_patch(&obj, middleware, sel.as_deref()) {
                    Ok(Some(patch)) => {
                        obj.data["spec"]["rules"] = patch.data["spec"]["rules"].clone();
                        changed = true;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        for (p, _) in pl
                            .plan
                            .contributions
                            .clone()
                            .iter()
                            .filter(|(_, m)| !m.is_empty())
                        {
                            if input.resolutions.get(p).is_some()
                                && glue_name(&p.name) == *middleware
                            {
                                for anc in pl
                                    .plan
                                    .ancestors
                                    .get(p)
                                    .map(|m| m.keys().cloned().collect::<Vec<_>>())
                                    .unwrap_or_default()
                                {
                                    pl.issue(
                                        p,
                                        anc,
                                        "ApplyFailed",
                                        format!("{}: {e}", key.display()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if changed {
                let patch = DynamicObject {
                    types: Some(kube::core::TypeMeta {
                        api_version: format!("{GATEWAY_GROUP}/v1"),
                        kind: "HTTPRoute".into(),
                    }),
                    metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                        name: Some(key.name.clone()),
                        namespace: Some(key.namespace.clone()),
                        ..Default::default()
                    },
                    data: serde_json::json!({"spec": {"rules": obj.data["spec"]["rules"].clone()}}),
                };
                pl.plan.route_patches.push(patch);
            }
        }
    }

    fail_open_extensions(&mut pl).await;

    let baseline = pl.resolver.baseline(input.now);
    pl.plan.baseline = baseline;
    route_bindings.sort_by(|x, y| {
        (x.kind, &x.namespace, &x.name, x.rule).cmp(&(y.kind, &y.namespace, &y.name, y.rule))
    });
    glue_bindings.sort_by(|x, y| {
        (&x.namespace, &x.name, x.gateway_kind.as_str()).cmp(&(
            &y.namespace,
            &y.name,
            y.gateway_kind.as_str(),
        ))
    });
    glue_bindings.dedup_by(|x, y| {
        x.namespace == y.namespace && x.name == y.name && x.gateway_kind == y.gateway_kind
    });
    pl.plan.bindings = BindingTableIr {
        routes: route_bindings,
        glue: glue_bindings,
        unmapped: UnmappedBindingIr {
            action: input.unmapped,
            policy: (input.unmapped == UnmappedAction::Baseline).then_some(baseline),
        },
    };
    pl.plan
}

/// Finds the user kgateway extensions that send traffic to the data plane fail-open
/// ([`crate::failopen`]) and records them on the policies whose traffic they carry.
async fn fail_open_extensions(pl: &mut Planner<'_, '_>) {
    let input = pl.input;
    let user = &input.user.kgateway;
    for ext in user
        .extensions
        .iter()
        .filter(|e| e.fails_open_to(&input.data_plane))
    {
        let tps: Vec<&fastwaf_glue::kgateway::UserTrafficPolicy> = user
            .traffic_policies
            .iter()
            .filter(|t| t.attaches(&ext.namespace, &ext.name))
            .collect();
        let mut bound = Vec::new();
        for tp in &tps {
            for t in &tp.targets {
                for anchor in
                    crate::failopen::anchors(input.world, input.analysis, &tp.namespace, t)
                {
                    let Some(g) = anchor.gateway.clone() else {
                        continue;
                    };
                    if pl.kind_of(&g) != Some(GatewayKind::Kgateway) {
                        continue;
                    }
                    let chain = input.analysis.chain(&anchor);
                    if chain.is_empty() {
                        continue;
                    }
                    let Some(eff) = pl.effective(&chain).await else {
                        continue;
                    };
                    bound.push(Bound {
                        gateway: g,
                        policies: eff.chain.iter().map(|(_, k)| k.clone()).collect(),
                        fail_open: eff.glue.fail_open,
                    });
                }
            }
        }
        let Some(policies) = crate::failopen::affected(ext, &bound) else {
            continue;
        };
        let mut traffic_policies: Vec<NsName> = tps
            .iter()
            .map(|t| (t.namespace.clone(), t.name.clone()))
            .collect();
        traffic_policies.sort();
        traffic_policies.dedup();
        let finding = FailOpenExtension {
            extension: ext.clone(),
            traffic_policies,
            selects_by_label: tps.iter().any(|t| t.selects_by_label),
            policies,
        };
        let (warning, message) = (finding.warning(), finding.policy_message());
        for (p, gws) in &finding.policies {
            pl.warn(p, warning.clone());
            for g in gws {
                let list = pl
                    .plan
                    .fail_mode
                    .entry(p.clone())
                    .or_default()
                    .entry(g.clone())
                    .or_default();
                if !list.contains(&message) {
                    list.push(message.clone());
                }
            }
        }
        pl.plan.fail_open_extensions.push(finding);
    }
}

/// Formats diagnostics for status messages.
pub fn diag_messages(d: &[Diagnostic]) -> Vec<String> {
    d.iter().map(ToString::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::analyze;
    use crate::analyze::tests::{EG, add_route, policy, target, world_with};
    use crate::build::BuiltinRules;
    use crate::crd::{BodyLimitsSpec, ModeSpec, PolicySettings, Quantity};
    use crate::entitlements::EntitlementState;
    use crate::model::{ClassView, GatewayView, ListenerView, World};
    use crate::plugin::ControllerPlugins;
    use fastwaf_ir::{PolicyIr, RuleSet};
    use std::collections::HashSet;

    const KG: &str = "kgateway.dev/kgateway";
    const ISTIO: &str = "istio.io/gateway-controller";
    const TRAEFIK: &str = "traefik.io/gateway-controller";

    fn env() -> FetchEnv {
        FetchEnv {
            client: None,
            grants: Arc::default(),
            config_maps: Arc::default(),
        }
    }

    fn add_gateway(w: &mut World, name: &str, class: &str, controller: &str) {
        w.classes.insert(
            class.into(),
            ClassView {
                name: class.into(),
                controller_name: controller.into(),
            },
        );
        w.gateways.insert(
            ("infra".into(), name.into()),
            GatewayView {
                namespace: "infra".into(),
                name: name.into(),
                uid: format!("uid-{name}"),
                class: class.into(),
                listeners: vec![
                    ListenerView {
                        name: "http".into(),
                        port: 80,
                        protocol: "HTTP".into(),
                    },
                    ListenerView {
                        name: "https".into(),
                        port: 443,
                        protocol: "HTTPS".into(),
                    },
                ],
            },
        );
    }

    async fn run(w: &World, traefik: RouteAttachment) -> (Plan, crate::build::Objects) {
        run_with(w, traefik, crate::config::DEFAULT_MAX_TENANT_BODY_BYTES).await
    }

    async fn run_with(
        w: &World,
        traefik: RouteAttachment,
        max_tenant_body_bytes: u64,
    ) -> (Plan, crate::build::Objects) {
        run_user(w, traefik, max_tenant_body_bytes, &UserPolicies::default()).await
    }

    async fn run_user(
        w: &World,
        traefik: RouteAttachment,
        max_tenant_body_bytes: u64,
        user: &UserPolicies,
    ) -> (Plan, crate::build::Objects) {
        let a = analyze(w);
        let rules = BuiltinRules::from_rule_set(RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        })
        .unwrap();
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            rules,
            Default::default(),
        );
        let live: HashSet<String> = w.policies.iter().map(|p| p.uid.clone()).collect();
        r.begin(&live);
        let mut resolutions = BTreeMap::new();
        for p in &w.policies {
            resolutions.insert(
                p.key.clone(),
                r.resolve_policy(
                    p,
                    &EntitlementState::community(),
                    None,
                    &env(),
                    crate::now(),
                )
                .await,
            );
        }
        let glue = fastwaf_glue::community_generators();
        let enabled: BTreeSet<GatewayKind> = [
            GatewayKind::EnvoyGateway,
            GatewayKind::Kgateway,
            GatewayKind::Istio,
            GatewayKind::Traefik,
        ]
        .into();
        let e = env();
        let input = PlanInput {
            world: w,
            analysis: &a,
            resolutions: &resolutions,
            glue: &glue,
            enabled: &enabled,
            data_plane: DataPlaneEndpoint::default(),
            traefik,
            unmapped: UnmappedAction::Baseline,
            user,
            env: &e,
            now: crate::now(),
            max_tenant_body_bytes,
        };
        let plan = plan(&input, &mut r).await;
        (plan, r.take_objects())
    }

    fn ir(objects: &crate::build::Objects, d: &Digest) -> PolicyIr {
        serde_json::from_slice(&objects[d].1).unwrap()
    }

    fn kinds(plan: &Plan) -> Vec<String> {
        let mut k: Vec<String> = plan
            .glue_objects
            .iter()
            .map(|o| {
                format!(
                    "{}/{}",
                    o.types.as_ref().unwrap().kind,
                    o.metadata.name.clone().unwrap()
                )
            })
            .collect();
        k.sort();
        k
    }

    fn body(limit: &str) -> PolicySettings {
        PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                max_body_bytes: Some(Quantity::Str(limit.into())),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn eg_buffer(plan: &Plan) -> String {
        plan.glue_objects
            .iter()
            .find(|o| o.types.as_ref().unwrap().kind == "ClientTrafficPolicy")
            .map(|o| {
                o.data["spec"]["connection"]["bufferLimit"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .unwrap()
    }

    fn buffer_issue(plan: &Plan, ns: &str, name: &str) -> Option<String> {
        plan.issues
            .get(&PolicyKey::new(ns, name))?
            .values()
            .flatten()
            .find(|i| i.reason == "BufferLimitTooSmall")
            .map(|i| i.message.clone())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn route_policies_do_not_raise_the_gateway_buffer_above_the_ceiling() {
        let mut w = world_with(EG);
        add_route(&mut w, "shop", "orders", &[None], true, EG);
        let route = || vec![target("HTTPRoute", "orders", None)];

        w.policies = vec![policy("shop", "orders-api", 1, route(), body("8Mi"))];
        let (plan, objects) = run(&w, RouteAttachment::Manual).await;
        assert_eq!(eg_buffer(&plan), "5Mi", "4Mi ceiling + 1Mi headroom");
        let msg = buffer_issue(&plan, "shop", "orders-api").unwrap();
        assert!(msg.contains("ceiling 4194304"), "{msg}");
        assert!(msg.contains("maxTenantBodyBytes"), "{msg}");
        let rb = &plan.bindings.routes[0];
        assert_eq!(
            ir(&objects, &rb.policy).body.max_body_bytes,
            8 * 1024 * 1024,
            "the data-plane body limit stays as the policy says"
        );

        let (plan, _) = run_with(&w, RouteAttachment::Manual, 1024 * 1024).await;
        assert_eq!(eg_buffer(&plan), "2Mi");

        w.policies = vec![policy("shop", "orders-api", 1, route(), body("2Mi"))];
        let (plan, _) = run(&w, RouteAttachment::Manual).await;
        assert_eq!(eg_buffer(&plan), "3Mi");
        assert!(buffer_issue(&plan, "shop", "orders-api").is_none());

        w.policies = vec![
            policy(
                "infra",
                "edge",
                1,
                vec![target("Gateway", "public", None)],
                body("8Mi"),
            ),
            policy(
                "shop",
                "orders-api",
                2,
                route(),
                PolicySettings {
                    mode: Some(ModeSpec::Monitor),
                    ..Default::default()
                },
            ),
        ];
        let (plan, _) = run(&w, RouteAttachment::Manual).await;
        assert_eq!(
            eg_buffer(&plan),
            "9Mi",
            "the Gateway owner's own limit is not capped"
        );
        assert!(buffer_issue(&plan, "shop", "orders-api").is_none());

        let mut edge = policy(
            "infra",
            "edge",
            1,
            vec![target("Gateway", "public", None)],
            PolicySettings::default(),
        );
        edge.spec.overrides = Some(body("12Mi"));
        w.policies = vec![edge, policy("shop", "orders-api", 2, route(), body("16Mi"))];
        let (plan, _) = run(&w, RouteAttachment::Manual).await;
        assert_eq!(
            eg_buffer(&plan),
            "13Mi",
            "the Gateway override is the ceiling"
        );
        assert!(buffer_issue(&plan, "shop", "orders-api").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn binding_table_per_route_and_differing_rules() {
        let mut w = world_with(EG);
        add_route(
            &mut w,
            "infra",
            "orders",
            &[Some("read"), Some("bulk")],
            true,
            EG,
        );
        add_route(&mut w, "infra", "other", &[None], true, EG);
        w.policies = vec![
            policy(
                "infra",
                "edge",
                1,
                vec![target("Gateway", "public", None)],
                PolicySettings {
                    mode: Some(ModeSpec::Monitor),
                    ..Default::default()
                },
            ),
            policy(
                "infra",
                "bulk",
                2,
                vec![target("HTTPRoute", "orders", Some("bulk"))],
                PolicySettings {
                    body_limits: Some(BodyLimitsSpec {
                        max_body_bytes: Some(Quantity::Str("4Mi".into())),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        ];
        let (plan, objects) = run(&w, RouteAttachment::Manual).await;
        let routes: Vec<(String, Option<u32>)> = plan
            .bindings
            .routes
            .iter()
            .map(|r| (r.name.clone(), r.rule))
            .collect();
        assert_eq!(
            routes,
            [
                ("orders".into(), None),
                ("orders".into(), Some(1)),
                ("other".into(), None)
            ]
        );
        let whole = ir(&objects, &plan.bindings.routes[0].policy);
        assert_eq!(whole.mode, fastwaf_core::Mode::Monitor);
        assert_eq!(whole.origins.len(), 1);
        let rule = ir(&objects, &plan.bindings.routes[1].policy);
        assert_eq!(rule.body.max_body_bytes, 4 * 1024 * 1024);
        assert_eq!(rule.mode, fastwaf_core::Mode::Monitor);
        assert_eq!(rule.origins[0].level, Level::RouteRule);
        assert_eq!(
            plan.bindings.routes[2].policy, plan.bindings.routes[0].policy,
            "same merge, same digest"
        );
        assert_eq!(plan.bindings.unmapped.policy, Some(plan.baseline));
        let baseline = ir(&objects, &plan.baseline);
        assert!(baseline.origins.is_empty());
        let eg = kinds(&plan);
        assert!(
            eg.contains(&"EnvoyExtensionPolicy/fastwaf-edge".to_owned()),
            "{eg:?}"
        );
        assert!(eg.contains(&"EnvoyExtensionPolicy/fastwaf-bulk".to_owned()));
        assert!(eg.contains(&"ClientTrafficPolicy/fastwaf-public".to_owned()));
        let ctp = plan
            .glue_objects
            .iter()
            .find(|o| o.types.as_ref().unwrap().kind == "ClientTrafficPolicy")
            .unwrap();
        assert_eq!(
            ctp.data["spec"]["connection"]["bufferLimit"], "5Mi",
            "largest body limit on the Gateway + 1Mi"
        );
        let ext_auth: Vec<&GlueBindingIr> = plan
            .bindings
            .glue
            .iter()
            .filter(|g| g.gateway_kind == GatewayKind::ExternalAuth)
            .collect();
        assert_eq!(ext_auth.len(), 2);
        assert_eq!(ext_auth[0].forward_source, Some(ForwardSource::PathSuffix));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn glue_follows_the_gateway_class() {
        let mut w = World::default();
        add_gateway(&mut w, "public-kg", "kg", KG);
        add_gateway(&mut w, "public-istio", "istio", ISTIO);
        add_gateway(&mut w, "public-traefik", "traefik", TRAEFIK);
        add_gateway(
            &mut w,
            "public-other",
            "other",
            "example.com/unknown-controller",
        );
        let parent = |gw: &str, ctl: &str, route: &str, w: &mut World| {
            crate::analyze::tests::add_route(w, "shop", route, &[None], true, ctl);
            let r = w
                .routes
                .get_mut(&RouteKey {
                    kind: RouteKind::HttpRoute,
                    namespace: "shop".into(),
                    name: route.into(),
                })
                .unwrap();
            r.parent_refs[0].name = gw.into();
            r.parents_status[0].parent.name = gw.into();
        };
        parent("public-kg", KG, "catalog", &mut w);
        parent("public-istio", ISTIO, "search", &mut w);
        parent("public-traefik", TRAEFIK, "cart", &mut w);
        parent(
            "public-other",
            "example.com/unknown-controller",
            "legacy",
            &mut w,
        );
        w.policies = vec![
            policy(
                "shop",
                "catalog",
                1,
                vec![target("HTTPRoute", "catalog", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "search",
                2,
                vec![target("HTTPRoute", "search", None)],
                PolicySettings::default(),
            ),
            policy(
                "infra",
                "edge-istio",
                3,
                vec![target("Gateway", "public-istio", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "cart",
                4,
                vec![target("HTTPRoute", "cart", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "legacy",
                5,
                vec![target("HTTPRoute", "legacy", None)],
                PolicySettings::default(),
            ),
        ];
        let (plan, _) = run(&w, RouteAttachment::Manual).await;
        let k = kinds(&plan);
        for want in [
            "GatewayExtension/fastwaf-catalog",
            "TrafficPolicy/fastwaf-catalog",
            "ListenerPolicy/fastwaf-public-kg",
            "BackendConfigPolicy/fastwaf-dataplane",
            "EnvoyFilter/fastwaf-public-istio",
            "DestinationRule/fastwaf-dataplane",
            "Middleware/fastwaf-cart",
            "ReferenceGrant/fastwaf-glue",
        ] {
            assert!(k.contains(&want.to_owned()), "{want} missing in {k:?}");
        }
        assert!(
            !k.iter().any(|x| x.contains("fastwaf-search")),
            "no per-policy Istio glue: {k:?}"
        );
        let issues = |p: &str, ns: &str| {
            plan.issues
                .get(&PolicyKey::new(ns, p))
                .cloned()
                .unwrap_or_default()
        };
        let search = issues("search", "shop");
        assert!(
            search
                .values()
                .flatten()
                .any(|i| i.reason == "GatewayUnsupported"),
            "{search:?}"
        );
        let legacy = issues("legacy", "shop");
        assert!(
            legacy
                .values()
                .flatten()
                .any(|i| i.reason == "GatewayUnsupported"
                    && i.message.contains("unknown-controller"))
        );
        let cart = issues("cart", "shop");
        assert!(
            cart.values()
                .flatten()
                .any(|i| i.reason == "ExtensionRefMissing"),
            "{cart:?}"
        );
        let glue_kinds: BTreeSet<(String, GatewayKind)> = plan
            .bindings
            .glue
            .iter()
            .map(|g| (g.glue_kind.clone(), g.gateway_kind))
            .collect();
        assert!(glue_kinds.contains(&("TrafficPolicy".into(), GatewayKind::Kgateway)));
        assert!(glue_kinds.contains(&("EnvoyFilter".into(), GatewayKind::Istio)));
        assert!(glue_kinds.contains(&("Middleware".into(), GatewayKind::Traefik)));

        let (patched, _) = run(&w, RouteAttachment::Patch).await;
        assert_eq!(patched.route_patches.len(), 1);
        assert_eq!(
            patched.route_patches[0].data["spec"]["rules"][0]["filters"][0]["extensionRef"]["name"],
            "fastwaf-cart"
        );
        assert!(
            !patched
                .issues
                .get(&PolicyKey::new("shop", "cart"))
                .is_some_and(|m| m
                    .values()
                    .flatten()
                    .any(|i| i.reason == "ExtensionRefMissing"))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ambiguous_routes_use_the_first_parent() {
        let mut w = world_with(EG);
        let gw2 = w.gateways[&("infra".to_owned(), "public".to_owned())].clone();
        w.gateways.insert(
            ("infra".into(), "zeta".into()),
            GatewayView {
                name: "zeta".into(),
                ..gw2
            },
        );
        add_route(&mut w, "infra", "orders", &[None], true, EG);
        {
            let r = w.routes.values_mut().next().unwrap();
            let mut p2 = r.parent_refs[0].clone();
            p2.name = "zeta".into();
            r.parent_refs.push(p2.clone());
            let mut s2 = r.parents_status[0].clone();
            s2.parent = p2;
            r.parents_status.push(s2);
        }
        w.policies = vec![
            policy(
                "infra",
                "a",
                1,
                vec![target("Gateway", "public", None)],
                PolicySettings {
                    mode: Some(ModeSpec::Monitor),
                    ..Default::default()
                },
            ),
            policy(
                "infra",
                "z",
                2,
                vec![target("Gateway", "zeta", None)],
                PolicySettings {
                    mode: Some(ModeSpec::Strict),
                    ..Default::default()
                },
            ),
        ];
        let (plan, objects) = run(&w, RouteAttachment::Manual).await;
        assert_eq!(plan.bindings.routes.len(), 1);
        assert_eq!(
            ir(&objects, &plan.bindings.routes[0].policy).mode,
            fastwaf_core::Mode::Monitor
        );
        let z = &plan.issues[&PolicyKey::new("infra", "z")];
        assert!(z.values().flatten().any(|i| i.reason == "AmbiguousRoute"));
    }

    #[tokio::test]
    async fn user_gateway_extensions_that_fail_open_are_reported() {
        let mut w = crate::analyze::tests::world_with(KG);
        add_route(&mut w, "shop", "orders", &[None], true, KG);
        add_route(&mut w, "shop", "cart", &[None], true, KG);
        w.policies = vec![
            policy(
                "shop",
                "orders",
                1,
                vec![target("HTTPRoute", "orders", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "cart",
                2,
                vec![target("HTTPRoute", "cart", None)],
                PolicySettings {
                    failure_mode: Some(crate::crd::FailureModeSpec::FailOpen),
                    ..Default::default()
                },
            ),
        ];
        let obj = |v: serde_json::Value| -> DynamicObject { serde_json::from_value(v).unwrap() };
        let ge = |name: &str, fail_open: Option<bool>, labels: serde_json::Value| {
            let mut ext_proc = serde_json::json!({"grpcService": {"backendRef": {
                "name": "fastwaf-dataplane", "namespace": "fastwaf-system", "port": 9002}}});
            if let Some(f) = fail_open {
                ext_proc["failOpen"] = f.into();
            }
            obj(serde_json::json!({
                "apiVersion": "gateway.kgateway.dev/v1alpha1", "kind": "GatewayExtension",
                "metadata": {"name": name, "namespace": "shop", "labels": labels},
                "spec": {"extProc": ext_proc},
            }))
        };
        let tp = |name: &str, ext: &str, route: &str| {
            obj(serde_json::json!({
                "apiVersion": "gateway.kgateway.dev/v1alpha1", "kind": "TrafficPolicy",
                "metadata": {"name": name, "namespace": "shop"},
                "spec": {
                    "targetRefs": [{"group": GATEWAY_GROUP, "kind": "HTTPRoute", "name": route}],
                    "extProc": {"extensionRef": {"name": ext}},
                },
            }))
        };
        let mut user = UserPolicies::default();
        user.kgateway.scan_extensions(
            [
                ge("waf-open", Some(true), serde_json::json!({})),
                ge("waf-closed", Some(false), serde_json::json!({})),
                ge("waf-unused", Some(true), serde_json::json!({})),
                ge(
                    "fastwaf-orders",
                    Some(true),
                    serde_json::json!({fastwaf_glue::names::LABEL_INSTALLATION: "fastwaf-system"}),
                ),
            ],
            "fastwaf-system",
        );
        user.kgateway.scan_traffic_policies(
            [
                tp("open-orders", "waf-open", "orders"),
                tp("open-cart", "waf-open", "cart"),
                tp("closed-orders", "waf-closed", "orders"),
                tp("own", "fastwaf-orders", "orders"),
            ],
            "fastwaf-system",
        );
        let (plan, _) = run_user(
            &w,
            RouteAttachment::Manual,
            crate::config::DEFAULT_MAX_TENANT_BODY_BYTES,
            &user,
        )
        .await;
        let found: Vec<&str> = plan
            .fail_open_extensions
            .iter()
            .map(|f| f.extension.name.as_str())
            .collect();
        assert_eq!(found, vec!["waf-open", "waf-unused"]);
        let open = &plan.fail_open_extensions[0];
        let orders = PolicyKey::new("shop", "orders");
        let gw: NsName = ("infra".into(), "public".into());
        assert_eq!(open.policies.keys().collect::<Vec<_>>(), vec![&orders]);
        assert_eq!(
            open.traffic_policies,
            vec![
                ("shop".to_owned(), "open-cart".to_owned()),
                ("shop".to_owned(), "open-orders".to_owned())
            ]
        );
        assert!(plan.fail_open_extensions[1].policies.is_empty());
        assert!(
            plan.fail_open_extensions[1]
                .message()
                .contains("no TrafficPolicy")
        );
        assert_eq!(plan.fail_mode[&orders][&gw].len(), 1);
        assert!(!plan.fail_mode.contains_key(&PolicyKey::new("shop", "cart")));
        assert!(
            plan.warnings[&orders]
                .iter()
                .any(|m| m.starts_with(fastwaf_glue::codes::USER_EXTENSION_FAIL_OPEN))
        );
        let a = analyze(&w);
        let resolutions = BTreeMap::new();
        let delivery = |_: &BTreeSet<Digest>| crate::status::DeliveryState::NoDataPlane;
        let input = crate::status::StatusInput {
            controller_name: "c",
            analysis: &a,
            resolutions: &resolutions,
            plan: &plan,
            delivery: &delivery,
            now: "2026-12-13T00:00:00Z".into(),
            installed_packs: false,
            client_ip: &crate::clientip::ClientIpReport::default(),
        };
        let status = crate::status::policy_status(&w.policies[0], &input);
        let c = status.ancestors[0]
            .conditions
            .iter()
            .find(|c| c.r#type == crate::status::GATEWAY_FAIL_MODE)
            .expect("GatewayFailMode condition");
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", "GatewayFailOpen")
        );
        assert!(
            c.message.contains("GatewayExtension shop/waf-open"),
            "{}",
            c.message
        );
        let cart = crate::status::policy_status(&w.policies[1], &input);
        assert!(
            cart.ancestors
                .iter()
                .flat_map(|a| &a.conditions)
                .all(|c| c.r#type != crate::status::GATEWAY_FAIL_MODE)
        );

        let mut omitted = UserPolicies::default();
        omitted.kgateway.scan_extensions(
            [ge("waf-open", None, serde_json::json!({}))],
            "fastwaf-system",
        );
        omitted
            .kgateway
            .scan_traffic_policies([tp("open-cart", "waf-open", "cart")], "fastwaf-system");
        let (plan, _) = run_user(
            &w,
            RouteAttachment::Manual,
            crate::config::DEFAULT_MAX_TENANT_BODY_BYTES,
            &omitted,
        )
        .await;
        assert_eq!(
            plan.fail_open_extensions[0]
                .policies
                .keys()
                .collect::<Vec<_>>(),
            vec![&PolicyKey::new("shop", "cart")],
            "an omitted failOpen is reported even for a failOpen policy"
        );
    }
}
