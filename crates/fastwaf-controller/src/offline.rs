//! Offline reconcile for the tooling subcommands (`fastwaf compile`, `test`, `conformance`,
//! `glue`): the controller's own target analysis ([`crate::analyze`]), source resolution, merge,
//! lowering and compile checks ([`crate::build`]), plan with bindings and glue
//! ([`crate::plan`]) and policy status ([`crate::status`]) over objects read from files instead
//! of the API server. Nothing here re-implements those steps; it only builds the [`World`] and
//! the fetch environment they read.
//!
//! What differs from a cluster:
//!
//! - `apiSpecRef`, `ruleSetRefs` and `virtualPatchRefs` read the `FastWafApiSpec` and
//!   `FastWafRuleSet` objects given in the input; [`SpecFile`]s stand in for OpenAPI sources by
//!   name or file name. A policy that names no OpenAPI source gets each spec file as a `file`
//!   source.
//! - A `FastWafInstallation` named `default` in the input is applied over the configuration, as
//!   in a cluster; one that is refused is left out with a note.
//! - A Gateway, HTTPRoute or GRPCRoute that a policy targets but the input lacks is stood in by
//!   a minimal object (a Gateway of class [`OFFLINE_CLASS`] with an `http` listener on port 80,
//!   a route with one rule attached to a Gateway); a missing GatewayClass gets the controller
//!   name of the chosen gateway kind. [`OfflineResult::notes`] names every stand-in.
//! - Routes count as accepted by every Gateway they name (no gateway controller wrote status).
//! - Every gateway integration is on unless the configuration turns it `off`.
//! - Nothing is delivered, so `Programmed` reports a pending delivery.
//! - kgateway `GatewayExtension` and `TrafficPolicy` objects in the input are checked like the
//!   controller checks the ones it reads ([`crate::failopen`]); an omitted `failOpen` stays
//!   omitted (a cluster applies the CRD default).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use fastwaf_core::{BoxFut, Digest, Feature, GatewayKind, PluginRegistry, PolicyKey, RouteKind};
use fastwaf_glue::GlueGenerator;
use fastwaf_ir::plugins::ids;
use fastwaf_snapshot::Manifest;
use kube::core::DynamicObject;
use serde_json::{Value, json};

use crate::analyze::{Analysis, analyze};
use crate::apispec::{self, ApiSpecType, FastWafApiSpec, FastWafApiSpecSpec};
use crate::build::{BuiltinRules, FetchEnv, PolicyResolution, Resolver};
use crate::config::{ControllerConfig, DistributedRateLimits, RouteAttachment, Switch};
use crate::crd::{
    FastWafPolicy, FastWafPolicyStatus, FileSourceSpec, OpenApiSourceSpec, OpenApiSpec,
    PolicySettings,
};
use crate::entitlements::EntitlementState;
use crate::installation::{self, FastWafInstallation, FastWafInstallationSpec, InForce};
use crate::model::{
    ClassView, GATEWAY_GROUP, GatewayView, NsName, PolicyView, RouteKey, RouteParentStatusView,
    RouteView, World,
};
use crate::plan::{PlanInput, USER_POLICY_KINDS, UserPolicies, plan};
use crate::plugin::{
    ControllerPlugins, FetchedDocument, PolicySource, ReferenceGrantIndex, SourceCtx, SourceError,
    SourceKind, SourceLimits, SourceSpec,
};
use crate::ruleset::{self, FastWafRuleSet};
use crate::sources::{FileSource, InlineSource};
use crate::status::{DeliveryState, StatusInput, policy_state, policy_status};

/// GatewayClass of stand-in Gateways.
pub const OFFLINE_CLASS: &str = "fastwaf-offline";
/// Name of the stand-in Gateway that stand-in routes attach to.
pub const OFFLINE_GATEWAY: &str = "fastwaf-offline";
/// Name of the probe route added under a Gateway-level target ([`OfflineInput::probe_routes`]).
pub const PROBE_ROUTE: &str = "fastwaf-probe";
/// Message of the offline `Programmed` condition.
pub const NOT_DELIVERED: &str = "offline: not delivered to data-plane pods";
/// `creationTimestamp` of the first input object without one (2000-01-01); later objects get
/// one second more each, so input order decides conflicts as creation order would.
const FIRST_CREATED: i64 = 946_684_800;

/// An OpenAPI document given on the command line (`--spec [NAME=]FILE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecFile {
    /// `openapi.sources[].name` this file stands in for (`NAME=`); `None` matches by file name.
    pub source: Option<String>,
    /// File name (last path segment): its stem is matched against `apiSpecRef.name` and the
    /// source name, the whole name against the last segment of a `file` path.
    pub file_name: String,
    /// Content.
    pub bytes: Vec<u8>,
}

impl SpecFile {
    /// Reads `[NAME=]PATH` (at most 8 MiB).
    pub fn read(arg: &str) -> Result<Self, String> {
        let (source, path) = match arg.split_once('=') {
            Some((n, p)) if !n.is_empty() && !n.contains('/') => (Some(n.to_owned()), p),
            _ => (None, arg),
        };
        let path = Path::new(path);
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.len() > 8 * 1024 * 1024 {
            return Err(format!("{} is larger than 8 MiB", path.display()));
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| format!("{}: not a file name", path.display()))?;
        Ok(SpecFile {
            source,
            file_name,
            bytes,
        })
    }

    fn stem(&self) -> &str {
        self.file_name
            .rsplit_once('.')
            .map_or(self.file_name.as_str(), |(s, _)| s)
    }

    fn matches(&self, src: &OpenApiSourceSpec) -> bool {
        if let Some(name) = &self.source {
            return *name == src.name;
        }
        let last = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
        src.api_spec_ref
            .as_ref()
            .is_some_and(|r| r.name == self.stem())
            || src
                .file
                .as_ref()
                .is_some_and(|f| last(&f.path) == self.file_name)
            || src.name == self.stem()
    }
}

/// What [`run`] reads.
#[derive(Clone, Debug)]
pub struct OfflineInput {
    /// Parsed YAML/JSON documents ([`read_documents`]).
    pub documents: Vec<Value>,
    /// Namespace of documents that name none.
    pub default_namespace: String,
    /// `--spec` files.
    pub specs: Vec<SpecFile>,
    /// Controller configuration (data-plane Service, Traefik attachment, unmapped action, file
    /// root, CVE pack switch).
    pub config: ControllerConfig,
    /// Gateway kind of stand-in GatewayClasses.
    pub gateway_kind: GatewayKind,
    /// Add a probe HTTPRoute under every Gateway (or listener) target that no route attaches to,
    /// so a Gateway-level policy has a binding to evaluate (`fastwaf test`, `conformance`).
    pub probe_routes: bool,
    /// Built-in rule set (default: the embedded CRS v4.31.0).
    pub builtin: Option<BuiltinRules>,
    /// CVE rule packs installed in the controller namespace for every policy, besides the
    /// labelled `FastWafRuleSet` objects of that namespace in `documents`.
    pub installed_packs: Vec<FastWafRuleSet>,
    /// Data-plane plugins of this build; policies are compiled with them.
    pub plugins: PluginRegistry,
    /// Enterprise features to treat as licensed (offline tools read no license).
    pub granted: BTreeSet<Feature>,
}

impl OfflineInput {
    /// Input over `documents` with the default configuration.
    pub fn new(documents: Vec<Value>) -> Self {
        let mut config = ControllerConfig::default();
        config.pod.namespace = "fastwaf-system".to_owned();
        // Unknown here; the controller warns when the data plane has none.
        config.data_plane.file_scan_seconds = 10;
        config.data_plane.geo = crate::config::GeoDatabases {
            country: true,
            network: true,
        };
        OfflineInput {
            documents,
            default_namespace: "default".to_owned(),
            specs: Vec::new(),
            config,
            gateway_kind: GatewayKind::EnvoyGateway,
            probe_routes: false,
            builtin: None,
            installed_packs: Vec::new(),
            plugins: PluginRegistry::new(),
            granted: BTreeSet::new(),
        }
    }
}

/// A condition that is False: `(type, reason, message)`.
pub type Failure = (String, String, String);

/// A Traefik route attachment the user adds by hand (manual mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualAttachment {
    /// The route.
    pub route: RouteKey,
    /// Middleware name.
    pub middleware: String,
    /// Rule indexes that lack the filter.
    pub rules: Vec<u32>,
    /// The filter to put first in each of those rules.
    pub filter: Value,
}

/// What [`run`] produced.
pub struct OfflineResult {
    /// The objects as the controller saw them (stand-ins included).
    pub world: World,
    /// Targets, winners, attachments.
    pub analysis: Analysis,
    /// Per-policy resolution.
    pub resolutions: BTreeMap<PolicyKey, PolicyResolution>,
    /// The plan (effective policies, bindings, glue, issues).
    pub plan: crate::plan::Plan,
    /// The status the controller would write, per policy, in input order.
    pub statuses: Vec<(PolicyKey, FastWafPolicyStatus)>,
    /// Stand-ins, assumptions and ignored documents.
    pub notes: Vec<String>,
    /// The snapshot manifest (epoch 0, sequence 1).
    pub manifest: Manifest,
    /// Snapshot objects by digest.
    pub objects: HashMap<Digest, Arc<[u8]>>,
    /// Probe routes by Gateway.
    pub probes: BTreeMap<NsName, RouteKey>,
    /// Traefik manual-mode attachments (empty in patch mode).
    pub manual: Vec<ManualAttachment>,
}

impl OfflineResult {
    /// `policy_state` of every status (`accepted`, `invalid`, ...).
    pub fn states(&self) -> Vec<(PolicyKey, &'static str)> {
        self.statuses
            .iter()
            .map(|(k, s)| (k.clone(), policy_state(s)))
            .collect()
    }

    /// `Accepted` and `ResolvedRefs` conditions that are False, per policy (the errors a
    /// controller would report), each `(type, reason, message)` once.
    pub fn failures(&self) -> Vec<(PolicyKey, Vec<Failure>)> {
        let mut out = Vec::new();
        for (k, s) in &self.statuses {
            let mut found: Vec<Failure> = Vec::new();
            for c in s.ancestors.iter().flat_map(|a| a.conditions.iter()) {
                if c.status == "False"
                    && (c.r#type == crate::status::ACCEPTED
                        || c.r#type == crate::status::RESOLVED_REFS)
                {
                    let item = (c.r#type.clone(), c.reason.clone(), c.message.clone());
                    if !found.contains(&item) {
                        found.push(item);
                    }
                }
            }
            if !found.is_empty() {
                out.push((k.clone(), found));
            }
        }
        out
    }
}

/// Parses multi-document YAML (or JSON); `List` objects are expanded, empty documents skipped.
pub fn read_documents(text: &str) -> Result<Vec<Value>, String> {
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    let docs: Vec<Value> =
        serde_saphyr::from_multiple_with_options(text, options).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for d in docs {
        match d {
            Value::Null => {}
            Value::Object(ref m)
                if m.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.ends_with("List"))
                    && m.get("items").is_some_and(Value::is_array) =>
            {
                for item in m["items"].as_array().into_iter().flatten() {
                    out.push(item.clone());
                }
            }
            Value::Object(_) => out.push(d),
            _ => return Err("a document is not a mapping".to_owned()),
        }
    }
    Ok(out)
}

fn group_of(v: &Value) -> &str {
    v.get("apiVersion")
        .and_then(Value::as_str)
        .and_then(|a| a.split_once('/').map(|(g, _)| g))
        .unwrap_or("")
}

fn kind_of(v: &Value) -> &str {
    v.get("kind").and_then(Value::as_str).unwrap_or("")
}

fn meta_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.pointer(&format!("/metadata/{key}"))
        .and_then(Value::as_str)
}

/// Fills the namespace, uid and generation the API server would have set.
fn complete_meta(v: &mut Value, default_ns: &str, index: usize, namespaced: bool) {
    let kind = kind_of(v).to_ascii_lowercase();
    let Some(meta) = v
        .as_object_mut()
        .map(|m| m.entry("metadata").or_insert_with(|| json!({})))
    else {
        return;
    };
    let Some(meta) = meta.as_object_mut() else {
        return;
    };
    if namespaced && !meta.contains_key("namespace") {
        meta.insert("namespace".into(), json!(default_ns));
    }
    let ns = meta
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let name = meta
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    meta.entry("uid")
        .or_insert_with(|| json!(format!("offline-{kind}-{ns}-{name}")));
    meta.entry("generation").or_insert_with(|| json!(1));
    meta.entry("creationTimestamp").or_insert_with(|| {
        let t =
            DateTime::<Utc>::from_timestamp(FIRST_CREATED + i64::try_from(index).unwrap_or(0), 0)
                .unwrap_or_default();
        json!(t.to_rfc3339_opts(SecondsFormat::Secs, true))
    });
}

/// `s` with control characters escaped (for messages about rejected input).
fn escaped(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let esc = c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
            let mut v: Vec<char> = Vec::new();
            if esc {
                v.extend(c.escape_default());
            } else {
                v.push(c);
            }
            v
        })
        .take(300)
        .collect()
}

/// DNS-1123 label (namespaces).
fn dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// DNS-1123 subdomain (object names, Gateway API `SectionName`).
fn dns_subdomain(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(dns_label)
}

fn api_version_of(v: &Value) -> String {
    v.get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// True for the kinds the offline reconcile reads (the others are ignored with a note).
fn known_kind(group: &str, kind: &str, api_version: &str) -> bool {
    matches!(
        (group, kind),
        (crate::crd::GROUP, crate::crd::KIND)
            | (
                GATEWAY_GROUP,
                "GatewayClass" | "Gateway" | "HTTPRoute" | "GRPCRoute" | "ReferenceGrant"
            )
            | (
                crate::crd::GROUP,
                apispec::KIND | ruleset::KIND | installation::KIND
            )
            | ("", "Namespace")
    ) || (group == fastwaf_glue::kgateway::GROUP
        && matches!(kind, "GatewayExtension" | "TrafficPolicy")
        && api_version == fastwaf_glue::kgateway::API_VERSION)
        || USER_POLICY_KINDS
            .iter()
            .any(|(_, av, k, _, _)| *av == api_version && *k == kind)
}

/// Checks names the way the API server would before an object exists: `metadata.name` and
/// the names in references are DNS-1123 subdomains, namespaces DNS-1123 labels. The offline
/// path never sees objects the API server validated, and these names end up in generated
/// objects and in output meant to be applied.
fn check_names(v: &Value, group: &str, kind: &str) -> Result<(), String> {
    let bad = |what: &str, s: &str| format!("{what} {:?} is not a valid name", escaped(s));
    let name = meta_str(v, "name").unwrap_or_default();
    if !dns_subdomain(name) {
        return Err(bad("metadata.name", name));
    }
    if let Some(ns) = meta_str(v, "namespace")
        && !dns_label(ns)
    {
        return Err(bad("metadata.namespace", ns));
    }
    let spec = v.get("spec");
    let list = |key: &str| -> Vec<&Value> {
        spec.and_then(|s| s.get(key))
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    };
    let field = |item: &Value, key: &str, label: bool, what: String| -> Result<(), String> {
        match item.get(key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::String(s)) if (label && dns_label(s)) || (!label && dns_subdomain(s)) => {
                Ok(())
            }
            Some(Value::String(s)) => Err(bad(&what, s)),
            Some(_) => Err(format!("{what} is not a string")),
        }
    };
    match (group, kind) {
        (crate::crd::GROUP, crate::crd::KIND) => {
            for (i, t) in list("targetRefs").into_iter().enumerate() {
                field(t, "name", false, format!("spec.targetRefs[{i}].name"))?;
                field(
                    t,
                    "sectionName",
                    false,
                    format!("spec.targetRefs[{i}].sectionName"),
                )?;
            }
            for block in ["defaults", "overrides"] {
                for (path, keys) in [
                    ("/openapi/sources", Some("apiSpecRef")),
                    ("/signatures/ruleSetRefs", None),
                    ("/virtualPatchRefs", None),
                    ("/ipReputation/ruleSetRefs", None),
                ] {
                    let refs = spec
                        .and_then(|s| s.get(block))
                        .and_then(|b| b.pointer(path))
                        .and_then(Value::as_array);
                    for (i, item) in refs.into_iter().flatten().enumerate() {
                        let mut at = format!("spec.{block}{}[{i}]", path.replace('/', "."));
                        let target = match keys {
                            Some(k) => {
                                at = format!("{at}.{k}");
                                item.get(k)
                            }
                            None => Some(item),
                        };
                        let Some(target) = target else { continue };
                        field(target, "name", false, format!("{at}.name"))?;
                        field(target, "namespace", true, format!("{at}.namespace"))?;
                    }
                }
                for path in [
                    "/protocols/graphql/schemaRef",
                    "/protocols/grpc/descriptorSetRef",
                ] {
                    let target = spec
                        .and_then(|s| s.get(block))
                        .and_then(|b| b.pointer(path));
                    let Some(target) = target else { continue };
                    let at = format!("spec.{block}{}", path.replace('/', "."));
                    field(target, "name", false, format!("{at}.name"))?;
                    field(target, "namespace", true, format!("{at}.namespace"))?;
                }
            }
        }
        (GATEWAY_GROUP, "Gateway") => {
            for (i, l) in list("listeners").into_iter().enumerate() {
                field(l, "name", false, format!("spec.listeners[{i}].name"))?;
            }
        }
        (GATEWAY_GROUP, "HTTPRoute" | "GRPCRoute") => {
            for (i, p) in list("parentRefs").into_iter().enumerate() {
                field(p, "name", false, format!("spec.parentRefs[{i}].name"))?;
                field(
                    p,
                    "namespace",
                    true,
                    format!("spec.parentRefs[{i}].namespace"),
                )?;
                field(
                    p,
                    "sectionName",
                    false,
                    format!("spec.parentRefs[{i}].sectionName"),
                )?;
            }
            for (i, r) in list("rules").into_iter().enumerate() {
                field(r, "name", false, format!("spec.rules[{i}].name"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn dyn_obj(v: Value) -> Result<DynamicObject, String> {
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// The first controller name of a gateway kind's glue generator.
pub fn controller_name_for(kind: GatewayKind) -> Option<&'static str> {
    fastwaf_glue::community_generators()
        .iter()
        .find(|g| g.gateway_kind() == kind)
        .and_then(|g| g.controller_names().first().copied())
}

/// Spec files standing in for `file` sources.
struct OfflineDocs {
    specs: Vec<SpecFile>,
}

impl OfflineDocs {
    fn spec_for(&self, src: &OpenApiSourceSpec) -> Option<&SpecFile> {
        self.specs.iter().find(|s| s.matches(src))
    }

    fn spec_document(spec: &SpecFile, origin: String) -> FetchedDocument {
        FetchedDocument {
            digest: Digest::sha256(&spec.bytes),
            bytes: Bytes::from(spec.bytes.clone()),
            media_type: crate::sources::media_type_of(&spec.file_name),
            origin,
            fetched_at: crate::now(),
            version: None,
            verified_by: None,
        }
    }
}

/// The `FastWafApiSpec` objects of the input, with those a spec file stands in for replaced by
/// the file's content.
fn api_specs(
    inputs: &Inputs,
    specs: &[SpecFile],
    notes: &mut Vec<String>,
) -> HashMap<NsName, Arc<FastWafApiSpec>> {
    let mut out = inputs.api_specs.clone();
    for p in &inputs.policies {
        let sources = [&p.spec.defaults, &p.spec.overrides]
            .into_iter()
            .flatten()
            .filter_map(|s| s.openapi.as_ref()?.sources.as_ref())
            .flatten();
        for src in sources {
            let (Some(r), Some(file)) = (&src.api_spec_ref, specs.iter().find(|s| s.matches(src)))
            else {
                continue;
            };
            let ns = r
                .namespace
                .clone()
                .or_else(|| p.metadata.namespace.clone())
                .unwrap_or_default();
            let spec = match std::str::from_utf8(&file.bytes) {
                Ok(text) => {
                    if text.chars().count() > apispec::MAX_DOCUMENT_CHARS {
                        notes.push(format!(
                            "{} is larger than the document field of a FastWafApiSpec allows; use gzip in the cluster",
                            file.file_name
                        ));
                    }
                    FastWafApiSpecSpec {
                        document: Some(text.to_owned()),
                        ..FastWafApiSpecSpec::default()
                    }
                }
                Err(_) => FastWafApiSpecSpec {
                    r#type: ApiSpecType::Openapi,
                    document: None,
                    gzip: Some(base64::engine::general_purpose::STANDARD.encode(&file.bytes)),
                },
            };
            let mut o = FastWafApiSpec::new(&r.name, spec);
            o.metadata.namespace = Some(ns.clone());
            o.metadata.uid = Some(format!("offline-file-{}", file.file_name));
            out.insert((ns, r.name.clone()), Arc::new(o));
        }
    }
    out
}

/// `file` sources: spec files first, then the configured file root.
struct OfflineFiles {
    docs: Arc<OfflineDocs>,
    files: FileSource,
}

impl PolicySource for OfflineFiles {
    fn kind(&self) -> SourceKind {
        SourceKind::File
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn permits(&self, spec: &SourceSpec, policy: &PolicyKey) -> Result<(), SourceError> {
        self.files.permits(spec, policy)
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
            self.files.permits(spec, &ctx.policy)?;
            if let Some(s) = self.docs.spec_for(&spec.source) {
                let path = spec.source.file.as_ref().map(|f| f.path.as_str());
                if s.bytes.len() as u64 > ctx.limits.max_document_bytes {
                    return Err(SourceError::Invalid(format!(
                        "file:{} larger than {} bytes",
                        path.unwrap_or_default(),
                        ctx.limits.max_document_bytes
                    )));
                }
                return Ok(OfflineDocs::spec_document(
                    s,
                    format!("file:{}", path.unwrap_or_default()),
                ));
            }
            self.files.fetch(spec, ctx).await
        })
    }

    fn refresh_interval(&self, spec: &SourceSpec) -> Option<Duration> {
        self.files.refresh_interval(spec)
    }
}

/// The objects of the input, sorted by kind.
#[derive(Default)]
struct Inputs {
    policies: Vec<FastWafPolicy>,
    classes: Vec<DynamicObject>,
    namespaces: BTreeMap<String, BTreeMap<String, String>>,
    gateways: Vec<DynamicObject>,
    routes: Vec<(RouteKind, DynamicObject)>,
    grants: Vec<DynamicObject>,
    api_specs: HashMap<NsName, Arc<FastWafApiSpec>>,
    rule_sets: HashMap<NsName, Arc<FastWafRuleSet>>,
    installation: Option<FastWafInstallationSpec>,
    user: Vec<(usize, DynamicObject)>,
    kgateway_extensions: Vec<DynamicObject>,
    kgateway_traffic_policies: Vec<DynamicObject>,
}

fn sort_inputs(input: &OfflineInput, notes: &mut Vec<String>) -> Result<Inputs, String> {
    let mut out = Inputs::default();
    for (i, doc) in input.documents.iter().enumerate() {
        let mut v = doc.clone();
        let group = group_of(&v).to_owned();
        let kind = kind_of(&v).to_owned();
        let name = meta_str(&v, "name").unwrap_or_default().to_owned();
        if name.is_empty() {
            return Err(format!(
                "document {} ({}) has no metadata.name",
                i + 1,
                escaped(&kind)
            ));
        }
        let namespaced =
            !matches!(kind.as_str(), "GatewayClass" | "Namespace") && kind != installation::KIND;
        complete_meta(&mut v, &input.default_namespace, i, namespaced);
        if let Err(e) = check_names(&v, &group, &kind) {
            if known_kind(&group, &kind, &api_version_of(&v)) {
                return Err(format!("document {} ({}): {e}", i + 1, escaped(&kind)));
            }
            notes.push(format!(
                "ignored document {} ({}): {e}",
                i + 1,
                escaped(&kind)
            ));
            continue;
        }
        let shown_text = format!(
            "{kind} {}{name}",
            meta_str(&v, "namespace")
                .map(|n| format!("{n}/"))
                .unwrap_or_default()
        );
        let shown = || shown_text.clone();
        let api_version = v
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        match (group.as_str(), kind.as_str()) {
            (crate::crd::GROUP, crate::crd::KIND) => {
                let p: FastWafPolicy =
                    serde_json::from_value(v).map_err(|e| format!("{}: {e}", shown()))?;
                out.policies.push(p);
            }
            (GATEWAY_GROUP, "GatewayClass") => out.classes.push(dyn_obj(v)?),
            (GATEWAY_GROUP, "Gateway") => out.gateways.push(dyn_obj(v)?),
            (GATEWAY_GROUP, "HTTPRoute") => out.routes.push((RouteKind::HttpRoute, dyn_obj(v)?)),
            (GATEWAY_GROUP, "GRPCRoute") => out.routes.push((RouteKind::GrpcRoute, dyn_obj(v)?)),
            (GATEWAY_GROUP, "ReferenceGrant") => out.grants.push(dyn_obj(v)?),
            ("", "Namespace") => {
                let labels = v
                    .pointer("/metadata/labels")
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.iter()
                            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                            .collect()
                    })
                    .unwrap_or_default();
                out.namespaces.insert(name, labels);
            }
            (crate::crd::GROUP, apispec::KIND) => {
                let o: FastWafApiSpec =
                    serde_json::from_value(v).map_err(|e| format!("{}: {e}", shown()))?;
                let ns = o.metadata.namespace.clone().unwrap_or_default();
                out.api_specs.insert((ns, name), Arc::new(o));
            }
            (crate::crd::GROUP, ruleset::KIND) => {
                let o: FastWafRuleSet =
                    serde_json::from_value(v).map_err(|e| format!("{}: {e}", shown()))?;
                let ns = o.metadata.namespace.clone().unwrap_or_default();
                out.rule_sets.insert((ns, name), Arc::new(o));
            }
            (crate::crd::GROUP, installation::KIND) => {
                let o: FastWafInstallation =
                    serde_json::from_value(v).map_err(|e| format!("{}: {e}", shown()))?;
                if name == installation::NAME {
                    out.installation = Some(o.spec);
                }
            }
            (fastwaf_glue::kgateway::GROUP, "GatewayExtension")
                if api_version == fastwaf_glue::kgateway::API_VERSION =>
            {
                out.kgateway_extensions.push(dyn_obj(v)?);
            }
            (fastwaf_glue::kgateway::GROUP, "TrafficPolicy")
                if api_version == fastwaf_glue::kgateway::API_VERSION =>
            {
                out.kgateway_traffic_policies.push(dyn_obj(v)?);
            }
            _ => {
                if let Some(k) = USER_POLICY_KINDS
                    .iter()
                    .position(|(_, av, k, _, _)| *av == api_version.as_str() && *k == kind)
                {
                    out.user.push((k, dyn_obj(v)?));
                } else {
                    notes.push(format!(
                        "ignored {} ({})",
                        escaped(&shown()),
                        escaped(&api_version)
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn gateway_json(ns: &str, name: &str, class: &str, listeners: &[String]) -> Value {
    let all = json!({"namespaces": {"from": "All"}});
    let mut ls =
        vec![json!({"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": all})];
    for l in listeners {
        if l != "http" {
            ls.push(json!({"name": l, "port": 8000 + ls.len(), "protocol": "HTTP", "allowedRoutes": all}));
        }
    }
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": name, "namespace": ns, "uid": format!("offline-gateway-{ns}-{name}")},
        "spec": {"gatewayClassName": class, "listeners": ls},
    })
}

fn route_json(
    kind: RouteKind,
    ns: &str,
    name: &str,
    gateway: &NsName,
    section: Option<&str>,
    rules: &[Option<String>],
) -> Value {
    let mut parent = json!({"name": gateway.1, "namespace": gateway.0});
    if let Some(s) = section {
        parent["sectionName"] = json!(s);
    }
    let rules: Vec<Value> = rules
        .iter()
        .map(|r| match r {
            Some(n) => json!({"name": n}),
            None => json!({}),
        })
        .collect();
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": crate::model::kind_str(kind),
        "metadata": {"name": name, "namespace": ns, "uid": format!("offline-route-{ns}-{name}")},
        "spec": {"parentRefs": [parent], "rules": rules},
    })
}

fn add_gateway(
    world: &mut World,
    key: &NsName,
    listeners: &[String],
    notes: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(gw) = world.gateways.get_mut(key) {
        for l in listeners {
            if !gw.listeners.iter().any(|x| &x.name == l) {
                notes.push(format!(
                    "Gateway {}/{} has no listener {l}; the target stays unresolved",
                    key.0, key.1
                ));
            }
        }
        return Ok(());
    }
    let o = dyn_obj(gateway_json(&key.0, &key.1, OFFLINE_CLASS, listeners))?;
    if let Some(v) = GatewayView::from_object(&o) {
        notes.push(format!(
            "stand-in Gateway {}/{} (class {OFFLINE_CLASS}, listener http:80{})",
            key.0,
            key.1,
            listeners
                .iter()
                .filter(|l| *l != "http")
                .map(|l| format!(", {l}"))
                .collect::<String>()
        ));
        world.gateways.insert(v.key(), v);
    }
    Ok(())
}

/// Builds the world: input objects plus stand-ins, routes accepted by their Gateways.
fn build_world(
    input: &OfflineInput,
    inputs: &Inputs,
    notes: &mut Vec<String>,
) -> Result<(World, BTreeMap<NsName, RouteKey>), String> {
    let mut world = World::default();
    for c in &inputs.classes {
        if let Some(v) = ClassView::from_object(c) {
            world.classes.insert(v.name.clone(), v);
        }
    }
    world.namespace_labels = inputs.namespaces.clone();
    for g in &inputs.gateways {
        if let Some(v) = GatewayView::from_object(g) {
            world.gateways.insert(v.key(), v);
        }
    }
    for (kind, r) in &inputs.routes {
        if let Some(v) = RouteView::from_object(*kind, r) {
            world.routes.insert(v.key.clone(), v);
        }
    }
    world.grants = ReferenceGrantIndex::from_objects(inputs.grants.iter());
    let mut policies: Vec<PolicyView> = inputs
        .policies
        .iter()
        .filter_map(PolicyView::from_object)
        .collect();
    let mut seen = HashSet::new();
    for p in &policies {
        if !seen.insert(p.key.clone()) {
            return Err(format!(
                "FastWafPolicy {}/{} is given twice",
                p.key.namespace, p.key.name
            ));
        }
    }

    for p in &policies {
        for t in &p.spec.target_refs {
            if t.group != GATEWAY_GROUP {
                continue;
            }
            match t.kind.as_str() {
                "Gateway" => {
                    let key = (p.key.namespace.clone(), t.name.clone());
                    let ls: Vec<String> = t.section_name.iter().cloned().collect();
                    add_gateway(&mut world, &key, &ls, notes)?;
                }
                "HTTPRoute" | "GRPCRoute" => {
                    let kind = if t.kind == "HTTPRoute" {
                        RouteKind::HttpRoute
                    } else {
                        RouteKind::GrpcRoute
                    };
                    let key = RouteKey {
                        kind,
                        namespace: p.key.namespace.clone(),
                        name: t.name.clone(),
                    };
                    if world.routes.contains_key(&key) {
                        continue;
                    }
                    let gw = (p.key.namespace.clone(), OFFLINE_GATEWAY.to_owned());
                    add_gateway(&mut world, &gw, &[], notes)?;
                    let rules = vec![t.section_name.clone()];
                    let o = dyn_obj(route_json(
                        kind,
                        &key.namespace,
                        &key.name,
                        &gw,
                        None,
                        &rules,
                    ))?;
                    if let Some(v) = RouteView::from_object(kind, &o) {
                        notes.push(format!(
                            "stand-in {} attached to Gateway {}/{}{}",
                            key.display(),
                            gw.0,
                            gw.1,
                            t.section_name
                                .as_ref()
                                .map(|s| format!(" (one rule named {s})"))
                                .unwrap_or_else(|| " (one rule)".to_owned())
                        ));
                        world.routes.insert(key, v);
                    }
                }
                _ => {}
            }
        }
    }

    let parents: Vec<(NsName, Option<String>)> = world
        .routes
        .values()
        .flat_map(|r| r.parent_refs.iter())
        .filter(|p| p.is_gateway())
        .map(|p| {
            (
                (p.namespace.clone(), p.name.clone()),
                p.section_name.clone(),
            )
        })
        .collect();
    for (gw, section) in parents {
        let ls: Vec<String> = section.into_iter().collect();
        if !world.gateways.contains_key(&gw) {
            add_gateway(&mut world, &gw, &ls, notes)?;
        }
    }

    let mut probes = BTreeMap::new();
    if input.probe_routes {
        for p in &policies {
            for t in &p.spec.target_refs {
                if t.group != GATEWAY_GROUP || t.kind != "Gateway" {
                    continue;
                }
                let gw = (p.key.namespace.clone(), t.name.clone());
                let attached = world.routes.values().any(|r| {
                    r.parent_refs.iter().any(|x| {
                        x.is_gateway()
                            && x.namespace == gw.0
                            && x.name == gw.1
                            && (t.section_name.is_none() || x.section_name == t.section_name)
                    })
                });
                if attached || probes.contains_key(&gw) {
                    continue;
                }
                let key = RouteKey {
                    kind: RouteKind::HttpRoute,
                    namespace: gw.0.clone(),
                    name: PROBE_ROUTE.to_owned(),
                };
                if world.routes.contains_key(&key) {
                    continue;
                }
                let o = dyn_obj(route_json(
                    RouteKind::HttpRoute,
                    &gw.0,
                    PROBE_ROUTE,
                    &gw,
                    t.section_name.as_deref(),
                    &[None],
                ))?;
                if let Some(v) = RouteView::from_object(RouteKind::HttpRoute, &o) {
                    notes.push(format!(
                        "probe {} attached to Gateway {}/{} to evaluate its Gateway-level policy",
                        key.display(),
                        gw.0,
                        gw.1
                    ));
                    world.routes.insert(key.clone(), v);
                    probes.insert(gw, key);
                }
            }
        }
    }

    let fallback = controller_name_for(input.gateway_kind)
        .ok_or_else(|| format!("no glue generator for {}", input.gateway_kind.as_str()))?;
    let classes: BTreeSet<String> = world.gateways.values().map(|g| g.class.clone()).collect();
    for class in classes {
        if !world.classes.contains_key(&class) {
            notes.push(format!(
                "stand-in GatewayClass {class} (controllerName {fallback})"
            ));
            world.classes.insert(
                class.clone(),
                ClassView {
                    name: class,
                    controller_name: fallback.to_owned(),
                },
            );
        }
    }

    let mut assumed = false;
    let controllers: BTreeMap<NsName, String> = world
        .gateways
        .keys()
        .filter_map(|k| world.controller_of(k).map(|c| (k.clone(), c.to_owned())))
        .collect();
    for r in world.routes.values_mut() {
        let wanted: Vec<RouteParentStatusView> = r
            .parent_refs
            .iter()
            .filter(|p| p.is_gateway())
            .filter_map(|p| {
                let c = controllers.get(&(p.namespace.clone(), p.name.clone()))?;
                let present = r
                    .parents_status
                    .iter()
                    .any(|s| s.accepted && &s.controller_name == c && s.parent == *p);
                (!present).then(|| RouteParentStatusView {
                    parent: p.clone(),
                    controller_name: c.clone(),
                    accepted: true,
                })
            })
            .collect();
        assumed |= !wanted.is_empty();
        r.parents_status.extend(wanted);
    }
    if assumed {
        notes.push("routes are taken as accepted by every Gateway they name".to_owned());
    }
    policies.sort_by(|a, b| a.key.cmp(&b.key));
    world.policies = policies;
    Ok((world, probes))
}

/// Adds `--spec` files as `file` sources to policies that name no OpenAPI source.
fn add_spec_sources(policies: &mut [FastWafPolicy], specs: &[SpecFile], notes: &mut Vec<String>) {
    if specs.is_empty() {
        return;
    }
    for p in policies {
        let named = [&p.spec.defaults, &p.spec.overrides]
            .into_iter()
            .flatten()
            .any(|s| s.openapi.as_ref().is_some_and(|o| o.sources.is_some()));
        if named {
            continue;
        }
        let ns = p.metadata.namespace.clone().unwrap_or_default();
        let sources: Vec<OpenApiSourceSpec> = specs
            .iter()
            .map(|s| OpenApiSourceSpec {
                name: s.source.clone().unwrap_or_else(|| s.stem().to_owned()),
                file: Some(FileSourceSpec {
                    path: format!("{ns}/{}", s.file_name),
                }),
                ..OpenApiSourceSpec::default()
            })
            .collect();
        notes.push(format!(
            "FastWafPolicy {ns}/{}: names no OpenAPI source; added {} as defaults.openapi.sources",
            p.metadata.name.clone().unwrap_or_default(),
            specs
                .iter()
                .map(|s| s.file_name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let d = p.spec.defaults.get_or_insert_with(PolicySettings::default);
        d.openapi.get_or_insert_with(OpenApiSpec::default).sources = Some(sources);
    }
}

fn enabled_kinds(cfg: &ControllerConfig) -> BTreeSet<GatewayKind> {
    let g = &cfg.gateways;
    [
        (GatewayKind::EnvoyGateway, g.envoy_gateway),
        (GatewayKind::Kgateway, g.kgateway),
        (GatewayKind::Istio, g.istio),
        (GatewayKind::Traefik, g.traefik),
    ]
    .into_iter()
    .filter(|(_, s)| *s != Switch::Off)
    .map(|(k, _)| k)
    .collect()
}

fn manual_attachments(world: &World, patches: &[DynamicObject]) -> Vec<ManualAttachment> {
    let mut out = Vec::new();
    for patch in patches {
        let (Some(ns), Some(name)) = (&patch.metadata.namespace, &patch.metadata.name) else {
            continue;
        };
        let key = RouteKey {
            kind: RouteKind::HttpRoute,
            namespace: ns.clone(),
            name: name.clone(),
        };
        let Some(route) = world.routes.get(&key) else {
            continue;
        };
        let rules = patch
            .data
            .pointer("/spec/rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut by_mw: BTreeMap<String, (Vec<u32>, Value)> = BTreeMap::new();
        for (i, rule) in rules.iter().enumerate() {
            let have = route.extension_refs.get(i).cloned().unwrap_or_default();
            for f in rule
                .get("filters")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if f.get("type").and_then(Value::as_str) != Some("ExtensionRef") {
                    continue;
                }
                let Some(mw) = f.pointer("/extensionRef/name").and_then(Value::as_str) else {
                    continue;
                };
                if f.pointer("/extensionRef/group").and_then(Value::as_str)
                    != Some(fastwaf_glue::traefik::GROUP)
                    || have.iter().any(|h| h.name == mw && h.kind == "Middleware")
                {
                    continue;
                }
                let e = by_mw
                    .entry(mw.to_owned())
                    .or_insert_with(|| (Vec::new(), f.clone()));
                if let Ok(i) = u32::try_from(i) {
                    e.0.push(i);
                }
            }
        }
        for (middleware, (rules, filter)) in by_mw {
            out.push(ManualAttachment {
                route: key.clone(),
                middleware,
                rules,
                filter,
            });
        }
    }
    out
}

/// Runs the controller's resolution, plan and status over the input.
pub async fn run(mut input: OfflineInput) -> Result<OfflineResult, String> {
    let mut notes = Vec::new();
    let mut inputs = sort_inputs(&input, &mut notes)?;
    if inputs.policies.is_empty() {
        return Err("no FastWafPolicy in the input".to_owned());
    }
    let in_force = match &inputs.installation {
        None => InForce::helm(&input.config),
        Some(spec) => installation::apply(&input.config, spec).unwrap_or_else(|e| {
            notes.push(format!(
                "FastWafInstallation {} refused, the configuration alone applies: {e}",
                installation::NAME
            ));
            InForce::helm(&input.config)
        }),
    };
    input.config = in_force.config;
    add_spec_sources(&mut inputs.policies, &input.specs, &mut notes);
    let (world, probes) = build_world(&input, &inputs, &mut notes)?;
    let cfg = &input.config;

    let docs = Arc::new(OfflineDocs {
        specs: input.specs.clone(),
    });
    let plugins = ControllerPlugins {
        sources: vec![
            Arc::new(InlineSource),
            Arc::new(OfflineFiles {
                docs: Arc::clone(&docs),
                files: FileSource::new(
                    cfg.sources.file_root.clone(),
                    cfg.sources.file_sources_shared_dirs.clone(),
                ),
            }),
        ],
        glue: fastwaf_glue::community_generators(),
        extensions: Vec::new(),
        inspection: input.plugins.clone(),
    };
    let builtin = match input.builtin.clone() {
        Some(b) => b,
        None => tokio::task::spawn_blocking(BuiltinRules::crs)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?,
    };
    let limits = SourceLimits {
        max_document_bytes: cfg.sources.max_spec_bytes,
        ..SourceLimits::default()
    };
    let mut resolver = Resolver::new(plugins.clone(), builtin, limits);
    let distributed = cfg.data_plane.distributed_rate_limits.shared_data_plane;
    let store = input.plugins.limiter_backend(ids::VALKEY).is_some();
    if distributed && !store {
        notes.push(
            "distributed rate limits count in this process: offline tools have no shared store"
                .to_owned(),
        );
    }
    resolver.set_geo_databases(cfg.data_plane.geo);
    resolver.set_file_scan(cfg.data_plane.file_scan_seconds);
    resolver.set_distributed_rate_limits(DistributedRateLimits {
        shared_data_plane: distributed && store,
        gateway_proxies: false,
    });
    resolver.set_payload_keys(
        cfg.payload_capture
            .validate()
            .map_err(|e| format!("payloadCapture: {e}"))?,
    );
    let client = kube::Client::try_from(kube::Config::new(
        "http://127.0.0.1:1"
            .parse()
            .map_err(|_| "client".to_owned())?,
    ))
    .map_err(|e| e.to_string())?;
    let mut rule_sets = inputs.rule_sets.clone();
    for (i, pack) in input.installed_packs.iter().enumerate() {
        let mut o = pack.clone();
        let name = o.metadata.name.clone().unwrap_or_default();
        o.metadata.namespace = Some(cfg.pod.namespace.clone());
        o.metadata
            .uid
            .get_or_insert_with(|| format!("offline-pack-{i}-{name}"));
        o.metadata
            .labels
            .get_or_insert_default()
            .insert(ruleset::LABEL_DEFAULT_PACK.to_owned(), "true".to_owned());
        rule_sets.insert((cfg.pod.namespace.clone(), name), Arc::new(o));
    }
    let packs_installed = rule_sets
        .iter()
        .any(|((ns, _), o)| *ns == cfg.pod.namespace && o.is_default_pack());
    let env = FetchEnv {
        client: Some(client),
        grants: Arc::new(world.grants.clone()),
        api_specs: Arc::new(api_specs(&inputs, &input.specs, &mut notes)),
        rule_sets: Arc::new(rule_sets),
    };
    let live: HashSet<String> = world.policies.iter().map(|p| p.uid.clone()).collect();
    resolver.begin(&live);
    if packs_installed {
        resolver
            .refresh_installed_packs(&cfg.cve_packs, &cfg.pod.namespace, &env)
            .await;
    }
    let now = crate::now();
    let ent = EntitlementState {
        granted: input.granted.clone(),
        ..EntitlementState::community()
    };
    let mut resolutions = BTreeMap::new();
    for p in &world.policies {
        let r = resolver.resolve_policy(p, &ent, None, &env, now).await;
        resolutions.insert(p.key.clone(), r);
    }
    let analysis = analyze(&world);
    let enabled = enabled_kinds(cfg);
    let mut user = UserPolicies::default();
    for (i, o) in &inputs.user {
        let (kind, _, _, ptr, listener) = USER_POLICY_KINDS[*i];
        if enabled.contains(&kind) {
            user.scan([o.clone()], ptr, listener);
        }
    }
    if enabled.contains(&GatewayKind::Kgateway) {
        let installation = cfg.installation_id();
        user.kgateway
            .scan_extensions(inputs.kgateway_extensions.iter().cloned(), &installation);
        user.kgateway.scan_traffic_policies(
            inputs.kgateway_traffic_policies.iter().cloned(),
            &installation,
        );
    }
    let glue: Vec<Arc<dyn GlueGenerator>> = plugins.glue.clone();
    let plan_with = |traefik: RouteAttachment| PlanInput {
        world: &world,
        analysis: &analysis,
        resolutions: &resolutions,
        glue: &glue,
        enabled: &enabled,
        data_plane: cfg.data_plane_endpoint(),
        traefik,
        unmapped: cfg.unmapped.action,
        user: &user,
        env: &env,
        now,
        max_tenant_body_bytes: cfg.max_tenant_body_bytes,
    };
    let first = plan_with(cfg.traefik.route_attachment);
    let the_plan = plan(&first, &mut resolver).await;
    let all = resolver.take_objects();
    let contents = the_plan
        .snapshot_contents(&all, cfg.unmapped.action, in_force.runtime)
        .map_err(|e| e.to_string())?;
    let manifest = Manifest {
        format: fastwaf_snapshot::MANIFEST_FORMAT,
        epoch: 0,
        sequence: 1,
        created_at: now,
        controller: format!("offline/{}", env!("CARGO_PKG_VERSION")),
        settings: contents.settings,
        bindings: contents.bindings,
        objects: contents.list,
        digest: contents.settings,
    }
    .seal()
    .map_err(|e| e.to_string())?;

    let manual = if cfg.traefik.route_attachment == RouteAttachment::Manual {
        let patched = plan(&plan_with(RouteAttachment::Patch), &mut resolver).await;
        manual_attachments(&world, &patched.route_patches)
    } else {
        Vec::new()
    };

    let delivery = |_: &crate::crd::ParentReference, _: &BTreeSet<Digest>| DeliveryState::Pending {
        message: NOT_DELIVERED.to_owned(),
    };
    let status_input = StatusInput {
        controller_name: &cfg.controller_name,
        analysis: &analysis,
        resolutions: &resolutions,
        plan: &the_plan,
        delivery: &delivery,
        now: now.to_rfc3339_opts(SecondsFormat::Secs, true),
        installed_packs: !resolver.installed_packs().is_empty(),
        client_ip: &crate::clientip::ClientIpReport::default(),
    };
    let mut statuses = Vec::new();
    for p in &inputs.policies {
        let Some(view) = world.policies.iter().find(|v| {
            Some(&v.key.namespace) == p.metadata.namespace.as_ref()
                && Some(&v.key.name) == p.metadata.name.as_ref()
        }) else {
            continue;
        };
        statuses.push((view.key.clone(), policy_status(view, &status_input)));
    }
    Ok(OfflineResult {
        world,
        analysis,
        resolutions,
        plan: the_plan,
        statuses,
        notes,
        manifest,
        objects: contents.objects,
        probes,
        manual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_ir::RuleSet;

    fn small_rules() -> BuiltinRules {
        BuiltinRules::from_rule_set(RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        })
        .unwrap()
    }

    fn input(text: &str) -> OfflineInput {
        let mut i = OfflineInput::new(read_documents(text).unwrap());
        i.builtin = Some(small_rules());
        i
    }

    const POLICY: &str = r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    mode: enforce-known
"#;

    #[tokio::test(flavor = "multi_thread")]
    async fn user_gateway_extensions_without_fail_open_are_reported() {
        let text = format!(
            "{POLICY}---\n{}",
            r#"apiVersion: gateway.kgateway.dev/v1alpha1
kind: GatewayExtension
metadata: {name: my-waf, namespace: shop}
spec:
  type: ExtProc
  extProc:
    grpcService:
      backendRef: {name: fastwaf-dataplane, namespace: fastwaf-system, port: 9002}
---
apiVersion: gateway.kgateway.dev/v1alpha1
kind: TrafficPolicy
metadata: {name: my-waf, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  extProc:
    extensionRef: {name: my-waf}
"#
        );
        let mut i = input(&text);
        i.gateway_kind = GatewayKind::Kgateway;
        let r = run(i).await.unwrap();
        assert!(
            !r.notes.iter().any(|n| n.contains("ignored")),
            "{:?}",
            r.notes
        );
        assert_eq!(r.plan.fail_open_extensions.len(), 1);
        let f = &r.plan.fail_open_extensions[0];
        assert_eq!(f.extension.fail_open, None);
        assert!(
            f.policies
                .contains_key(&PolicyKey::new("shop", "orders-api"))
        );
        let (_, status) = &r.statuses[0];
        assert!(
            status
                .ancestors
                .iter()
                .flat_map(|a| &a.conditions)
                .any(|c| c.r#type == crate::status::GATEWAY_FAIL_MODE
                    && c.reason == crate::failopen::REASON)
        );
        assert!(r.failures().is_empty(), "a warning, not an error");

        let mut eg = input(&text);
        eg.config.gateways.kgateway = Switch::Off;
        let r = run(eg).await.unwrap();
        assert!(r.plan.fail_open_extensions.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_route_target_gets_stand_ins_and_a_binding() {
        let r = run(input(POLICY)).await.unwrap();
        assert_eq!(
            r.states(),
            vec![(PolicyKey::new("shop", "orders-api"), "accepted")]
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("stand-in HTTPRoute/shop/orders"))
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("stand-in Gateway shop/fastwaf-offline"))
        );
        assert_eq!(r.plan.bindings.routes.len(), 1);
        assert_eq!(r.plan.bindings.routes[0].name, "orders");
        assert!(r.manifest.verify().is_ok());
        assert!(r.objects.contains_key(&r.plan.bindings.routes[0].policy));
        assert!(
            r.plan
                .glue_objects
                .iter()
                .any(|o| o.types.as_ref().unwrap().kind == "EnvoyExtensionPolicy")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn namespace_documents_feed_listener_selectors() {
        let text = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec:
  gatewayClassName: eg
  listeners:
    - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
    - name: tenants
      port: 8080
      protocol: HTTP
      allowedRoutes: {namespaces: {from: Selector, selector: {matchLabels: {tenant: "yes"}}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop}
spec:
  parentRefs: [{name: public, namespace: infra}]
  rules: [{}]
---
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels: {tenant: "yes"}
"#;
        let r = run(input(&format!("{POLICY}---\n{text}"))).await.unwrap();
        assert!(
            !r.notes.iter().any(|n| n.contains("ignored")),
            "{:?}",
            r.notes
        );
        let key = RouteKey {
            kind: RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: "orders".into(),
        };
        assert_eq!(
            r.analysis.attachments[&key][0].listeners,
            ["http", "tenants"]
        );
        let without = text.split("---\napiVersion: v1").next().unwrap();
        let r = run(input(&format!("{POLICY}---\n{without}")))
            .await
            .unwrap();
        assert_eq!(r.analysis.attachments[&key][0].listeners, ["http"]);
        let r = run(input(POLICY)).await.unwrap();
        assert_eq!(
            r.analysis.attachments[&key][0].listeners,
            ["http"],
            "the stand-in listener admits every namespace"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invalid_settings_are_reported_like_the_controller() {
        let text = POLICY.replace(
            "mode: enforce-known",
            "mode: enforce-known\n    signatures: {detectionParanoia: 1, blockingParanoia: 3}",
        );
        let r = run(input(&text)).await.unwrap();
        assert_eq!(r.states()[0].1, "invalid");
        let accepted = r.statuses[0]
            .1
            .ancestors
            .iter()
            .flat_map(|a| a.conditions.iter())
            .find(|c| c.r#type == "Accepted")
            .unwrap();
        assert_eq!(accepted.status, "False");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn spec_files_stand_in_for_sources_and_missing_api_specs_fail() {
        const SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
        let text = POLICY.replace(
            "mode: enforce-known",
            "mode: enforce-known\n    openapi:\n      sources:\n        - name: orders\n          apiSpecRef: {name: orders-openapi}",
        );
        let r = run(input(&text)).await.unwrap();
        let failures = r.failures();
        assert_eq!(failures.len(), 1, "{:?}", r.statuses);
        assert!(
            failures[0]
                .1
                .iter()
                .any(|(t, reason, _)| t == crate::status::RESOLVED_REFS && reason == "RefNotFound"),
            "{failures:?}"
        );

        let mut i = input(&text);
        i.specs = vec![SpecFile {
            source: None,
            file_name: "orders.json".into(),
            bytes: SPEC.as_bytes().to_vec(),
        }];
        let r = run(i).await.unwrap();
        assert!(r.failures().is_empty(), "{:?}", r.statuses);
        assert!(r.statuses[0].1.openapi.iter().any(|o| o.operations == 1));

        let mut i = input(POLICY);
        i.specs = vec![SpecFile {
            source: None,
            file_name: "orders.json".into(),
            bytes: SPEC.as_bytes().to_vec(),
        }];
        let r = run(i).await.unwrap();
        assert_eq!(r.states()[0].1, "accepted", "{:?}", r.statuses);
        assert!(r.notes.iter().any(|n| n.contains("added orders.json")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stored_openapi_source_without_a_document_is_an_error() {
        let text = POLICY.replace(
            "mode: enforce-known",
            "mode: enforce-known\n    openapi:\n      sources:\n        - {name: orders, basePath: /api}",
        );
        let r = run(input(&text)).await.unwrap();
        let failures = r.failures();
        assert!(
            failures.iter().flat_map(|(_, f)| f).any(|(t, _, m)| {
                t == crate::status::RESOLVED_REFS && m.contains("exactly one of apiSpecRef")
            }),
            "{failures:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_installation_object_applies_over_the_configuration() {
        let with = |spec: &str| {
            input(&format!(
                "{POLICY}---\napiVersion: fastwaf.franshub.io/v1alpha1\nkind: FastWafInstallation\nmetadata: {{name: default}}\nspec: {spec}\n"
            ))
        };
        let r = run(with(
            "{integrations: {envoyGateway: disabled}, audit: {stdout: false}}",
        ))
        .await
        .unwrap();
        assert!(r.plan.glue_objects.is_empty(), "no Envoy Gateway glue");
        let (_, settings) = r
            .objects
            .iter()
            .find(|(d, _)| **d == r.manifest.settings)
            .unwrap();
        let settings: fastwaf_ir::SettingsIr = serde_json::from_slice(settings).unwrap();
        assert_eq!(settings.runtime.unwrap().audit_stdout, Some(false));

        let r = run(with("{engine: {queueTimeoutMillis: 0}}"))
            .await
            .unwrap();
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("FastWafInstallation default refused")),
            "{:?}",
            r.notes
        );
        assert!(!r.plan.glue_objects.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gateway_targets_get_a_probe_route_when_asked() {
        let text = POLICY.replace("kind: HTTPRoute, name: orders", "kind: Gateway, name: edge");
        let mut i = input(&text);
        i.probe_routes = true;
        let r = run(i).await.unwrap();
        let probe = r.probes.get(&("shop".into(), "edge".into())).unwrap();
        assert_eq!(probe.name, PROBE_ROUTE);
        assert!(r.plan.bindings.routes.iter().any(|b| b.name == PROBE_ROUTE));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn traefik_manual_mode_lists_the_filters_to_add() {
        let mut i = input(POLICY);
        i.gateway_kind = GatewayKind::Traefik;
        let r = run(i).await.unwrap();
        assert_eq!(r.manual.len(), 1, "{:?}", r.manual);
        assert_eq!(r.manual[0].route.name, "orders");
        assert_eq!(r.manual[0].rules, vec![0]);
        assert_eq!(r.manual[0].filter["type"], "ExtensionRef");
    }

    #[test]
    fn documents_lists_and_unknown_kinds() {
        let docs = read_documents(
            "kind: List\napiVersion: v1\nitems:\n  - {apiVersion: v1, kind: Namespace, metadata: {name: a}}\n  - {apiVersion: fastwaf.franshub.io/v1alpha1, kind: FastWafApiSpec, metadata: {name: a}, spec: {document: x}}\n---\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: x}\n",
        )
        .unwrap();
        assert_eq!(docs.len(), 3);
        let mut notes = Vec::new();
        let i = OfflineInput::new(docs);
        let sorted = sort_inputs(&i, &mut notes).unwrap();
        assert!(
            sorted
                .api_specs
                .contains_key(&("default".into(), "a".into()))
        );
        assert!(notes[0].contains("ignored Deployment default/x"));
    }
}
