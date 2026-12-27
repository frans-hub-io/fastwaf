//! The tool implementations of `fastwaf mcp`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::model::RouteKey;
use fastwaf_controller::offline::{OfflineInput, OfflineResult, SpecFile, read_documents};
use fastwaf_controller::status::policy_state;
use fastwaf_core::{BindingKey, BindingResolution, GatewayKind, PolicyKey};
use fastwaf_rules::catalog::RuleCatalog;
use fastwaf_snapshot::EngineSnapshot;
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::cluster::{self, ClusterOptions};
use super::{ToolError, ToolResult};
use crate::tooling::{
    HttpRequest, default_route, engine_snapshot, evaluate_detailed, new_input, parse_gateway_kind,
    parse_route, resolve_route, route_text,
};

/// Largest policy or manifest text accepted.
const MAX_YAML: usize = 4 * 1024 * 1024;
/// Most OpenAPI documents per call.
const MAX_SPECS: usize = 16;
/// Largest sample request body.
const MAX_REQUEST_BODY: usize = 1024 * 1024;

/// The JSON Schema of a tool's arguments.
pub fn schema_of<T: JsonSchema>() -> Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or_else(|_| json!({"type": "object"}))
}

/// `list_policies` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListPoliciesArgs {
    /// Only policies of this namespace (default: every namespace your kubeconfig may list).
    namespace: Option<String>,
    /// Only policies whose name contains this text.
    name: Option<String>,
}

/// An OpenAPI document standing in for a policy's OpenAPI source.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpecArg {
    /// The `openapi.sources[].name` this document stands in for; without it the file name is
    /// matched against the `apiSpecRef` name or `file` path of a source.
    name: Option<String>,
    /// File name (default `<name>.yaml`, or `openapi.yaml`).
    file_name: Option<String>,
    /// The OpenAPI document (YAML or JSON; Swagger 2.0, OpenAPI 3.0 or 3.1).
    content: String,
}

/// `effective_settings` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectiveArgs {
    /// The route, `[httproute/|grpcroute/]<namespace>/<name>[/rule/<index>]` (the audit log's
    /// `binding.ref` format), e.g. `httproute/shop/orders/rule/0`.
    route: String,
    /// Multi-document YAML (FastWafPolicy objects with the Gateways, routes, FastWafApiSpec
    /// and FastWafRuleSet objects they use) to compute from instead of the cluster. Missing Gateways and targeted routes
    /// get stand-ins.
    manifests: Option<String>,
    /// OpenAPI documents for the policies' OpenAPI sources (with `manifests`).
    specs: Option<Vec<SpecArg>>,
    /// Gateway kind of stand-in GatewayClasses: `envoy-gateway` (default), `kgateway`, `istio`
    /// or `traefik`.
    gateway_kind: Option<String>,
}

/// `explain_rule` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExplainRuleArgs {
    /// Rule id as audit findings name it: a CRS id (`942100`), a built-in or CVE pack rule
    /// (`strapi-0001`), an OpenAPI class (`openapi:bodySchema`) or a hard rule
    /// (`protocol.duplicateContentLength`).
    id: String,
}

/// `validate_policy` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateArgs {
    /// Multi-document YAML with one or more FastWafPolicy objects, optionally with the
    /// Gateways, HTTPRoutes, GRPCRoutes, ReferenceGrants, FastWafApiSpecs and
    /// FastWafRuleSets they use.
    policy: String,
    /// OpenAPI documents for the policies' OpenAPI sources.
    specs: Option<Vec<SpecArg>>,
    /// Gateway kind of stand-in GatewayClasses (default `envoy-gateway`).
    gateway_kind: Option<String>,
}

/// One sample HTTP request.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestArg {
    /// Method (default `GET`).
    method: Option<String>,
    /// Absolute URL (`https://api.example.com/orders?id=1`) or path with query (`/orders?id=1`).
    url: String,
    /// Request headers by name (e.g. `{"content-type": "application/json"}`).
    headers: Option<BTreeMap<String, String>>,
    /// Request body as text.
    body: Option<String>,
    /// Client address (default `198.51.100.7`).
    client_ip: Option<String>,
}

/// `test_request` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestRequestArgs {
    /// The request to evaluate.
    request: RequestArg,
    /// Route the request arrives on, `[httproute/|grpcroute/]<namespace>/<name>[/rule/<index>]`.
    /// Required without `policy`; with `policy` the default is the first target of the first
    /// policy.
    route: Option<String>,
    /// Multi-document YAML with the FastWafPolicy objects (and optionally Gateways, routes,
    /// API specs, rule sets) to evaluate against. Without it the cluster's objects are read.
    policy: Option<String>,
    /// OpenAPI documents for the policies' OpenAPI sources.
    specs: Option<Vec<SpecArg>>,
    /// Gateway kind of stand-in GatewayClasses (default `envoy-gateway`).
    gateway_kind: Option<String>,
}

/// `explain` arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExplainArgs {
    /// One audit log line of the data plane (`kubectl logs` output line, the JSON envelope,
    /// or the `fields` object).
    line: String,
}

fn args<T: DeserializeOwned>(v: Value) -> Result<T, ToolError> {
    serde_json::from_value(v).map_err(|e| ToolError::Invalid(e.to_string()))
}

fn crs() -> Result<BuiltinRules, ToolError> {
    static CRS: OnceLock<Result<BuiltinRules, String>> = OnceLock::new();
    CRS.get_or_init(|| BuiltinRules::crs().map_err(|e| format!("{e:#}")))
        .clone()
        .map_err(ToolError::Internal)
}

fn gateway_kind(s: Option<&str>) -> Result<GatewayKind, ToolError> {
    match s {
        None => Ok(GatewayKind::EnvoyGateway),
        Some(k) => {
            parse_gateway_kind(k).map_err(|e| ToolError::Invalid(format!("gatewayKind: {e}")))
        }
    }
}

fn yaml_docs(text: &str, what: &str) -> Result<Vec<Value>, ToolError> {
    if text.len() > MAX_YAML {
        return Err(ToolError::Invalid(format!(
            "{what} is larger than {MAX_YAML} bytes"
        )));
    }
    read_documents(text).map_err(|e| ToolError::Invalid(format!("{what}: {e}")))
}

fn spec_files(specs: Option<Vec<SpecArg>>) -> Result<Vec<SpecFile>, ToolError> {
    let specs = specs.unwrap_or_default();
    if specs.len() > MAX_SPECS {
        return Err(ToolError::Invalid(format!(
            "at most {MAX_SPECS} OpenAPI documents"
        )));
    }
    specs
        .into_iter()
        .map(|s| {
            if s.content.len() > MAX_YAML {
                return Err(ToolError::Invalid(format!(
                    "an OpenAPI document is larger than {MAX_YAML} bytes"
                )));
            }
            let file_name = s.file_name.clone().unwrap_or_else(|| match &s.name {
                Some(n) => format!("{n}.yaml"),
                None => "openapi.yaml".to_owned(),
            });
            if file_name.contains('/') || file_name.is_empty() {
                return Err(ToolError::Invalid(
                    "specs[].fileName is a file name without directories".to_owned(),
                ));
            }
            Ok(SpecFile {
                source: s.name,
                file_name,
                bytes: s.content.into_bytes(),
            })
        })
        .collect()
}

fn is_policy(doc: &Value) -> bool {
    doc.get("kind").and_then(Value::as_str) == Some(fastwaf_controller::crd::KIND)
        && doc
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_some_and(|a| a.starts_with(fastwaf_controller::crd::GROUP))
}

fn policy_name(doc: &Value, default_ns: &str) -> String {
    format!(
        "{}/{}",
        doc.pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or(default_ns),
        doc.pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("")
    )
}

/// The input of an offline reconcile and where it came from.
struct World {
    input: OfflineInput,
    source: &'static str,
    notes: Vec<String>,
    controller_merge_code: Option<String>,
}

struct Reconciled {
    result: OfflineResult,
    snapshot: Result<EngineSnapshot, String>,
}

/// Runs the controller's offline reconcile and builds the snapshot with the data plane's
/// builder, off the async workers.
async fn reconcile(input: OfflineInput) -> Result<Reconciled, ToolError> {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let result = handle
            .block_on(fastwaf_controller::offline::run(input))
            .map_err(ToolError::Invalid)?;
        let snapshot = engine_snapshot(&result);
        Ok(Reconciled { result, snapshot })
    })
    .await
    .map_err(|e| ToolError::Internal(format!("offline reconcile: {e}")))?
}

/// Tool state: how to reach the cluster and the client once made.
pub struct Tools {
    opts: ClusterOptions,
    client: tokio::sync::Mutex<Option<kube::Client>>,
}

impl Tools {
    /// Tools reading the cluster as `opts` says.
    pub fn new(opts: ClusterOptions) -> Self {
        Tools {
            opts,
            client: tokio::sync::Mutex::new(None),
        }
    }

    async fn client(&self) -> Result<kube::Client, ToolError> {
        let mut guard = self.client.lock().await;
        if let Some(c) = guard.as_ref() {
            return Ok(c.clone());
        }
        let c = cluster::client(&self.opts)
            .await
            .map_err(ToolError::Cluster)?;
        *guard = Some(c.clone());
        Ok(c)
    }

    /// Runs a tool.
    pub async fn run(&self, name: &str, a: Value) -> ToolResult {
        match name {
            "list_policies" => self.list_policies(args(a)?).await,
            "effective_settings" => self.effective_settings(args(a)?).await,
            "explain_rule" => explain_rule(args(a)?),
            "validate_policy" => validate_policy(args(a)?).await,
            "test_request" => self.test_request(args(a)?).await,
            "explain" => explain(args(a)?),
            other => Err(ToolError::Invalid(format!("unknown tool {other:?}"))),
        }
    }

    async fn list_policies(&self, a: ListPoliciesArgs) -> ToolResult {
        let client = self.client().await?;
        let docs = cluster::list_policies(&client, a.namespace.as_deref()).await?;
        Ok(policies_report(docs, a.name.as_deref()))
    }

    async fn world(
        &self,
        manifests: Option<&str>,
        specs: Option<Vec<SpecArg>>,
        kind: Option<&str>,
        probe_routes: bool,
    ) -> Result<World, ToolError> {
        let specs = spec_files(specs)?;
        let gk = gateway_kind(kind)?;
        let mut world = match manifests {
            Some(text) => World {
                input: new_input(yaml_docs(text, "the YAML")?),
                source: "manifests",
                notes: Vec::new(),
                controller_merge_code: None,
            },
            None => {
                let client = self.client().await?;
                let w = cluster::read_world(&client, &self.opts).await?;
                let mut input = new_input(w.documents);
                if let Some(c) = w.config {
                    input.config = c;
                }
                input.config.pod.namespace = self.opts.namespace.clone();
                World {
                    input,
                    source: "cluster",
                    notes: w.notes,
                    controller_merge_code: w.controller_merge_code,
                }
            }
        };
        world.input.specs = specs;
        world.input.gateway_kind = gk;
        world.input.probe_routes = probe_routes;
        world.input.builtin = Some(crs()?);
        Ok(world)
    }

    async fn effective_settings(&self, a: EffectiveArgs) -> ToolResult {
        let key = parse_route(&a.route).map_err(ToolError::Invalid)?;
        let world = self
            .world(
                a.manifests.as_deref(),
                a.specs,
                a.gateway_kind.as_deref(),
                false,
            )
            .await?;
        let source = world.source;
        let mut notes = world.notes;
        let controller_merge = world.controller_merge_code;
        let cluster_states: BTreeMap<String, Value> = if source == "cluster" {
            world
                .input
                .documents
                .iter()
                .filter(|d| is_policy(d))
                .map(|d| {
                    (
                        policy_name(d, "default"),
                        policy_summary(d)["state"].clone(),
                    )
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        let r = reconcile(world.input).await?;
        notes.extend(r.result.notes.iter().cloned());
        let snapshot = r.snapshot.map_err(ToolError::Internal)?;
        let mut v = effective_report(&r.result, &snapshot, &key, source, notes, controller_merge);
        if let Some(cs) = v.get_mut("contributors").and_then(Value::as_array_mut) {
            for c in cs {
                if let Some(state) = c["policy"].as_str().and_then(|p| cluster_states.get(p)) {
                    c["clusterState"] = state.clone();
                }
            }
        }
        Ok(v)
    }

    async fn test_request(&self, a: TestRequestArgs) -> ToolResult {
        let req = http_request(&a.request)?;
        if a.policy.is_none() && a.route.is_none() {
            return Err(ToolError::Invalid(
                "name the route (or pass policy YAML) to evaluate against the cluster's policies"
                    .to_owned(),
            ));
        }
        let route = a
            .route
            .as_deref()
            .map(parse_route)
            .transpose()
            .map_err(ToolError::Invalid)?;
        let world = self
            .world(
                a.policy.as_deref(),
                a.specs,
                a.gateway_kind.as_deref(),
                true,
            )
            .await?;
        let source = world.source;
        let mut notes = world.notes;
        let r = reconcile(world.input).await?;
        notes.extend(r.result.notes.iter().cloned());
        let snapshot = r.snapshot.map_err(ToolError::Internal)?;
        let route = match route {
            Some(k) => k,
            None => default_route(&r.result).map_err(ToolError::Invalid)?,
        };
        Ok(test_report(
            &r.result, &snapshot, &route, &req, source, notes,
        ))
    }
}

/// `list_policies` result over FastWafPolicy documents.
pub fn policies_report(docs: Vec<Value>, name: Option<&str>) -> Value {
    let mut items: Vec<Value> = docs
        .iter()
        .filter(|d| {
            name.is_none_or(|n| {
                d.pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .is_some_and(|x| x.contains(n))
            })
        })
        .map(policy_summary)
        .collect();
    items.sort_by(|a, b| {
        (a["namespace"].as_str(), a["name"].as_str())
            .cmp(&(b["namespace"].as_str(), b["name"].as_str()))
    });
    json!({"total": items.len(), "policies": items})
}

fn ref_text(r: &Value) -> String {
    let kind = r.get("kind").and_then(Value::as_str).unwrap_or("Gateway");
    let ns = r.get("namespace").and_then(Value::as_str);
    let name = r.get("name").and_then(Value::as_str).unwrap_or("");
    let section = r
        .get("sectionName")
        .and_then(Value::as_str)
        .map(|s| format!("/{s}"))
        .unwrap_or_default();
    match ns {
        Some(ns) => format!("{kind} {ns}/{name}{section}"),
        None => format!("{kind} {name}{section}"),
    }
}

/// One `list_policies` entry.
pub fn policy_summary(doc: &Value) -> Value {
    let generation = doc.pointer("/metadata/generation").and_then(Value::as_i64);
    let mode_over = doc.pointer("/spec/overrides/mode").and_then(Value::as_str);
    let mode_def = doc.pointer("/spec/defaults/mode").and_then(Value::as_str);
    let (mode, mode_from) = match (mode_over, mode_def) {
        (Some(m), _) => (Some(m), Some("overrides")),
        (None, Some(m)) => (Some(m), Some("defaults")),
        (None, None) => (None, None),
    };
    let shadow = doc
        .pointer("/spec/overrides/shadow")
        .or_else(|| doc.pointer("/spec/defaults/shadow"))
        .cloned();
    let targets: Vec<String> = doc
        .pointer("/spec/targetRefs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(ref_text)
        .collect();
    let status = doc.get("status").cloned().unwrap_or(Value::Null);
    let typed: Option<fastwaf_controller::crd::FastWafPolicyStatus> =
        serde_json::from_value(status.clone()).ok();
    let state = match &typed {
        Some(s) if !s.ancestors.is_empty() => policy_state(s),
        _ => "pending",
    };
    let mut stale = false;
    let ancestors: Vec<Value> = status
        .get("ancestors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|a| {
            let conditions: Vec<Value> = a
                .get("conditions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|c| {
                    if let (Some(g), Some(o)) = (
                        generation,
                        c.get("observedGeneration").and_then(Value::as_i64),
                    ) && o < g
                    {
                        stale = true;
                    }
                    json!({
                        "type": c.get("type"),
                        "status": c.get("status"),
                        "reason": c.get("reason"),
                        "message": c.get("message"),
                    })
                })
                .collect();
            json!({
                "ancestor": a.get("ancestorRef").map(ref_text),
                "conditions": conditions,
            })
        })
        .collect();
    let mut out = json!({
        "namespace": doc.pointer("/metadata/namespace"),
        "name": doc.pointer("/metadata/name"),
        "generation": generation,
        "mode": mode,
        "modeFrom": mode_from,
        "targets": targets,
        "state": state,
        "ancestors": ancestors,
    });
    let m = out.as_object_mut().expect("object");
    if let Some(s) = shadow {
        m.insert("shadow".into(), s);
    }
    if stale {
        m.insert("statusStale".into(), json!(true));
    }
    for k in ["openapi", "virtualPatchPacks", "warnings"] {
        if let Some(v) = status.get(k) {
            m.insert(k.into(), v.clone());
        }
    }
    out
}

fn level_text(l: &fastwaf_ir::Level) -> Value {
    serde_json::to_value(l).unwrap_or(Value::Null)
}

fn failures_of(result: &OfflineResult, key: &PolicyKey) -> Vec<Value> {
    result
        .failures()
        .into_iter()
        .filter(|(k, _)| k == key)
        .flat_map(|(_, f)| f)
        .map(|(t, reason, message)| json!({"type": t, "reason": reason, "message": message}))
        .collect()
}

/// `effective_settings` result.
fn effective_report(
    result: &OfflineResult,
    snapshot: &EngineSnapshot,
    key: &BindingKey,
    source: &str,
    mut notes: Vec<String>,
    controller_merge: Option<String>,
) -> Value {
    let resolved = resolve_route(result, snapshot, key);
    if let BindingKey::Route {
        kind,
        namespace,
        name,
        ..
    } = key
    {
        let rk = RouteKey {
            kind: *kind,
            namespace: namespace.clone(),
            name: name.clone(),
        };
        if !result.analysis.attachments.contains_key(&rk) {
            notes.push(format!(
                "{} is not attached to any Gateway in the {source}",
                route_text(key)
            ));
        }
    }
    let computed = fastwaf_controller::merge::MERGE_CODE_VERSION;
    let merge = json!({
        "computed": computed,
        "controller": controller_merge,
        "matches": controller_merge.as_deref().map(|c| c == computed),
    });
    if let Some(c) = controller_merge.as_deref()
        && c != computed
    {
        notes.push(format!(
            "the controller publishes merge-code version {c}, this binary computes with {computed}: use the fastwaf binary of the installed version for exact settings"
        ));
    }
    let binding = crate::tooling::binding_text(&resolved);
    match &resolved.resolution {
        BindingResolution::Bound { policy: digest, .. } => {
            let effective = result
                .objects
                .get(digest)
                .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                .unwrap_or(Value::Null);
            let chain: Vec<(fastwaf_ir::Level, PolicyKey)> = result
                .plan
                .effective
                .iter()
                .find(|(_, e)| e.digest == *digest)
                .map(|(c, _)| c.clone())
                .unwrap_or_default();
            let baseline = digest == &result.plan.baseline;
            let contributors: Vec<Value> = chain
                .iter()
                .map(|(_, k)| {
                    let state = result
                        .statuses
                        .iter()
                        .find(|(s, _)| s == k)
                        .map(|(_, s)| policy_state(s))
                        .unwrap_or("unknown");
                    json!({
                        "policy": k.to_string(),
                        "offlineState": state,
                        "failures": failures_of(result, k),
                    })
                })
                .collect();
            json!({
                "route": route_text(key),
                "bound": true,
                "binding": binding,
                "policy": {
                    "name": chain.last().map(|(_, k)| k.to_string()).unwrap_or_else(|| if baseline { "baseline".to_owned() } else { String::new() }),
                    "digest": digest.to_string(),
                },
                "chain": chain.iter().map(|(l, k)| json!({"level": level_text(l), "policy": k.to_string()})).collect::<Vec<_>>(),
                "effective": effective,
                "contributors": contributors,
                "mergeCodeVersion": merge,
                "source": source,
                "notes": notes,
            })
        }
        BindingResolution::NoPolicy { .. } => json!({
            "route": route_text(key),
            "bound": false,
            "binding": binding,
            "explanation": "No FastWafPolicy covers this route (directly, through its Gateway or listener), so its requests pass.",
            "mergeCodeVersion": merge,
            "source": source,
            "notes": notes,
        }),
        BindingResolution::Refused { .. } => json!({
            "route": route_text(key),
            "bound": false,
            "binding": binding,
            "explanation": "The route cannot be told apart from another one, so its requests are refused.",
            "mergeCodeVersion": merge,
            "source": source,
            "notes": notes,
        }),
        BindingResolution::Unmapped { reason } => {
            let unmapped = &result.plan.bindings.unmapped;
            let baseline = unmapped
                .policy
                .as_ref()
                .and_then(|d| result.objects.get(d))
                .and_then(|b| serde_json::from_slice::<Value>(b).ok());
            json!({
                "route": route_text(key),
                "bound": false,
                "binding": "unmapped",
                "unmappedReason": format!("{reason:?}"),
                "unmappedAction": serde_json::to_value(unmapped.action).unwrap_or(Value::Null),
                "effective": baseline,
                "explanation": "No FastWafPolicy covers this route (directly, through its Gateway or listener), so the data plane applies the installation's unmapped action (controller configuration `unmapped`).",
                "mergeCodeVersion": merge,
                "source": source,
                "notes": notes,
            })
        }
    }
}

/// Builds the request of `test_request`.
fn http_request(r: &RequestArg) -> Result<HttpRequest, ToolError> {
    let method = r
        .method
        .clone()
        .unwrap_or_else(|| "GET".to_owned())
        .to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) || method.len() > 32 {
        return Err(ToolError::Invalid(format!("request.method {method:?}")));
    }
    let body = r.body.clone().unwrap_or_default().into_bytes();
    if body.len() > MAX_REQUEST_BODY {
        return Err(ToolError::Invalid(format!(
            "request.body is larger than {MAX_REQUEST_BODY} bytes"
        )));
    }
    let (scheme, mut authority, target) = if r.url.starts_with('/') {
        ("http".to_owned(), "localhost".to_owned(), r.url.clone())
    } else {
        crate::test_cmd::split_url(&r.url).map_err(ToolError::Invalid)?
    };
    let mut headers = Vec::new();
    for (n, v) in r.headers.iter().flatten() {
        let n = n.to_ascii_lowercase();
        if n.starts_with(':') {
            if n == ":authority" {
                authority = v.clone();
            }
            continue;
        }
        if n == "host" {
            authority = v.clone();
        }
        headers.push((n, v.clone()));
    }
    if !body.is_empty() && !headers.iter().any(|(n, _)| n == "content-length") {
        headers.push(("content-length".to_owned(), body.len().to_string()));
    }
    let client_ip: IpAddr = match &r.client_ip {
        Some(ip) => ip
            .parse()
            .map_err(|_| ToolError::Invalid(format!("request.clientIp {ip:?}")))?,
        None => IpAddr::from([198, 51, 100, 7]),
    };
    Ok(HttpRequest {
        method,
        target,
        authority,
        scheme,
        headers,
        body,
        client_ip: Some(client_ip),
    })
}

/// `test_request` result.
fn test_report(
    result: &OfflineResult,
    snapshot: &EngineSnapshot,
    route: &BindingKey,
    req: &HttpRequest,
    source: &str,
    notes: Vec<String>,
) -> Value {
    let resolved = resolve_route(result, snapshot, route);
    let ev = evaluate_detailed(snapshot, &resolved, req);
    let mut matched: BTreeMap<usize, Value> = BTreeMap::new();
    let findings: Vec<Value> = ev
        .findings
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
            if let Some(label) = &f.excluded_by
                && let Some(name) = label.strip_prefix("exclusions/")
                && let Some((i, e)) = ev
                    .exclusions
                    .iter()
                    .enumerate()
                    .find(|(_, e)| e.name == name)
            {
                let ex = json!({
                    "name": e.name,
                    "label": label,
                    "comment": e.comment,
                    "ruleIds": e.rule_ids,
                    "tags": e.tags,
                    "operations": e.operations,
                    "paths": e.paths,
                    "fields": e.fields,
                });
                if let Some(m) = v.as_object_mut() {
                    m.insert("exclusion".into(), ex.clone());
                }
                matched.insert(i, ex);
            }
            v
        })
        .collect();
    let failures: Vec<Value> = result
        .failures()
        .into_iter()
        .map(|(k, f)| {
            json!({"policy": k.to_string(), "failures": f.into_iter().map(|(t, r, m)| json!({"type": t, "reason": r, "message": m})).collect::<Vec<_>>()})
        })
        .collect();
    json!({
        "route": route_text(route),
        "request": {"method": req.method, "url": format!("{}://{}{}", req.scheme, req.authority, req.target)},
        "decision": ev.decision,
        "decidedBy": ev.decided_by.map(|c| {
            let (name, what) = crate::explain::step_name(c).unwrap_or(("unknown", ""));
            json!({"step": c, "name": name, "description": what})
        }),
        "reasonText": crate::explain::reason_text(ev.decision.reason),
        "trace": ev.trace,
        "findings": findings,
        "exclusionsMatched": matched.into_values().collect::<Vec<_>>(),
        "hardContext": ev.hard_context,
        "chain": ev.origins.iter().rev().map(|o| json!({"policy": o.key.to_string(), "level": level_text(&o.level)})).collect::<Vec<_>>(),
        "policiesOk": failures.is_empty(),
        "failures": failures,
        "source": source,
        "notes": notes,
    })
}

/// `explain_rule`.
fn explain_rule(a: ExplainRuleArgs) -> ToolResult {
    let catalog = RuleCatalog::embedded().map_err(ToolError::Internal)?;
    let id = a.id.trim();
    if id.is_empty() || id.len() > 128 {
        return Err(ToolError::Invalid("id must have 1 to 128 bytes".to_owned()));
    }
    let Some(card) = crate::explain::card(catalog, id) else {
        let prefix: String = id.chars().take(3).collect();
        let close: Vec<&str> = catalog
            .ids()
            .filter(|x| x.starts_with(&prefix))
            .take(10)
            .collect();
        return Err(ToolError::Invalid(if close.is_empty() {
            format!("no rule {id:?} in the rule catalogue")
        } else {
            format!(
                "no rule {id:?} in the rule catalogue; ids that start alike: {}",
                close.join(", ")
            )
        }));
    };
    let set_name = card.pointer("/source/ruleSet").and_then(Value::as_str);
    let rule_set = catalog
        .rule_sets()
        .iter()
        .find(|s| set_name.is_some_and(|n| s.get("name").and_then(Value::as_str) == Some(n)))
        .map(|s| {
            json!({
                "name": s.get("name"),
                "version": s.get("version"),
                "kind": s.get("kind"),
            })
        });
    Ok(json!({"card": card, "ruleSet": rule_set}))
}

/// `validate_policy`.
async fn validate_policy(a: ValidateArgs) -> ToolResult {
    let docs = yaml_docs(&a.policy, "policy")?;
    let specs = spec_files(a.specs)?;
    let gk = gateway_kind(a.gateway_kind.as_deref())?;
    let policies: Vec<&Value> = docs.iter().filter(|d| is_policy(d)).collect();
    if policies.is_empty() {
        return Err(ToolError::Invalid(
            "the YAML holds no FastWafPolicy (apiVersion fastwaf.franshub.io/v1alpha1)".to_owned(),
        ));
    }
    let mut schema: BTreeMap<String, super::schema::SchemaReport> = BTreeMap::new();
    for p in &policies {
        schema.insert(policy_name(p, "default"), super::schema::check_policy(p));
    }
    let schema_ok = schema.values().all(|r| r.errors.is_empty());
    let mut input = new_input(docs.clone());
    input.specs = specs;
    input.gateway_kind = gk;
    input.builtin = Some(crs()?);
    let (report, snapshot_ok, snapshot_error, notes) = match reconcile(input).await {
        Ok(r) => {
            let report = crate::compile_cmd::compile_report(&r.result);
            let (ok, err) = match &r.snapshot {
                Ok(_) => (true, None),
                Err(e) => (false, Some(e.clone())),
            };
            (Some(report), ok, err, r.result.notes.clone())
        }
        Err(ToolError::Invalid(e)) => (None, false, Some(e), Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out_policies = Vec::new();
    for (name, rep) in &schema {
        let compiled = report.as_ref().and_then(|r| {
            r["policies"]
                .as_array()
                .and_then(|a| a.iter().find(|p| p["name"] == name.as_str()))
                .cloned()
        });
        let mut v = json!({
            "name": name,
            "schemaErrors": rep.errors,
            "celRulesNotEvaluated": rep.cel_rules_not_evaluated,
        });
        let m = v.as_object_mut().expect("object");
        if rep.truncated {
            m.insert("schemaErrorsTruncated".into(), json!(true));
        }
        match compiled {
            Some(c) => {
                for k in ["state", "ok", "diagnostics", "status"] {
                    m.insert(k.into(), c[k].clone());
                }
            }
            None => {
                m.insert("ok".into(), json!(false));
            }
        }
        out_policies.push(v);
    }
    let compile_ok = report.as_ref().is_some_and(|r| r["ok"] == true);
    let mut notes = notes;
    notes.push("Programmed stays pending offline: nothing is delivered to data-plane pods. CEL rules of the CRD are not evaluated here; the API server checks them on apply.".to_owned());
    Ok(json!({
        "valid": schema_ok && compile_ok && snapshot_ok,
        "schemaOk": schema_ok,
        "compileOk": compile_ok,
        "compileError": snapshot_error,
        "policies": out_policies,
        "snapshot": report.as_ref().map(|r| r["snapshot"].clone()),
        "glue": report.as_ref().map(|r| r["glue"].clone()),
        "notes": notes,
        "applied": false,
    }))
}

/// `explain`.
fn explain(a: ExplainArgs) -> ToolResult {
    let event = crate::explain::parse_audit_line(a.line.trim()).map_err(ToolError::Invalid)?;
    let catalog = RuleCatalog::embedded().map_err(ToolError::Internal)?;
    Ok(crate::explain::explain_event(&event, catalog))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFESTS: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: shop}
spec:
  gatewayClassName: eg
  listeners: [{name: http, protocol: HTTP, port: 80}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop}
spec:
  parentRefs: [{name: public}]
  rules:
    - backendRefs: [{name: orders, port: 8080}]
    - backendRefs: [{name: search, port: 8080}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: shop-baseline, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  defaults:
    mode: monitor
    signatures: {detectionParanoia: 2, blockingParanoia: 2}
  overrides:
    failureMode: failClosed
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    mode: enforce-known
    exclusions:
      - {name: search-box, comment: "search box takes free text", families: [sqli, rce], fields: ["/query/q"]}
"#;

    fn tools() -> Tools {
        Tools::new(ClusterOptions {
            kubeconfig: Some("/nonexistent/kubeconfig".into()),
            ..ClusterOptions::default()
        })
    }

    #[test]
    fn list_policies_summarizes_mode_targets_and_state() {
        let doc = json!({
            "metadata": {"name": "orders-api", "namespace": "shop", "generation": 3},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "orders", "sectionName": "create"}],
                     "defaults": {"mode": "monitor"}, "overrides": {"mode": "strict", "shadow": true}},
            "status": {"ancestors": [{"ancestorRef": {"kind": "Gateway", "name": "public", "namespace": "shop"},
                "controllerName": "fastwaf.franshub.io/controller",
                "conditions": [{"type": "Accepted", "status": "True", "reason": "Accepted", "message": "", "observedGeneration": 2, "lastTransitionTime": "2026-12-01T00:00:00Z"}]}]},
        });
        let other = json!({"metadata": {"name": "billing", "namespace": "billing"}, "spec": {"targetRefs": []}});
        let r = policies_report(vec![doc.clone(), other.clone()], None);
        assert_eq!(r["total"], 2);
        assert_eq!(r["policies"][0]["name"], "billing");
        assert_eq!(r["policies"][0]["state"], "pending");
        assert!(r["policies"][0]["mode"].is_null());
        let p = &r["policies"][1];
        assert_eq!(p["mode"], "strict");
        assert_eq!(p["modeFrom"], "overrides");
        assert_eq!(p["shadow"], true);
        assert_eq!(p["targets"][0], "HTTPRoute orders/create");
        assert_eq!(p["state"], "accepted");
        assert_eq!(p["statusStale"], true);
        assert_eq!(p["ancestors"][0]["ancestor"], "Gateway shop/public");
        let r = policies_report(vec![doc, other], Some("orders"));
        assert_eq!(r["total"], 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn effective_settings_merges_gateway_and_route_policies() {
        let t = tools();
        let v = t
            .run(
                "effective_settings",
                json!({"route": "httproute/shop/orders/rule/1", "manifests": MANIFESTS}),
            )
            .await
            .unwrap();
        assert_eq!(v["bound"], true, "{v}");
        assert_eq!(v["source"], "manifests");
        let chain: Vec<&str> = v["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["policy"].as_str().unwrap())
            .collect();
        assert_eq!(chain, ["shop/shop-baseline", "shop/orders-api"], "{v}");
        assert_eq!(v["policy"]["name"], "shop/orders-api");
        assert_eq!(
            v["effective"]["mode"], "enforce-known",
            "route defaults win over gateway defaults"
        );
        assert_eq!(v["effective"]["signatures"]["blockingPl"], 2, "{v}");
        assert_eq!(v["effective"]["failureMode"], "failClosed");
        assert_eq!(v["effective"]["exclusions"].as_array().unwrap().len(), 1);
        assert_eq!(
            v["mergeCodeVersion"]["computed"],
            fastwaf_controller::merge::MERGE_CODE_VERSION
        );

        let v = t
            .run(
                "effective_settings",
                json!({"route": "httproute/other/none", "manifests": MANIFESTS}),
            )
            .await
            .unwrap();
        assert_eq!(v["bound"], false, "{v}");
        assert!(v["notes"].to_string().contains("not attached"), "{v}");
        assert!(matches!(
            t.run("effective_settings", json!({"route": "orders"}))
                .await,
            Err(ToolError::Invalid(_))
        ));
        assert!(
            matches!(
                t.run(
                    "effective_settings",
                    json!({"route": "httproute/shop/orders"})
                )
                .await,
                Err(ToolError::Cluster(_))
            ),
            "without manifests the cluster is read, and the kubeconfig is missing"
        );
    }

    #[test]
    fn explain_rule_returns_cards_and_close_ids() {
        let v = explain_rule(ExplainRuleArgs {
            id: "942100".into(),
        })
        .unwrap();
        assert_eq!(v["card"]["family"], "sqli");
        assert_eq!(v["ruleSet"]["name"], "crs");
        let v = explain_rule(ExplainRuleArgs {
            id: "openapi:bodySchema".into(),
        })
        .unwrap();
        assert_eq!(v["card"]["kind"], "openapi");
        let Err(ToolError::Invalid(m)) = explain_rule(ExplainRuleArgs { id: "94210".into() })
        else {
            panic!("unknown id");
        };
        assert!(m.contains("942100"), "{m}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validate_policy_reports_schema_and_compile_results() {
        let v = validate_policy(ValidateArgs {
            policy: MANIFESTS.into(),
            specs: None,
            gateway_kind: None,
        })
        .await
        .unwrap();
        assert_eq!(v["valid"], true, "{v}");
        assert_eq!(v["policies"].as_array().unwrap().len(), 2);
        let bad = MANIFESTS.replace("mode: enforce-known", "mode: block");
        let v = validate_policy(ValidateArgs {
            policy: bad,
            specs: None,
            gateway_kind: None,
        })
        .await
        .unwrap();
        assert_eq!(v["valid"], false);
        assert_eq!(v["schemaOk"], false);
        let p = v["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "shop/orders-api")
            .unwrap();
        assert_eq!(p["schemaErrors"][0]["path"], "spec.defaults.mode", "{v}");
        let missing_spec = r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    openapi:
      sources: [{name: orders, apiSpecRef: {name: orders-openapi}}]
"#;
        let v = validate_policy(ValidateArgs {
            policy: missing_spec.into(),
            specs: None,
            gateway_kind: None,
        })
        .await
        .unwrap();
        assert_eq!(v["schemaOk"], true, "{v}");
        assert_eq!(
            v["compileOk"], false,
            "a missing source fails the compile: {v}"
        );
        assert!(matches!(
            validate_policy(ValidateArgs {
                policy: "kind: ConfigMap\napiVersion: v1\nmetadata: {name: x}\n".into(),
                specs: None,
                gateway_kind: None,
            })
            .await,
            Err(ToolError::Invalid(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_request_reports_decisions_and_matched_exclusions() {
        let t = tools();
        let attack = "/search?q=1%27%20OR%20%271%27%3D%271";
        let v = t
            .run(
                "test_request",
                json!({"policy": MANIFESTS, "route": "httproute/shop/orders",
                       "request": {"url": attack}}),
            )
            .await
            .unwrap();
        assert_eq!(v["decision"]["action"], "log", "{v}");
        assert_eq!(
            v["exclusionsMatched"][0]["comment"],
            "search box takes free text"
        );
        let v = t
            .run(
                "test_request",
                json!({"policy": MANIFESTS, "route": "httproute/shop/orders",
                       "request": {"url": attack.replace("q=", "term="), "method": "post", "body": "{}", "headers": {"Content-Type": "application/json"}}}),
            )
            .await
            .unwrap();
        assert_eq!(v["decision"]["action"], "block", "{v}");
        assert_eq!(v["decidedBy"]["step"], "sc");
        assert!(v["exclusionsMatched"].as_array().unwrap().is_empty());
        assert_eq!(
            v["decision"]["policy"], "shop/orders-api",
            "the most specific contributor"
        );
        assert_eq!(
            v["chain"][0]["policy"], "shop/shop-baseline",
            "least specific first"
        );
        assert_eq!(
            v["request"]["url"],
            format!("http://localhost{}", attack.replace("q=", "term="))
        );
        assert!(matches!(
            t.run("test_request", json!({"request": {"url": "/"}}))
                .await,
            Err(ToolError::Invalid(_))
        ));
        assert!(matches!(
            t.run(
                "test_request",
                json!({"policy": MANIFESTS, "request": {"url": "/", "clientIp": "nope"}})
            )
            .await,
            Err(ToolError::Invalid(_))
        ));
    }

    #[test]
    fn explain_takes_an_audit_line() {
        let v = explain(ExplainArgs {
            line: crate::explain::SAMPLE_LINE.into(),
        })
        .unwrap();
        assert_eq!(v["decidedBy"]["step"], "sc");
        assert!(explain(ExplainArgs { line: "{}".into() }).is_err());
    }

    #[test]
    fn requests_from_arguments() {
        let r = http_request(&RequestArg {
            method: None,
            url: "https://api.example.com/a?b=1".into(),
            headers: Some(BTreeMap::from([(
                "Host".to_owned(),
                "h.example.com".to_owned(),
            )])),
            body: Some("x=1".into()),
            client_ip: Some("203.0.113.9".into()),
        })
        .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.authority, "h.example.com");
        assert_eq!(r.target, "/a?b=1");
        assert_eq!(r.header("content-length"), Some("3"));
        assert!(
            http_request(&RequestArg {
                method: Some("G T".into()),
                url: "/".into(),
                headers: None,
                body: None,
                client_ip: None,
            })
            .is_err()
        );
    }
}
