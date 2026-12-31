//! What the offline subcommands share (`compile`, `test`, `conformance`, `glue`): reading the
//! policy inputs, the controller's offline reconcile ([`fastwaf_controller::offline`]), the
//! snapshot it builds (loaded with the data plane's own builder), binding selection with the
//! data plane's lookup, and driving one request through an engine transaction as the data plane
//! does.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use clap::Args;
use fastwaf_controller::analyze::AttachKey;
use fastwaf_controller::config::ControllerConfig;
use fastwaf_controller::offline::{OfflineInput, OfflineResult, SpecFile, read_documents};
use fastwaf_controller::ruleset::{self, FastWafRuleSet, RuleSetType};
use fastwaf_core::{
    Action, AdapterKind, BindingKey, BindingResolution, BodyChunk, Feature, GatewayKind,
    HeaderList, Phases, PluginRegistry, Reason, RequestHead, RequestId, RouteKind, Step, TxMeta,
    Verdict,
};
use fastwaf_dataplane::DataPlaneConfig;
use fastwaf_dataplane::exchange::binding_ref;
use fastwaf_dataplane::mapping::{GlueFilter, Resolved, lookup};
use fastwaf_dataplane::source::build_engine_snapshot;
use fastwaf_engine::{CompileLimits, PolicySelection, PolicySource, Transaction};
use fastwaf_snapshot::EngineSnapshot;
use serde::Serialize;

/// What the offline subcommands of an edition know besides the Community engine.
#[derive(Clone, Default)]
struct Offline {
    plugins: PluginRegistry,
    granted: BTreeSet<Feature>,
}

static OFFLINE: OnceLock<Offline> = OnceLock::new();

/// Takes the plugins and features of `wiring` for the offline subcommands of this process (the
/// first call wins). Without it they work as the Community edition.
pub fn use_wiring(wiring: &crate::Wiring) {
    OFFLINE.get_or_init(|| Offline {
        plugins: (wiring.registry)(),
        granted: wiring.offline_features.iter().copied().collect(),
    });
}

/// The data-plane plugins of the offline subcommands.
pub fn plugins() -> PluginRegistry {
    let mut plugins = OFFLINE
        .get()
        .map(|o| o.plugins.clone())
        .unwrap_or_else(crate::community_registry);
    plugins.secrets = Some(Arc::new(fastwaf_core::OfflineSecrets));
    plugins
}

/// [`OfflineInput::new`] with the plugins and features of this edition.
pub fn new_input(documents: Vec<serde_json::Value>) -> OfflineInput {
    let mut input = OfflineInput::new(documents);
    input.plugins = plugins();
    if let Some(o) = OFFLINE.get() {
        input.granted.clone_from(&o.granted);
    }
    input
}

/// Largest policy input file.
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Inputs every offline subcommand takes.
#[derive(Debug, Clone, Args)]
pub struct OfflineArgs {
    /// FastWafPolicy YAML or JSON (multi-document; may also hold the Gateways, GatewayClasses,
    /// HTTPRoutes, GRPCRoutes, ReferenceGrants, FastWafApiSpecs and FastWafRuleSets it uses, and
    /// the FastWafInstallation). A directory reads every `.yaml`, `.yml` and `.json` file in
    /// it. Repeatable.
    #[arg(long = "policy", required = true)]
    pub policies: Vec<PathBuf>,
    /// OpenAPI document standing in for a source of the policy, `[NAME=]FILE`: `NAME` is the
    /// `openapi.sources[].name`; without it the file name is matched against the `file` path,
    /// and the file stem against the `apiSpecRef` name and the source name. A policy that names no source
    /// gets every spec. Repeatable.
    #[arg(long = "spec")]
    pub specs: Vec<String>,
    /// Controller configuration file (data-plane Service, Traefik attachment, unmapped action,
    /// gateway switches); default: the built-in defaults. The environment is not read.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Gateway kind of stand-in GatewayClasses (`envoy-gateway`, `kgateway`, `istio`,
    /// `traefik`).
    #[arg(long, default_value = "envoy-gateway", value_parser = parse_gateway_kind)]
    pub gateway_kind: GatewayKind,
    /// Namespace of input objects that name none.
    #[arg(long, default_value = "default")]
    pub namespace: String,
    /// Namespace of the data plane the glue points at.
    #[arg(long, default_value = "fastwaf-system")]
    pub dataplane_namespace: String,
    /// Root of `file` sources (default: the directory of the first `--policy`).
    #[arg(long)]
    pub file_root: Option<PathBuf>,
    /// CVE rule pack file or directory installed for every policy: rule files
    /// (`VirtualPatchPack`) or FastWafRuleSet objects; default: none. Repeatable.
    #[arg(long = "cve-packs")]
    pub cve_packs: Vec<PathBuf>,
}

/// Parses a gateway kind name.
pub fn parse_gateway_kind(s: &str) -> Result<GatewayKind, String> {
    match serde_json::from_value::<GatewayKind>(serde_json::Value::String(s.to_owned())) {
        Ok(
            k @ (GatewayKind::EnvoyGateway
            | GatewayKind::Kgateway
            | GatewayKind::Istio
            | GatewayKind::Traefik),
        ) => Ok(k),
        _ => Err(format!(
            "{s:?}: expected envoy-gateway, kgateway, istio or traefik"
        )),
    }
}

/// Reads a file of at most `limit` bytes.
pub fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The files of a path: the file itself, or the `.yaml`, `.yml` and `.json` files of a
/// directory in name order.
pub fn input_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| matches!(e, "yaml" | "yml" | "json"))
        })
        .collect();
    files.sort();
    Ok(files)
}

/// Reads YAML documents from files and directories.
pub fn read_document_files(paths: &[PathBuf]) -> Result<Vec<serde_json::Value>, String> {
    let mut docs = Vec::new();
    for p in paths {
        for f in input_files(p)? {
            let bytes = read_limited(&f, MAX_INPUT_BYTES)?;
            let text =
                std::str::from_utf8(&bytes).map_err(|_| format!("{} is not UTF-8", f.display()))?;
            docs.extend(read_documents(text).map_err(|e| format!("{}: {e}", f.display()))?);
        }
    }
    Ok(docs)
}

/// The CVE rule packs of `--cve-packs`, as rule sets.
fn pack_docs(paths: &[PathBuf]) -> Result<Vec<FastWafRuleSet>, String> {
    let mut out = Vec::new();
    for p in paths {
        for f in input_files(p)? {
            let shown = f.display();
            let bytes = read_limited(&f, 1024 * 1024)?;
            let text = std::str::from_utf8(&bytes).map_err(|e| format!("{shown}: {e}"))?;
            for doc in read_documents(text).map_err(|e| format!("{shown}: {e}"))? {
                let object =
                    if doc.get("kind").and_then(serde_json::Value::as_str) == Some(ruleset::KIND) {
                        serde_json::from_value(doc).map_err(|e| e.to_string())
                    } else {
                        FastWafRuleSet::from_native(&doc, None)
                    };
                let object = object.map_err(|e| format!("{shown}: {e}"))?;
                if object.spec.r#type != RuleSetType::VirtualPatches {
                    return Err(format!("{shown}: not a CVE rule pack"));
                }
                out.push(object);
            }
        }
    }
    Ok(out)
}

/// Builds the offline input from the flags.
pub fn offline_input(args: &OfflineArgs, probe_routes: bool) -> Result<OfflineInput, String> {
    let documents = read_document_files(&args.policies)?;
    let mut input = new_input(documents);
    if let Some(path) = &args.config {
        let bytes = read_limited(path, fastwaf_controller::config::MAX_CONFIG_BYTES)?;
        input.config = ControllerConfig::from_yaml(&bytes)
            .map_err(|e| format!("{}: {}: {}", path.display(), e.path, e.message))?;
    }
    input.config.pod.namespace = args.dataplane_namespace.clone();
    input.config.sources.file_root = match &args.file_root {
        Some(r) => r.clone(),
        None => args
            .policies
            .first()
            .map(|p| {
                if p.is_dir() {
                    p.clone()
                } else {
                    p.parent().map(Path::to_path_buf).unwrap_or_default()
                }
            })
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from(".")),
    };
    input.default_namespace = args.namespace.clone();
    input.gateway_kind = args.gateway_kind;
    input.probe_routes = probe_routes;
    input.specs = args
        .specs
        .iter()
        .map(|s| SpecFile::read(s))
        .collect::<Result<_, _>>()?;
    input.installed_packs = pack_docs(&args.cve_packs)?;
    Ok(input)
}

/// Runs the offline reconcile on a private runtime.
pub fn run_offline(input: OfflineInput) -> Result<OfflineResult, String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    rt.block_on(fastwaf_controller::offline::run(input))
}

/// Builds the snapshot of an offline result with the data plane's builder.
pub fn engine_snapshot(result: &OfflineResult) -> Result<EngineSnapshot, String> {
    engine_snapshot_with(result, &plugins())
}

/// [`engine_snapshot`] with the given plugins (e.g. a different `local` limiter backend).
pub fn engine_snapshot_with(
    result: &OfflineResult,
    registry: &PluginRegistry,
) -> Result<EngineSnapshot, String> {
    build_engine_snapshot(
        &result.manifest,
        &result.objects,
        registry,
        &CompileLimits::default(),
    )
    .map_err(|e| format!("snapshot does not build: {e}"))
}

/// A route named on the command line: `[httproute/|grpcroute/]<ns>/<name>[/rule/<n>]`, the
/// binding reference format of the audit log.
pub fn parse_route(s: &str) -> Result<BindingKey, String> {
    let parts: Vec<&str> = s.split('/').collect();
    let (kind, rest) = match parts.first().copied() {
        Some("httproute") => (RouteKind::HttpRoute, &parts[1..]),
        Some("grpcroute") => (RouteKind::GrpcRoute, &parts[1..]),
        _ => (RouteKind::HttpRoute, &parts[..]),
    };
    let bad = || format!("{s:?}: expected [httproute/|grpcroute/]<namespace>/<name>[/rule/<n>]");
    match rest {
        [ns, name] if !ns.is_empty() && !name.is_empty() => Ok(BindingKey::Route {
            kind,
            namespace: (*ns).to_owned(),
            name: (*name).to_owned(),
            rule: None,
        }),
        [ns, name, "rule", n] if !ns.is_empty() && !name.is_empty() => Ok(BindingKey::Route {
            kind,
            namespace: (*ns).to_owned(),
            name: (*name).to_owned(),
            rule: Some(n.parse().map_err(|_| bad())?),
        }),
        _ => Err(bad()),
    }
}

/// The route a request is evaluated on: `--route`, else the first target of the first policy
/// (a Gateway target uses its probe route).
pub fn default_route(result: &OfflineResult) -> Result<BindingKey, String> {
    let (key, _) = result
        .statuses
        .first()
        .ok_or_else(|| "no policy".to_owned())?;
    let targets = result
        .analysis
        .targets
        .get(key)
        .cloned()
        .unwrap_or_default();
    for t in &targets {
        let Ok(k) = &t.key else {
            continue;
        };
        let (route, rule) = match k {
            AttachKey::Route(r) => (Some(r.clone()), None),
            AttachKey::Rule(r, i) => (Some(r.clone()), Some(*i)),
            AttachKey::Gateway(g) | AttachKey::Listener(g, _) => {
                (result.probes.get(g).cloned(), None)
            }
        };
        if let Some(r) = route {
            return Ok(BindingKey::Route {
                kind: r.kind,
                namespace: r.namespace,
                name: r.name,
                rule,
            });
        }
    }
    Err(format!(
        "FastWafPolicy {}/{} has no resolved target to evaluate on; name one with --route",
        key.namespace, key.name
    ))
}

/// Looks a route up in the snapshot's binding table as the data plane does (the rule-specific
/// binding before the route-wide one).
pub fn resolve_route(
    result: &OfflineResult,
    snapshot: &EngineSnapshot,
    key: &BindingKey,
) -> Resolved {
    let mut candidates = vec![key.clone()];
    let mut gateway = GatewayKind::Unknown;
    if let BindingKey::Route {
        kind,
        namespace,
        name,
        rule,
    } = key
    {
        if rule.is_some() {
            candidates.push(BindingKey::Route {
                kind: *kind,
                namespace: namespace.clone(),
                name: name.clone(),
                rule: None,
            });
        }
        let rk = fastwaf_controller::model::RouteKey {
            kind: *kind,
            namespace: namespace.clone(),
            name: name.clone(),
        };
        if let Some(att) = result.analysis.attachments.get(&rk).and_then(|a| a.first())
            && let Some(Some(k)) = result.plan.gateways.get(&att.gateway)
        {
            gateway = *k;
        }
    }
    lookup(snapshot, &candidates, GlueFilter::Any, gateway)
}

/// One request to evaluate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequest {
    /// Method.
    pub method: String,
    /// Path and query as sent.
    pub target: String,
    /// Authority (`host`).
    pub authority: String,
    /// Scheme.
    pub scheme: String,
    /// Headers in order (no pseudo-headers).
    pub headers: Vec<(String, String)>,
    /// Body.
    #[serde(skip)]
    pub body: Vec<u8>,
    /// Client address.
    #[serde(skip)]
    pub client_ip: Option<IpAddr>,
}

impl HttpRequest {
    /// The first value of a header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the engine decided for one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    /// Request id (the `x-request-id` the request carried when it passes the checks, else a new
    /// one, as the ext_proc path does).
    pub request_id: String,
    /// `allow`, `log`, `block`, `tag`.
    pub action: &'static str,
    /// Set when monitor or shadow suppressed a block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_be: Option<&'static str>,
    /// Block status (0 otherwise).
    pub status: u16,
    /// Verdict reason.
    pub reason: &'static str,
    /// Anomaly score.
    pub score: u32,
    /// Threshold in force.
    pub threshold: u32,
    /// Rule ids among the findings, in order, once each.
    pub rules: Vec<String>,
    /// Rule ids that added to the score.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scored: Vec<String>,
    /// Matched operation id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Binding reference (audit `binding.ref`), or `unmapped`.
    pub binding: String,
    /// Effective policy name (`ns/name` of the most specific contributor) or `unmapped`.
    pub policy: String,
}

/// The audit `binding.ref` of a resolution, or `unmapped`.
pub fn binding_text(resolved: &Resolved) -> String {
    match &resolved.resolution {
        BindingResolution::Unmapped { .. } | BindingResolution::Refused { .. } => {
            "unmapped".to_owned()
        }
        BindingResolution::Bound { .. } | BindingResolution::NoPolicy { .. } => {
            binding_ref(resolved)
                .reference
                .unwrap_or_else(|| "bound".to_owned())
        }
    }
}

/// Drives a transaction through the request headers and, when the engine asks for it, the
/// whole body in one chunk (ext_proc `BUFFERED_PARTIAL`). Returns the verdict.
pub fn drive(tx: &mut Transaction, head: &RequestHead<'_>, body: &[u8]) -> Option<Verdict> {
    let mut step = tx.on_request_headers(head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    match step {
        Step::Done(v) => Some(v),
        _ => tx.verdict().cloned(),
    }
}

/// Rule ids of the findings, and those that added to the score (counted, not excluded), in
/// order, once each.
pub fn rule_ids(tx: &Transaction) -> (Vec<String>, Vec<String>) {
    let mut rules: Vec<String> = Vec::new();
    let mut scored: Vec<String> = Vec::new();
    for f in tx.findings().iter() {
        if let Some(id) = &f.rule {
            if !rules.contains(id) {
                rules.push(id.clone());
            }
            if f.counted && f.score > 0 && f.excluded_by.is_none() && !scored.contains(id) {
                scored.push(id.clone());
            }
        }
    }
    (rules, scored)
}

/// Evaluates one request on `resolved` with the snapshot's policy selection, as the data plane
/// does for an ext_proc request.
pub fn evaluate(snapshot: &EngineSnapshot, resolved: &Resolved, req: &HttpRequest) -> Decision {
    evaluate_detailed(snapshot, resolved, req).decision
}

/// [`evaluate`] with what the transaction saw.
#[derive(Clone, Debug)]
pub struct Evaluation {
    /// The decision.
    pub decision: Decision,
    /// Every finding, excluded ones included (`excluded_by` names the exclusion).
    pub findings: Vec<fastwaf_core::Finding>,
    /// The pipeline step that decided (audit `decidedBy`).
    pub decided_by: Option<&'static str>,
    /// The decision trace (audit `trace`).
    pub trace: Vec<String>,
    /// The hard-rule context (audit `hardContext`) as JSON.
    pub hard_context: Option<serde_json::Value>,
    /// Exclusions of the effective policy.
    pub exclusions: Vec<fastwaf_ir::ExclusionIr>,
    /// Contributing policies of the effective policy, most specific first (as in the IR).
    pub origins: Vec<fastwaf_ir::PolicyOrigin>,
}

/// [`evaluate`] keeping the findings, the trace and the effective policy's exclusions.
pub fn evaluate_detailed(
    snapshot: &EngineSnapshot,
    resolved: &Resolved,
    req: &HttpRequest,
) -> Evaluation {
    let mut headers = HeaderList::new();
    for (n, v) in &req.headers {
        headers.push(n.clone().into_bytes(), v.clone().into_bytes());
    }
    let gateway_id = req.header("x-request-id").map(str::as_bytes);
    let (request_id, _) = RequestId::adopt_or_generate(gateway_id);
    let head = RequestHead {
        method: req.method.as_bytes(),
        path_and_query: req.target.as_bytes(),
        authority: req.authority.as_bytes(),
        scheme: req.scheme.as_bytes(),
        headers: &headers,
        client_ip: req.client_ip,
        gateway_request_id: gateway_id,
        trace_parent: req.header("traceparent").map(str::as_bytes),
        end_of_stream: req.body.is_empty(),
    };
    let meta = TxMeta {
        request_id: request_id.clone(),
        adapter: AdapterKind::ExtProc,
        gateway: resolved.gateway,
        started: Instant::now(),
    };
    let selection = snapshot.select(&resolved.resolution);
    let (exclusions, origins) = match &selection {
        PolicySelection::Policy(p) => (p.ir.exclusions.clone(), p.ir.origins.clone()),
        _ => (Vec::new(), Vec::new()),
    };
    let policy = match &selection {
        PolicySelection::Policy(p) => {
            p.ir.origins
                .first()
                .map(|o| o.key.to_string())
                .unwrap_or_else(|| "baseline".to_owned())
        }
        _ => "unmapped".to_owned(),
    };
    let mut tx = Transaction::from_selection(selection, meta);
    tx.set_route_kind(resolved.route_kind);
    tx.set_wall_ceiling(Duration::from_millis(
        DataPlaneConfig::default().evaluation.wall_ceiling_millis,
    ));
    let verdict = drive(&mut tx, &head, &req.body);
    let (rules, scored) = rule_ids(&tx);
    let binding = binding_text(resolved);
    let v = verdict.unwrap_or_else(|| Verdict {
        action: Action::Allow,
        would_be: None,
        status: 0,
        reason: Reason::Allowed,
        score: 0,
        threshold: 0,
        tags: Vec::new(),
        block: None,
        gateway_metadata: Vec::new(),
    });
    let trace = tx.decision_trace();
    let decision = Decision {
        request_id: request_id.as_str().to_owned(),
        action: v.action.as_str(),
        would_be: v.would_be.map(Action::as_str),
        status: v.status,
        reason: v.reason.as_str(),
        score: v.score,
        threshold: v.threshold,
        rules,
        scored,
        operation_id: tx.operation_id().map(str::to_owned),
        binding,
        policy,
    };
    Evaluation {
        decision,
        findings: tx.findings().iter().cloned().collect(),
        decided_by: trace.decided_by,
        trace: trace.entries.iter().map(|e| e.to_string()).collect(),
        hard_context: tx.hard_context().and_then(|h| serde_json::to_value(h).ok()),
        exclusions,
        origins,
    }
}

/// Prints the offline notes to stderr.
pub fn print_notes(result: &OfflineResult) {
    for n in &result.notes {
        eprintln!("note: {}", printable(n));
    }
}

/// Characters that change how a terminal shows a text.
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// JSON text with the characters [`printable`] escapes that JSON itself allows in strings.
pub fn printable_json(json: String) -> String {
    let bad = |c: char| (c == '\u{7f}' || !c.is_ascii()) && unsafe_char(c);
    if !json.contains(bad) {
        return json;
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if bad(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// `s` for human-readable output: control characters (terminal escapes, line breaks) and
/// Unicode line, paragraph and text direction marks are written as escapes, so text from the input can
/// neither rewrite the terminal nor start a new line (or a new YAML document after a `#`).
pub fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(unsafe_char) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if unsafe_char(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// A route binding key in the `--route` syntax.
pub fn route_text(key: &BindingKey) -> String {
    match key {
        BindingKey::Route {
            kind,
            namespace,
            name,
            rule,
        } => {
            let k = match kind {
                RouteKind::HttpRoute => "httproute",
                RouteKind::GrpcRoute => "grpcroute",
            };
            match rule {
                Some(r) => format!("{k}/{namespace}/{name}/rule/{r}"),
                None => format!("{k}/{namespace}/{name}"),
            }
        }
        BindingKey::Glue { namespace, name } => format!("glue/{namespace}/{name}"),
    }
}

/// The policy a request goes to, by digest.
pub fn policy_arc(
    snapshot: &EngineSnapshot,
    resolved: &Resolved,
) -> Option<Arc<fastwaf_engine::CompiledPolicy>> {
    match snapshot.select(&resolved.resolution) {
        PolicySelection::Policy(p) => Some(p),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_in_the_audit_reference_format() {
        assert_eq!(
            parse_route("shop/orders").unwrap(),
            BindingKey::Route {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
                rule: None
            }
        );
        let k = parse_route("grpcroute/shop/orders/rule/2").unwrap();
        assert_eq!(route_text(&k), "grpcroute/shop/orders/rule/2");
        assert_eq!(
            route_text(&parse_route("httproute/a/b").unwrap()),
            "httproute/a/b"
        );
        for bad in ["shop", "shop/orders/rule/x", "/orders", "a/b/c"] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn gateway_kinds() {
        assert_eq!(parse_gateway_kind("traefik").unwrap(), GatewayKind::Traefik);
        assert_eq!(
            parse_gateway_kind("envoy-gateway").unwrap(),
            GatewayKind::EnvoyGateway
        );
        assert!(parse_gateway_kind("external-auth").is_err());
        assert!(parse_gateway_kind("nginx").is_err());
    }

    #[test]
    fn input_directories_read_yaml_and_json_in_name_order() {
        let dir = std::env::temp_dir().join(format!("fastwaf-tooling-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in ["b.yaml", "a.json", "c.txt", "d.yml"] {
            std::fs::write(dir.join(f), "{}").unwrap();
        }
        let names: Vec<String> = input_files(&dir)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.json", "b.yaml", "d.yml"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
