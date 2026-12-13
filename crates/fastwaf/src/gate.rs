//! `fastwaf rules gate`: the mechanical gate every CVE rule pack passes before it ships.
//!
//! All packs given are loaded together and lowered into virtual patches as the controller does
//! ([`fastwaf_rules::VirtualPatchPack::virtual_patches`]); every request is driven through a
//! [`Transaction`], so it is parsed exactly as the data plane parses it (path normalization,
//! query, cookies, JSON, form and multipart bodies). The gate checks:
//!
//! 1. every pack loads with no error diagnostic, and every pack rule has an attack sample;
//! 2. every attack sample and every generated variant blocks with reason `virtual_patch`, and
//!    the expected rule is among the findings;
//! 3. no legitimate sample and no corpus request is blocked or matched by any pack rule
//!    (cross-corpus: every rule of every pack against every corpus);
//! 4. with [`GateOptions::crs_baseline`], no corpus request is blocked by the embedded OWASP
//!    CRS v4.31.0 alone at the chosen paranoia level and the default threshold (a block there
//!    is a corpus problem, not a rule problem); attack samples, variants and legitimate
//!    samples are replayed too and counted for information;
//! 5. with [`GateOptions::budget_us`], the mean extra evaluation time each rule adds to a
//!    request stays within the budget (p99 and the slowest request are reported).
//!
//! Rules in the `count` stage are evaluated as `block`: the gate decides what a rule matches,
//! not how it is deployed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, Reason,
    RequestHead, RequestId, Step, TxMeta,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{PatchStage, PolicyIr, RuleSet, VirtualPatchIr};
use fastwaf_rules::{LoadLimits, VirtualPatchPack, load_virtual_patch_pack_yaml};
use serde::Serialize;
use serde_json::Value;

/// Largest input file read (samples, variants, corpus files).
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Failures listed per section in the human summary (the report lists all).
const SUMMARY_FAILURES: usize = 10;
/// Authority of every request the gate drives.
const AUTHORITY: &[u8] = b"app.example.com";
/// Client address of every request the gate drives.
const CLIENT: &str = "198.51.100.7";
/// Headers of an ordinary client, added when a request does not set them, so that protocol
/// rules about missing headers do not decide the CRS baseline.
pub const DEFAULT_HEADERS: [(&str, &str); 2] = [
    (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    ),
    ("accept", "application/json, text/plain, */*"),
];
/// Per-request CPU budget of the gate's policies: timing limits must not decide verdicts.
const GATE_CPU_BUDGET_MS: u64 = 60_000;

/// What to check.
#[derive(Clone, Debug, Default)]
pub struct GateOptions {
    /// Pack files (`kind: VirtualPatchPack`), loaded together.
    pub packs: Vec<PathBuf>,
    /// Match-sample files (`pack`, `attack`, `legitimate`).
    pub samples: Vec<PathBuf>,
    /// Generated variant files (same format as samples; `attack` entries).
    pub variants: Vec<PathBuf>,
    /// Corpus directories (YAML or JSON files with `requests`).
    pub corpora: Vec<PathBuf>,
    /// Replay corpora (and, for information, attacks) against the embedded CRS.
    pub crs_baseline: bool,
    /// Paranoia level of the CRS baseline (1-4).
    pub crs_paranoia: u8,
    /// Per-rule mean evaluation time budget in microseconds.
    pub budget_us: Option<f64>,
    /// Timing repetitions per request (the minimum is kept).
    pub budget_iterations: u32,
}

/// One request as the gate drives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateRequest {
    /// Method.
    pub method: String,
    /// Request target (path and query, undecoded).
    pub target: String,
    /// Header fields, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// Body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

impl GateRequest {
    /// Parses `METHOD target` or a mapping with `method`, `target`, optional `headers` (list
    /// of name/value pairs, or a mapping) and optional `body` (a string).
    pub fn from_value(v: &Value) -> Result<Self, String> {
        match v {
            Value::String(s) => Self::from_line(s),
            Value::Object(m) => {
                let text = |k: &str| -> Result<String, String> {
                    m.get(k)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| format!("request needs a string `{k}`"))
                };
                let method = text("method")?;
                let target = text("target")?;
                check_line(&method, &target)?;
                let mut headers = Vec::new();
                match m.get("headers") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(items)) => {
                        for h in items {
                            let pair = h.as_array().filter(|p| p.len() == 2);
                            let (Some(n), Some(v)) = (
                                pair.and_then(|p| p[0].as_str()),
                                pair.and_then(|p| scalar(&p[1])),
                            ) else {
                                return Err("headers must be [name, value] pairs".to_owned());
                            };
                            headers.push((n.to_owned(), v));
                        }
                    }
                    Some(Value::Object(map)) => {
                        for (n, v) in map {
                            let v =
                                scalar(v).ok_or_else(|| format!("header {n} is not a scalar"))?;
                            headers.push((n.clone(), v));
                        }
                    }
                    Some(_) => return Err("headers must be a list of pairs".to_owned()),
                }
                let body = match m.get("body") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err("body must be a string".to_owned()),
                };
                Ok(GateRequest {
                    method,
                    target,
                    headers,
                    body,
                })
            }
            _ => Err("a request is a string `METHOD target` or a mapping".to_owned()),
        }
    }

    /// Parses `METHOD target`.
    pub fn from_line(s: &str) -> Result<Self, String> {
        let (method, target) = s
            .split_once(' ')
            .ok_or_else(|| format!("{s:?} is not `METHOD target`"))?;
        check_line(method, target)?;
        Ok(GateRequest {
            method: method.to_owned(),
            target: target.to_owned(),
            headers: Vec::new(),
            body: None,
        })
    }

    /// `METHOD target`, with the body length when there is a body.
    pub fn label(&self) -> String {
        match &self.body {
            Some(b) => format!("{} {} (body {} bytes)", self.method, self.target, b.len()),
            None => format!("{} {}", self.method, self.target),
        }
    }
}

fn check_line(method: &str, target: &str) -> Result<(), String> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!("invalid method {method:?}"));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(format!(
            "invalid target {target:?} (starts with /, no spaces or controls)"
        ));
    }
    Ok(())
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// An attack sample or variant: the request must block with this rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttackCase {
    /// Expected rule id.
    pub rule: String,
    /// The request.
    pub request: GateRequest,
    /// `file#index`.
    pub origin: String,
    /// Variant kind, when the generator gave one.
    pub variant: Option<String>,
}

/// A request that must pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegitCase {
    /// The request.
    pub request: GateRequest,
    /// `file#index`.
    pub origin: String,
}

/// A match-sample or variant file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleFile {
    /// `pack`, when given.
    pub pack: Option<String>,
    /// Attack entries.
    pub attack: Vec<AttackCase>,
    /// Legitimate entries.
    pub legitimate: Vec<LegitCase>,
}

/// One corpus directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Corpus {
    /// The directory.
    pub dir: PathBuf,
    /// `product` of its files (else the directory name).
    pub product: String,
    /// Files read.
    pub files: usize,
    /// Requests.
    pub requests: Vec<LegitCase>,
}

fn read_doc(path: &Path) -> Result<Value, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "{}: larger than {MAX_INPUT_BYTES} bytes",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let parsed = if path.extension().and_then(|e| e.to_str()) == Some("json") {
        serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())
    } else {
        // Generated corpora share header lists through many aliases of few anchors; the
        // ratio check is off, the replay limits stay.
        let mut budget = serde_saphyr::Budget::default();
        budget.enforce_alias_anchor_ratio = false;
        budget.max_documents = 1;
        let mut options = serde_saphyr::Options::default();
        options.budget = Some(budget);
        options.with_snippet = false;
        options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
        serde_saphyr::from_str_with_options::<Value>(&text, options).map_err(|e| e.to_string())
    };
    parsed.map_err(|e| format!("{}: {e}", path.display()))
}

/// Reads a match-sample or variant file.
pub fn load_sample_file(path: &Path) -> Result<SampleFile, String> {
    let doc = read_doc(path)?;
    let root = doc
        .as_object()
        .ok_or_else(|| format!("{}: not a mapping", path.display()))?;
    let name = path.display().to_string();
    let list = |key: &str| -> Result<&[Value], String> {
        match root.get(key) {
            None | Some(Value::Null) => Ok(&[]),
            Some(Value::Array(a)) => Ok(a.as_slice()),
            Some(_) => Err(format!("{name}: {key} must be a list")),
        }
    };
    let mut out = SampleFile {
        pack: root.get("pack").and_then(Value::as_str).map(str::to_owned),
        ..SampleFile::default()
    };
    for (i, a) in list("attack")?.iter().enumerate() {
        let origin = format!("{name}#attack/{i}");
        let rule = a
            .get("rule")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{origin}: rule is required"))?;
        let request = a
            .get("request")
            .ok_or_else(|| format!("{origin}: request is required"))
            .and_then(|r| GateRequest::from_value(r).map_err(|e| format!("{origin}: {e}")))?;
        out.attack.push(AttackCase {
            rule: rule.to_owned(),
            request,
            origin,
            variant: a.get("variant").and_then(Value::as_str).map(str::to_owned),
        });
    }
    for (i, r) in list("legitimate")?.iter().enumerate() {
        let origin = format!("{name}#legitimate/{i}");
        let request = GateRequest::from_value(r).map_err(|e| format!("{origin}: {e}"))?;
        out.legitimate.push(LegitCase { request, origin });
    }
    Ok(out)
}

/// Reads every `*.yaml`, `*.yml` and `*.json` file of a corpus directory (sorted by name).
pub fn load_corpus(dir: &Path) -> Result<Corpus, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("yaml" | "yml" | "json")
                )
        })
        .collect();
    files.sort();
    let mut product = None;
    let mut requests = Vec::new();
    for f in &files {
        let doc = read_doc(f)?;
        let root = doc
            .as_object()
            .ok_or_else(|| format!("{}: not a mapping", f.display()))?;
        if product.is_none() {
            product = root
                .get("product")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        let items = match root.get("requests") {
            Some(Value::Array(a)) => a,
            _ => return Err(format!("{}: requests must be a list", f.display())),
        };
        for (i, r) in items.iter().enumerate() {
            let origin = format!("{}#requests/{i}", f.display());
            let request = GateRequest::from_value(r).map_err(|e| format!("{origin}: {e}"))?;
            requests.push(LegitCase { request, origin });
        }
    }
    if requests.is_empty() {
        return Err(format!("{}: corpus has no requests", dir.display()));
    }
    let product = product.unwrap_or_else(|| {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| dir.display().to_string())
    });
    Ok(Corpus {
        dir: dir.to_owned(),
        product,
        files: files.len(),
        requests,
    })
}

/// What one request produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// `allow`, `log`, `block`, `tag`.
    pub action: &'static str,
    /// Verdict reason.
    pub reason: &'static str,
    /// Status of a block (0 otherwise).
    pub status: u16,
    /// Anomaly score.
    pub score: u32,
    /// Rule ids among the findings, in order, without repeats.
    pub rules: Vec<String>,
}

impl Outcome {
    fn blocked(&self) -> bool {
        self.action == Action::Block.as_str()
    }
}

/// Drives one request through a transaction. `content-length` is added for a body, and
/// [`DEFAULT_HEADERS`] for those the request does not set.
pub fn drive(policy: &Arc<CompiledPolicy>, r: &GateRequest) -> Outcome {
    let mut headers = HeaderList::new();
    let has = |name: &str| r.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    for (n, v) in &r.headers {
        headers.push(n.clone().into_bytes(), v.clone().into_bytes());
    }
    for (n, v) in DEFAULT_HEADERS {
        if !has(n) {
            headers.push(n.as_bytes(), v.as_bytes());
        }
    }
    let body = r.body.as_deref().unwrap_or("").as_bytes();
    if r.body.is_some() && !has("content-length") {
        headers.push(&b"content-length"[..], body.len().to_string().into_bytes());
    }
    let client = CLIENT.parse().ok();
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.target.as_bytes(),
        authority: AUTHORITY,
        scheme: b"https",
        headers: &headers,
        client_ip: client,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_empty(),
    };
    let meta = TxMeta {
        request_id: RequestId::parse(b"rules-gate").expect("static request id"),
        adapter: AdapterKind::ExtProc,
        gateway: GatewayKind::EnvoyGateway,
        started: Instant::now(),
    };
    let mut tx = Transaction::new(policy.clone(), meta);
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let verdict = match step {
        Step::Done(v) => Some(v),
        _ => tx.verdict().cloned(),
    };
    let mut rules: Vec<String> = Vec::new();
    for f in tx.findings().iter() {
        if let Some(id) = &f.rule
            && !rules.contains(id)
        {
            rules.push(id.clone());
        }
    }
    match verdict {
        Some(v) => Outcome {
            action: v.action.as_str(),
            reason: v.reason.as_str(),
            status: v.status,
            score: v.score,
            rules,
        },
        None => Outcome {
            action: Action::Allow.as_str(),
            reason: Reason::Allowed.as_str(),
            status: 0,
            score: 0,
            rules,
        },
    }
}

fn compile(
    rule_set: RuleSet,
    patches: Vec<VirtualPatchIr>,
    f: impl FnOnce(&mut PolicyIr),
) -> Result<Arc<CompiledPolicy>, String> {
    let mut store = ObjectStore::new();
    let digest = store
        .add_rule_set(rule_set)
        .map_err(|d| format!("rule set: {d}"))?;
    let mut ir = PolicyIr::with_defaults(digest);
    ir.virtual_patches = patches;
    ir.timeouts.request_cpu_budget_ms = GATE_CPU_BUDGET_MS;
    f(&mut ir);
    compile_policy(
        &ir,
        &store,
        &PluginRegistry::new(),
        &CompileLimits::default(),
    )
    .map(Arc::new)
    .map_err(|d| {
        let msgs: Vec<String> = d.iter().map(ToString::to_string).collect();
        format!("policy does not compile: {}", msgs.join("; "))
    })
}

fn empty_rule_set() -> RuleSet {
    RuleSet {
        name: "none".to_owned(),
        version: "0".to_owned(),
        rules: Vec::new(),
    }
}

/// A policy with the given patches only (signatures off).
pub fn patch_policy(patches: Vec<VirtualPatchIr>) -> Result<Arc<CompiledPolicy>, String> {
    compile(empty_rule_set(), patches, |ir| {
        ir.signatures.enabled = false
    })
}

/// A policy with the embedded CRS v4.31.0 at `paranoia` (detection and blocking) and the
/// default threshold, no patches.
pub fn crs_policy(paranoia: u8) -> Result<Arc<CompiledPolicy>, String> {
    let set = fastwaf_rules::load_crs_v4_31_0()
        .map_err(|e| format!("embedded CRS: {e}"))?
        .rule_set;
    compile(set, Vec::new(), |ir| {
        ir.signatures.detection_pl = paranoia;
        ir.signatures.blocking_pl = paranoia;
    })
}

fn block_stage(mut patches: Vec<VirtualPatchIr>) -> Vec<VirtualPatchIr> {
    for p in &mut patches {
        p.stage = PatchStage::Block;
    }
    patches
}

/// A never-matching patch: the timing baseline (a policy with a patch inspects bodies; one
/// without may not).
fn baseline_patch() -> Result<VirtualPatchIr, String> {
    const DOC: &str = "apiVersion: rules.fastwaf.franshub.io/v1\nkind: VirtualPatchPack\nmetadata: {name: gate-baseline, version: '0', product: none}\nrules:\n  - id: gate-baseline-0001\n    advisories: [NONE]\n    reviewBy: '2099-12-31'\n    targets: [method]\n    match: {rx: '^gate-baseline-never$'}\n";
    let loaded = load_virtual_patch_pack_yaml(DOC.as_bytes(), &LoadLimits::default())
        .map_err(|e| e.to_string())?;
    loaded
        .pack
        .virtual_patches(&BTreeSet::new())
        .pop()
        .ok_or_else(|| "baseline patch".to_owned())
}

/// Report of one pack file.
#[derive(Clone, Debug, Serialize)]
pub struct PackReport {
    /// File.
    pub file: String,
    /// Pack name (empty when the document did not load).
    pub name: String,
    /// Pack version.
    pub version: String,
    /// Rules loaded.
    pub rules: Vec<String>,
    /// No error diagnostic.
    pub clean: bool,
    /// Diagnostics.
    pub diagnostics: Vec<String>,
}

/// A request that did not do what it should.
#[derive(Clone, Debug, Serialize)]
pub struct CaseFailure {
    /// Where the request comes from.
    pub origin: String,
    /// Expected rule (attacks).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Variant kind (variants).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// The request.
    pub request: GateRequest,
    /// What happened.
    pub outcome: Outcome,
    /// Why it fails the gate.
    pub problem: String,
}

/// Attack samples or variants.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AttackReport {
    /// Requests.
    pub total: usize,
    /// Blocked by the expected rule with reason `virtual_patch`.
    pub blocked: usize,
    /// Count per variant kind: `[total, blocked]`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_variant: BTreeMap<String, [usize; 2]>,
    /// The others.
    pub failures: Vec<CaseFailure>,
}

/// Legitimate requests (samples or one corpus).
#[derive(Clone, Debug, Default, Serialize)]
pub struct LegitReport {
    /// Corpus product (`samples` for legitimate samples).
    pub product: String,
    /// Directory (corpora).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// Files read (corpora).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<usize>,
    /// Requests.
    pub total: usize,
    /// Not matched by any pack rule.
    pub clean: usize,
    /// Requests matched, per pack rule.
    pub hits_by_rule: BTreeMap<String, usize>,
    /// Requests matched by a pack rule (gating).
    pub failures: Vec<CaseFailure>,
    /// Requests the engine blocked for another reason (protocol checks, content type) with no
    /// pack rule involved: a corpus problem, reported but not gating.
    pub blocked_other: Vec<CaseFailure>,
}

/// Blocks of one request class under the CRS baseline.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CrsCount {
    /// Requests.
    pub total: usize,
    /// Blocked.
    pub blocked: usize,
}

/// CRS baseline of one corpus.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CrsCorpus {
    /// Requests.
    pub total: usize,
    /// Blocked.
    pub blocked: usize,
    /// Blocked requests per rule id among their findings.
    pub rules: BTreeMap<String, usize>,
}

/// CRS baseline.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CrsReport {
    /// CRS version.
    pub version: String,
    /// Paranoia level.
    pub paranoia: u8,
    /// Inbound threshold.
    pub threshold: u32,
    /// Corpus requests (gating: any block is a corpus problem).
    pub corpus: CrsCount,
    /// Corpus requests blocked, with the CRS rules that scored.
    pub corpus_failures: Vec<CaseFailure>,
    /// Per corpus product: requests, blocks and blocks per CRS rule id.
    pub by_corpus: BTreeMap<String, CrsCorpus>,
    /// Legitimate samples (information).
    pub legitimate: CrsCount,
    /// Legitimate samples blocked (information).
    pub legitimate_blocked: Vec<CaseFailure>,
    /// Attack samples (information: what CRS alone does with the attack).
    pub attack: CrsCount,
    /// Variants (information).
    pub variants: CrsCount,
    /// Attack samples and variants CRS lets through (information).
    pub attack_passed: Vec<CaseFailure>,
}

/// Time one rule adds per request.
#[derive(Clone, Debug, Serialize)]
pub struct RuleTiming {
    /// Rule id.
    pub rule: String,
    /// Mean extra time per request (µs).
    pub mean_us: f64,
    /// 99th percentile (µs).
    pub p99_us: f64,
    /// Slowest request (µs).
    pub max_us: f64,
    /// The slowest request.
    pub slowest: String,
    /// Slowest of the synthetic long-input probes (µs; information).
    pub stress_max_us: f64,
    /// Mean within the budget.
    pub ok: bool,
}

/// Time budget.
#[derive(Clone, Debug, Serialize)]
pub struct BudgetReport {
    /// Budget (µs, per rule, mean per request).
    pub budget_us: f64,
    /// Repetitions per request (minimum kept).
    pub iterations: u32,
    /// Requests timed.
    pub requests: usize,
    /// Mean time of the whole transaction with a never-matching patch (µs; information).
    pub baseline_mean_us: f64,
    /// Per rule.
    pub rules: Vec<RuleTiming>,
}

/// Gate report (`--report`).
#[derive(Clone, Debug, Serialize)]
pub struct GateReport {
    /// Every check passed.
    pub passed: bool,
    /// Why it did not.
    pub problems: Vec<String>,
    /// Packs.
    pub packs: Vec<PackReport>,
    /// Pack rules without an attack sample.
    pub rules_without_samples: Vec<String>,
    /// Attack samples.
    pub attack: AttackReport,
    /// Variants.
    pub variants: AttackReport,
    /// Legitimate samples.
    pub legitimate: LegitReport,
    /// Corpora (cross-corpus: every pack rule against each).
    pub corpora: Vec<LegitReport>,
    /// CRS baseline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crs_baseline: Option<CrsReport>,
    /// Time budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetReport>,
}

/// Runs the gate. `Err` is an input problem (unreadable or malformed samples, variants or
/// corpora); everything else, including packs that do not load, is in the report.
pub fn run_gate(opts: &GateOptions) -> Result<GateReport, String> {
    if opts.packs.is_empty() {
        return Err("at least one --pack is required".to_owned());
    }
    if !(1..=4).contains(&opts.crs_paranoia) {
        return Err("--crs-paranoia must be 1 to 4".to_owned());
    }
    let mut problems = Vec::new();
    let mut packs = Vec::new();
    let mut pack_reports = Vec::new();
    for path in &opts.packs {
        let file = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|e| format!("{file}: {e}"))?;
        match load_virtual_patch_pack_yaml(&bytes, &LoadLimits::default()) {
            Ok(loaded) => {
                let clean = loaded.is_clean();
                if !clean {
                    problems.push(format!("pack {file} has errors"));
                }
                pack_reports.push(PackReport {
                    file,
                    name: loaded.pack.name.clone(),
                    version: loaded.pack.version.clone(),
                    rules: loaded
                        .pack
                        .rules
                        .iter()
                        .map(|r| r.rule.id.clone())
                        .collect(),
                    clean,
                    diagnostics: loaded.diagnostics.iter().map(ToString::to_string).collect(),
                });
                packs.push(loaded.pack);
            }
            Err(e) => {
                problems.push(format!("pack {file} does not load"));
                pack_reports.push(PackReport {
                    file,
                    name: String::new(),
                    version: String::new(),
                    rules: Vec::new(),
                    clean: false,
                    diagnostics: vec![e.to_string()],
                });
            }
        }
    }
    let mut seen_names = BTreeSet::new();
    for p in &packs {
        if !seen_names.insert(p.name.clone()) {
            problems.push(format!("pack {} given twice", p.name));
        }
    }
    let patches: Vec<VirtualPatchIr> = packs
        .iter()
        .flat_map(|p: &VirtualPatchPack| p.virtual_patches(&BTreeSet::new()))
        .collect();
    let rule_ids: BTreeSet<String> = patches.iter().map(|p| p.id.clone()).collect();

    let mut attacks = Vec::new();
    let mut legit = Vec::new();
    for path in &opts.samples {
        let f = load_sample_file(path)?;
        if let Some(name) = &f.pack
            && !seen_names.contains(name)
        {
            problems.push(format!(
                "samples {} are for pack {name}, which is not loaded",
                path.display()
            ));
        }
        attacks.extend(f.attack);
        legit.extend(f.legitimate);
    }
    let mut variants = Vec::new();
    for path in &opts.variants {
        let f = load_sample_file(path)?;
        variants.extend(f.attack);
        legit.extend(f.legitimate);
    }
    let corpora: Vec<Corpus> = opts
        .corpora
        .iter()
        .map(|d| load_corpus(d))
        .collect::<Result<_, _>>()?;

    let rules_without_samples: Vec<String> = rule_ids
        .iter()
        .filter(|id| !attacks.iter().any(|a| &a.rule == *id))
        .cloned()
        .collect();
    for id in &rules_without_samples {
        problems.push(format!("rule {id} has no attack sample"));
    }

    let policy = patch_policy(block_stage(patches.clone()))?;
    let attack = check_attacks(&policy, &attacks, &rule_ids);
    if attack.blocked != attack.total {
        problems.push(format!(
            "{} of {} attack samples not blocked",
            attack.total - attack.blocked,
            attack.total
        ));
    }
    let variant_report = check_attacks(&policy, &variants, &rule_ids);
    if variant_report.blocked != variant_report.total {
        problems.push(format!(
            "{} of {} variants not blocked",
            variant_report.total - variant_report.blocked,
            variant_report.total
        ));
    }
    let legitimate = check_legit(&policy, &legit, &rule_ids, "samples", None, None);
    if legitimate.clean != legitimate.total {
        problems.push(format!(
            "{} of {} legitimate samples matched by pack rules",
            legitimate.total - legitimate.clean,
            legitimate.total
        ));
    }
    let mut corpus_reports = Vec::new();
    for c in &corpora {
        let r = check_legit(
            &policy,
            &c.requests,
            &rule_ids,
            &c.product,
            Some(c.dir.display().to_string()),
            Some(c.files),
        );
        if r.clean != r.total {
            problems.push(format!(
                "corpus {}: {} of {} requests matched by pack rules",
                c.product,
                r.total - r.clean,
                r.total
            ));
        }
        corpus_reports.push(r);
    }

    let crs_baseline = if opts.crs_baseline {
        let crs = crs_policy(opts.crs_paranoia)?;
        let r = check_crs(
            &crs,
            opts.crs_paranoia,
            &corpora,
            &legit,
            &attacks,
            &variants,
        );
        if r.corpus.blocked > 0 {
            problems.push(format!(
                "CRS baseline at paranoia {}: {} of {} corpus requests blocked (corpus problem)",
                r.paranoia, r.corpus.blocked, r.corpus.total
            ));
        }
        Some(r)
    } else {
        None
    };

    let budget = match opts.budget_us {
        Some(b) => {
            let mut all: Vec<GateRequest> = Vec::new();
            all.extend(attacks.iter().map(|a| a.request.clone()));
            all.extend(variants.iter().map(|a| a.request.clone()));
            all.extend(legit.iter().map(|l| l.request.clone()));
            for c in &corpora {
                all.extend(c.requests.iter().map(|l| l.request.clone()));
            }
            let r = measure(&patches, &all, b, opts.budget_iterations.max(1))?;
            for t in &r.rules {
                if !t.ok {
                    problems.push(format!(
                        "rule {} takes {:.2} µs per request on average, budget {b} µs",
                        t.rule, t.mean_us
                    ));
                }
            }
            Some(r)
        }
        None => None,
    };

    Ok(GateReport {
        passed: problems.is_empty(),
        problems,
        packs: pack_reports,
        rules_without_samples,
        attack,
        variants: variant_report,
        legitimate,
        corpora: corpus_reports,
        crs_baseline,
        budget,
    })
}

fn check_attacks(
    policy: &Arc<CompiledPolicy>,
    cases: &[AttackCase],
    rule_ids: &BTreeSet<String>,
) -> AttackReport {
    let mut r = AttackReport {
        total: cases.len(),
        ..AttackReport::default()
    };
    for c in cases {
        let o = drive(policy, &c.request);
        let problem = if !rule_ids.contains(&c.rule) {
            Some(format!("rule {} is not in any pack", c.rule))
        } else if !o.blocked() || o.reason != Reason::VirtualPatch.as_str() {
            Some("not blocked as a virtual patch".to_owned())
        } else if !o.rules.contains(&c.rule) {
            Some(format!("blocked, but not by {}", c.rule))
        } else {
            None
        };
        if let Some(v) = &c.variant {
            let e = r.by_variant.entry(v.clone()).or_default();
            e[0] += 1;
            if problem.is_none() {
                e[1] += 1;
            }
        }
        match problem {
            None => r.blocked += 1,
            Some(problem) => r.failures.push(CaseFailure {
                origin: c.origin.clone(),
                rule: Some(c.rule.clone()),
                variant: c.variant.clone(),
                request: c.request.clone(),
                outcome: o,
                problem,
            }),
        }
    }
    r
}

fn check_legit(
    policy: &Arc<CompiledPolicy>,
    cases: &[LegitCase],
    rule_ids: &BTreeSet<String>,
    product: &str,
    dir: Option<String>,
    files: Option<usize>,
) -> LegitReport {
    let mut r = LegitReport {
        product: product.to_owned(),
        dir,
        files,
        total: cases.len(),
        hits_by_rule: rule_ids.iter().map(|id| (id.clone(), 0)).collect(),
        ..LegitReport::default()
    };
    for c in cases {
        let o = drive(policy, &c.request);
        let hits: Vec<String> = o
            .rules
            .iter()
            .filter(|id| rule_ids.contains(*id))
            .cloned()
            .collect();
        for h in &hits {
            *r.hits_by_rule.entry(h.clone()).or_default() += 1;
        }
        let failure = |problem: String, outcome: Outcome| CaseFailure {
            origin: c.origin.clone(),
            rule: None,
            variant: None,
            request: c.request.clone(),
            outcome,
            problem,
        };
        if !hits.is_empty() {
            r.failures
                .push(failure(format!("matched by {}", hits.join(", ")), o));
        } else {
            r.clean += 1;
            if o.blocked() {
                let problem = format!(
                    "blocked by the engine ({}), no pack rule involved: corpus problem",
                    o.reason
                );
                r.blocked_other.push(failure(problem, o));
            }
        }
    }
    r
}

fn check_crs(
    crs: &Arc<CompiledPolicy>,
    paranoia: u8,
    corpora: &[Corpus],
    legit: &[LegitCase],
    attacks: &[AttackCase],
    variants: &[AttackCase],
) -> CrsReport {
    let threshold = crs.ir.signatures.threshold;
    let mut r = CrsReport {
        version: fastwaf_rules::CRS_V4_31_0_VERSION.to_owned(),
        paranoia,
        threshold,
        ..CrsReport::default()
    };
    let legit_block = |c: &LegitCase, count: &mut CrsCount, out: &mut Vec<CaseFailure>| {
        count.total += 1;
        let o = drive(crs, &c.request);
        if o.blocked() {
            count.blocked += 1;
            out.push(CaseFailure {
                origin: c.origin.clone(),
                rule: None,
                variant: None,
                request: c.request.clone(),
                problem: format!(
                    "blocked by CRS ({}, score {}, threshold {threshold})",
                    o.reason, o.score
                ),
                outcome: o,
            });
        }
    };
    for corpus in corpora {
        let before = r.corpus_failures.len();
        for c in &corpus.requests {
            legit_block(c, &mut r.corpus, &mut r.corpus_failures);
        }
        let entry = r.by_corpus.entry(corpus.product.clone()).or_default();
        entry.total += corpus.requests.len();
        for f in &r.corpus_failures[before..] {
            entry.blocked += 1;
            for id in &f.outcome.rules {
                *entry.rules.entry(id.clone()).or_default() += 1;
            }
        }
    }
    for c in legit {
        legit_block(c, &mut r.legitimate, &mut r.legitimate_blocked);
    }
    for (cases, count) in [(attacks, &mut r.attack), (variants, &mut r.variants)] {
        for c in cases {
            count.total += 1;
            let o = drive(crs, &c.request);
            if o.blocked() {
                count.blocked += 1;
            } else {
                r.attack_passed.push(CaseFailure {
                    origin: c.origin.clone(),
                    rule: Some(c.rule.clone()),
                    variant: c.variant.clone(),
                    request: c.request.clone(),
                    problem: format!("passed CRS (score {}, threshold {threshold})", o.score),
                    outcome: o,
                });
            }
        }
    }
    r
}

/// Synthetic long inputs timed for information (linear-time check).
fn stress_requests() -> Vec<GateRequest> {
    let q = |s: String| GateRequest {
        method: "GET".to_owned(),
        target: format!("/api/items?{s}"),
        headers: Vec::new(),
        body: None,
    };
    vec![
        q(format!("where{}=1", "[a]".repeat(2000))),
        q(format!("filters{}=1", "[".repeat(6000))),
        q(format!("where{}=1", "%5B".repeat(2000))),
        q("a=b&".repeat(1500)),
        q(format!("q={}", "x".repeat(7000))),
        GateRequest {
            method: "POST".to_owned(),
            target: "/api/items".to_owned(),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: Some(format!(
                "{{\"where\":{}1{}}}",
                "{\"a\":".repeat(60),
                "}".repeat(60)
            )),
        },
    ]
}

fn time_once(policy: &Arc<CompiledPolicy>, r: &GateRequest) -> Duration {
    let start = Instant::now();
    let o = drive(policy, r);
    let d = start.elapsed();
    std::hint::black_box(o);
    d
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

/// Nearest-rank percentile of sorted values.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn measure(
    patches: &[VirtualPatchIr],
    requests: &[GateRequest],
    budget_us: f64,
    iterations: u32,
) -> Result<BudgetReport, String> {
    let base = baseline_patch()?;
    let base_policy = patch_policy(vec![base.clone()])?;
    let mut policies = Vec::new();
    for p in patches {
        let mut one = p.clone();
        one.stage = PatchStage::Block;
        policies.push((p.id.clone(), patch_policy(vec![base.clone(), one])?));
    }
    let stress = stress_requests();
    let min_times = |reqs: &[GateRequest]| -> (Vec<f64>, Vec<Vec<f64>>) {
        let mut base_t = vec![f64::MAX; reqs.len()];
        let mut rule_t = vec![vec![f64::MAX; reqs.len()]; policies.len()];
        for (i, r) in reqs.iter().enumerate() {
            for _ in 0..iterations {
                base_t[i] = base_t[i].min(micros(time_once(&base_policy, r)));
                for (j, (_, p)) in policies.iter().enumerate() {
                    rule_t[j][i] = rule_t[j][i].min(micros(time_once(p, r)));
                }
            }
        }
        (base_t, rule_t)
    };
    let (base_t, rule_t) = min_times(requests);
    let (sbase_t, srule_t) = min_times(&stress);
    let baseline_mean_us = if base_t.is_empty() {
        0.0
    } else {
        base_t.iter().sum::<f64>() / base_t.len() as f64
    };
    let mut rules = Vec::new();
    for (j, (id, _)) in policies.iter().enumerate() {
        let extra: Vec<f64> = rule_t[j]
            .iter()
            .zip(&base_t)
            .map(|(r, b)| (r - b).max(0.0))
            .collect();
        let mean_us = if extra.is_empty() {
            0.0
        } else {
            extra.iter().sum::<f64>() / extra.len() as f64
        };
        let (slow_i, max_us) =
            extra
                .iter()
                .copied()
                .enumerate()
                .fold(
                    (0, 0.0f64),
                    |acc, (i, v)| if v > acc.1 { (i, v) } else { acc },
                );
        let mut sorted = extra.clone();
        sorted.sort_by(f64::total_cmp);
        let stress_max_us = srule_t[j]
            .iter()
            .zip(&sbase_t)
            .map(|(r, b)| (r - b).max(0.0))
            .fold(0.0f64, f64::max);
        rules.push(RuleTiming {
            rule: id.clone(),
            mean_us,
            p99_us: percentile(&sorted, 99.0),
            max_us,
            slowest: requests
                .get(slow_i)
                .map(GateRequest::label)
                .unwrap_or_default(),
            stress_max_us,
            ok: mean_us <= budget_us,
        });
    }
    Ok(BudgetReport {
        budget_us,
        iterations,
        requests: requests.len(),
        baseline_mean_us,
        rules,
    })
}

fn failures_text(out: &mut String, list: &[CaseFailure]) {
    for f in list.iter().take(SUMMARY_FAILURES) {
        let _ = writeln!(
            out,
            "    - {}: {} [{} {} {}]",
            f.request.label(),
            f.problem,
            f.outcome.action,
            f.outcome.reason,
            f.outcome.rules.join(",")
        );
    }
    if list.len() > SUMMARY_FAILURES {
        let _ = writeln!(
            out,
            "    ... {} more in the report",
            list.len() - SUMMARY_FAILURES
        );
    }
}

impl GateReport {
    /// A short human summary.
    pub fn summary(&self) -> String {
        let mut s = String::new();
        let rules: usize = self.packs.iter().map(|p| p.rules.len()).sum();
        let names: Vec<String> = self
            .packs
            .iter()
            .map(|p| {
                if p.clean {
                    format!("{} {}", p.name, p.version)
                } else {
                    format!("{} (errors)", p.file)
                }
            })
            .collect();
        let _ = writeln!(
            s,
            "packs: {} ({} rules): {}",
            self.packs.len(),
            rules,
            names.join(", ")
        );
        for p in self.packs.iter().filter(|p| !p.clean) {
            for d in &p.diagnostics {
                let _ = writeln!(s, "    - {d}");
            }
        }
        if !self.rules_without_samples.is_empty() {
            let _ = writeln!(
                s,
                "rules without attack samples: {}",
                self.rules_without_samples.join(", ")
            );
        }
        let _ = writeln!(
            s,
            "attack samples: {}/{} blocked by the expected rule",
            self.attack.blocked, self.attack.total
        );
        failures_text(&mut s, &self.attack.failures);
        let _ = writeln!(
            s,
            "variants: {}/{} blocked by the expected rule",
            self.variants.blocked, self.variants.total
        );
        failures_text(&mut s, &self.variants.failures);
        let _ = writeln!(
            s,
            "legitimate samples: {}/{} clean",
            self.legitimate.clean, self.legitimate.total
        );
        failures_text(&mut s, &self.legitimate.failures);
        if !self.legitimate.blocked_other.is_empty() {
            let _ = writeln!(
                s,
                "  {} blocked by the engine with no pack rule involved (not gating):",
                self.legitimate.blocked_other.len()
            );
            failures_text(&mut s, &self.legitimate.blocked_other);
        }
        for c in &self.corpora {
            let hits: Vec<String> = c
                .hits_by_rule
                .iter()
                .map(|(id, n)| format!("{id} {n}"))
                .collect();
            let _ = writeln!(
                s,
                "corpus {}: {}/{} clean; hits per rule: {}",
                c.product,
                c.clean,
                c.total,
                if hits.is_empty() {
                    "none".to_owned()
                } else {
                    hits.join(", ")
                }
            );
            failures_text(&mut s, &c.failures);
            if !c.blocked_other.is_empty() {
                let _ = writeln!(
                    s,
                    "  {} blocked by the engine with no pack rule involved (corpus problem, not gating):",
                    c.blocked_other.len()
                );
                failures_text(&mut s, &c.blocked_other);
            }
        }
        if let Some(c) = &self.crs_baseline {
            let _ = writeln!(
                s,
                "CRS {} baseline (paranoia {}, threshold {}): corpus {}/{} blocked; legitimate samples {}/{} blocked; attack samples {}/{} blocked; variants {}/{} blocked",
                c.version,
                c.paranoia,
                c.threshold,
                c.corpus.blocked,
                c.corpus.total,
                c.legitimate.blocked,
                c.legitimate.total,
                c.attack.blocked,
                c.attack.total,
                c.variants.blocked,
                c.variants.total
            );
            for (product, b) in &c.by_corpus {
                let mut top: Vec<(&String, &usize)> = b.rules.iter().collect();
                top.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                let top: Vec<String> = top
                    .iter()
                    .take(5)
                    .map(|(id, n)| format!("{id} {n}"))
                    .collect();
                let _ = writeln!(
                    s,
                    "    - corpus {product}: {}/{} blocked{}",
                    b.blocked,
                    b.total,
                    if top.is_empty() {
                        String::new()
                    } else {
                        format!(" (top rules: {})", top.join(", "))
                    }
                );
            }
            failures_text(&mut s, &c.corpus_failures);
        }
        if let Some(b) = &self.budget {
            let _ = writeln!(
                s,
                "time budget {} µs per rule (mean per request, {} requests, {} iterations, transaction baseline {:.1} µs):",
                b.budget_us, b.requests, b.iterations, b.baseline_mean_us
            );
            for t in &b.rules {
                let _ = writeln!(
                    s,
                    "    - {}: mean {:.2} µs, p99 {:.2} µs, max {:.2} µs ({}), long-input max {:.2} µs: {}",
                    t.rule,
                    t.mean_us,
                    t.p99_us,
                    t.max_us,
                    t.slowest,
                    t.stress_max_us,
                    if t.ok { "ok" } else { "over budget" }
                );
            }
        }
        let _ = writeln!(s, "result: {}", if self.passed { "PASS" } else { "FAIL" });
        for p in &self.problems {
            let _ = writeln!(s, "    - {p}");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_from_lines_and_maps() {
        let r = GateRequest::from_line("GET /a?b=1").unwrap();
        assert_eq!((r.method.as_str(), r.target.as_str()), ("GET", "/a?b=1"));
        assert!(GateRequest::from_line("GET").is_err());
        assert!(GateRequest::from_line("GET a").is_err());
        assert!(GateRequest::from_line("G1 /a").is_err());
        assert!(GateRequest::from_line("GET /a b").is_err());
        let v: Value = serde_saphyr::from_str(
            "method: POST\ntarget: /x\nheaders:\n  - [content-type, application/json]\nbody: '{\"a\":1}'\n",
        )
        .unwrap();
        let r = GateRequest::from_value(&v).unwrap();
        assert_eq!(
            r.headers,
            vec![("content-type".into(), "application/json".into())]
        );
        assert_eq!(r.body.as_deref(), Some("{\"a\":1}"));
        assert_eq!(r.label(), "POST /x (body 7 bytes)");
        let v: Value =
            serde_saphyr::from_str("method: POST\ntarget: /x\nheaders: {x-n: 1}\n").unwrap();
        assert_eq!(
            GateRequest::from_value(&v).unwrap().headers,
            vec![("x-n".into(), "1".into())]
        );
        let v: Value = serde_saphyr::from_str("method: POST\ntarget: /x\nbody: [1]\n").unwrap();
        assert!(GateRequest::from_value(&v).is_err());
        assert!(GateRequest::from_value(&Value::Bool(true)).is_err());
    }

    #[test]
    fn percentiles() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 99.0), 99.0);
        assert_eq!(percentile(&v, 100.0), 100.0);
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&[3.0], 99.0), 3.0);
        assert_eq!(percentile(&[], 99.0), 0.0);
    }

    fn pack(rx: &str) -> Vec<VirtualPatchIr> {
        let doc = format!(
            "apiVersion: rules.fastwaf.franshub.io/v1\nkind: VirtualPatchPack\nmetadata: {{name: t, version: '1', product: T}}\nrules:\n  - id: t-0001\n    advisories: [CVE-2000-0001]\n    reviewBy: '2030-01-01'\n    stage: count\n    targets: [query.raw, body.names]\n    transforms: [urlDecodeUni, lowercase]\n    match: {{rx: '{rx}'}}\n"
        );
        let loaded = load_virtual_patch_pack_yaml(doc.as_bytes(), &LoadLimits::default()).unwrap();
        assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
        block_stage(loaded.pack.virtual_patches(&BTreeSet::new()))
    }

    #[test]
    fn count_rules_are_gated_as_block_and_bodies_are_parsed() {
        let policy = patch_policy(pack("secret")).unwrap();
        let o = drive(
            &policy,
            &GateRequest::from_line("GET /a?SeCr%65t=1").unwrap(),
        );
        assert_eq!((o.action, o.reason), ("block", "virtual_patch"));
        assert_eq!(o.rules, vec!["t-0001".to_owned()]);
        let json = GateRequest {
            method: "POST".into(),
            target: "/a".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: Some("{\"outer\":{\"secret\":1}}".into()),
        };
        assert_eq!(drive(&policy, &json).action, "block");
        let form = GateRequest {
            method: "POST".into(),
            target: "/a".into(),
            headers: vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some("x=1&secr%65t=2".into()),
        };
        assert_eq!(drive(&policy, &form).action, "block");
        let plain = GateRequest::from_line("GET /a?public=1").unwrap();
        assert_eq!(drive(&policy, &plain).action, "allow");
    }

    #[test]
    fn baseline_patch_never_matches() {
        let policy = patch_policy(vec![baseline_patch().unwrap()]).unwrap();
        for r in stress_requests() {
            assert_eq!(drive(&policy, &r).rules, Vec::<String>::new());
        }
    }

    #[test]
    fn attack_and_legit_checks() {
        let policy = patch_policy(pack("secret")).unwrap();
        let ids = BTreeSet::from(["t-0001".to_owned()]);
        let case = |rule: &str, line: &str| AttackCase {
            rule: rule.into(),
            request: GateRequest::from_line(line).unwrap(),
            origin: "x".into(),
            variant: Some("plain".into()),
        };
        let r = check_attacks(
            &policy,
            &[
                case("t-0001", "GET /a?secret=1"),
                case("t-0001", "GET /a?other=1"),
                case("t-0002", "GET /a?secret=1"),
            ],
            &ids,
        );
        assert_eq!((r.total, r.blocked, r.failures.len()), (3, 1, 2));
        assert_eq!(r.by_variant["plain"], [3, 1]);
        assert!(r.failures[1].problem.contains("not in any pack"));
        let legit = |line: &str| LegitCase {
            request: GateRequest::from_line(line).unwrap(),
            origin: "y".into(),
        };
        let r = check_legit(
            &policy,
            &[legit("GET /a?ok=1"), legit("GET /a?q=secret")],
            &ids,
            "p",
            None,
            None,
        );
        assert_eq!((r.total, r.clean), (2, 1));
        assert_eq!(r.hits_by_rule["t-0001"], 1);
    }
}
