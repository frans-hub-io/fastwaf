//! Source resolution, OpenAPI import, effective policies and snapshot objects (contract §4,
//! §5.1, §6.4, ADR-04, ADR-29).
//!
//! [`Resolver`] keeps caches across reconciles: fetched documents (FastWAF objects by
//! uid and generation, inline by content, other kinds by their refresh interval), imports,
//! user rule sets, combined rule sets, compile-check results and the last good resolution of
//! every policy (FW-R71: an invalid generation keeps the previous one serving). A resolved
//! policy holds its documents, so it keeps applying in full when a source disappears; after a
//! restart the last good policies come back from [`crate::last_good`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, PluginRegistry, PolicyKey};
use fastwaf_engine::{CompileLimits, CompiledPolicy};
use fastwaf_glue::GlueSettings;
use fastwaf_ir::plugins::{IpSetIr, ResponseModelIr};
use fastwaf_ir::{
    ApiModel, ApiSpec, ExtensionIr, ExtensionRef, Level, PolicyIr, PolicyOrigin, RegexEngine,
    RuleIr, RuleSet, SpecVersion, to_canonical_vec,
};
use fastwaf_openapi::{ImportLimits, ImportOptions, Imported, import, import_responses};
use fastwaf_rules::{
    LoadLimits, VirtualPatchPack, load_rule_set_yaml, load_virtual_patch_pack_yaml,
};
use fastwaf_snapshot::ObjectKind;
use tokio::sync::{Notify, Semaphore};

use crate::apispec::{self, ApiSpecType, Checked, FastWafApiSpec};
use crate::bounded::{Bounded, json_size};
use crate::compile_cache::{CheckResult, CompileCache, compile_once, rule_set_memory};
use crate::config::{CvePackSettings, DistributedRateLimits, GeoDatabases, OnOff};
use crate::crd::{
    FastWafPolicySpec, ModeSpec, ObjectRef, OpenApiSourceSpec, OpenApiStatus, PatchActionSpec,
    PolicySettings, UrlSourceSpec, VirtualPatchPackStatus,
};
use crate::entitlements::{EnterpriseField, EntitlementState};
use crate::freeze::{EnterpriseSubset, decide};
use crate::inspection;
use crate::last_good::{HeldDoc, HeldRef, LastGoodSet, StoredPack, StoredPolicy};
use crate::lower::{CountedRules, LowerInput, Lowered, glue_settings, lower};
use crate::merge::{Layer, merge_chain};
use crate::model::{NsName, PolicyView};
use crate::packs::{ResolvedPack, keep_enforced, needs_installed, pack_status};
use crate::plugin::{
    ControllerPlugins, FetchedDocument, ReferenceGrantIndex, SourceCtx, SourceError, SourceKind,
    SourceLimits, SourceSpec,
};
use crate::ruleset::{self, CheckedRules, FastWafRuleSet, RuleSetType};

/// Object bytes by digest.
pub type Objects = HashMap<Digest, (ObjectKind, Arc<[u8]>)>;

/// The embedded CRS rule set as a snapshot object.
#[derive(Clone, Debug)]
pub struct BuiltinRules {
    /// The rule set.
    pub rule_set: Arc<RuleSet>,
    /// Digest of its canonical JSON.
    pub digest: Digest,
    /// Canonical JSON.
    pub bytes: Arc<[u8]>,
}

impl BuiltinRules {
    /// Loads the embedded CRS v4.31.0.
    pub fn crs() -> anyhow::Result<Self> {
        let loaded =
            fastwaf_rules::load_crs_v4_31_0().map_err(|e| anyhow::anyhow!("embedded CRS: {e}"))?;
        Self::from_rule_set(loaded.rule_set)
    }

    /// Wraps a rule set (tests use small ones).
    pub fn from_rule_set(rule_set: RuleSet) -> anyhow::Result<Self> {
        let bytes = to_canonical_vec(&rule_set)?;
        Ok(BuiltinRules {
            digest: Digest::sha256(&bytes),
            bytes: bytes.into(),
            rule_set: Arc::new(rule_set),
        })
    }
}

/// A policy whose references resolved and whose own settings compile.
#[derive(Clone, Debug)]
pub struct ResolvedPolicy {
    /// Key.
    pub key: PolicyKey,
    /// Uid.
    pub uid: String,
    /// Generation.
    pub generation: i64,
    /// Community subset (or the full spec when entitled), reference namespaces filled in.
    pub spec: FastWafPolicySpec,
    /// Import and lowering warnings.
    pub warnings: Vec<Diagnostic>,
    /// `status.openapi`.
    pub openapi: Vec<OpenApiStatus>,
    /// `status.virtualPatchPacks`.
    pub packs: Vec<VirtualPatchPackStatus>,
    /// The documents this generation resolved. Effective policies take them from here instead
    /// of fetching again, so a source that disappears or turns invalid leaves the last good
    /// protection in force (it never drops it).
    pub held: Vec<HeldDoc>,
    /// Every reference has its document in `held` (false when an API model came from the
    /// §5.5 recovery).
    pub complete: bool,
}

/// Outcome of resolving one policy generation.
#[derive(Clone, Debug)]
pub enum Resolution {
    /// Resolved and valid.
    Ok(Box<ResolvedPolicy>),
    /// A reference failed (`ResolvedRefs=False`).
    RefsFailed {
        /// `RefNotFound`, `RefNotPermitted`, `SourceFetchFailed`, `SpecInvalid`.
        reason: &'static str,
        /// Message (no document content).
        message: String,
    },
    /// The settings are invalid (`Accepted=False, Invalid`).
    Invalid {
        /// Diagnostics.
        diagnostics: Vec<Diagnostic>,
    },
}

/// One policy's resolution with what applies.
#[derive(Clone, Debug)]
pub struct PolicyResolution {
    /// The current generation's outcome.
    pub current: Resolution,
    /// What contributes to effective policies: the current generation when valid, otherwise
    /// the last good one (`None`: nothing applies).
    pub serving: Option<ResolvedPolicy>,
    /// Enterprise settings named by `Accepted=False, LicenseRequired` (not applied).
    pub license_required: Vec<EnterpriseField>,
    /// The ADR-23 freeze applies to this policy (§8.3).
    pub frozen: bool,
    /// Rejected while frozen; the stored Enterprise subset keeps applying.
    pub kept_stored: bool,
    /// Enterprise subset to store when the current generation resolved (`None`: leave the
    /// stored subset alone; empty: delete it).
    pub store: Option<EnterpriseSubset>,
    /// `fastwaf.franshub.io/Licensed` as `(status, reason, message)`; `None` for policies
    /// without Enterprise settings.
    pub licensed: Option<(bool, &'static str, String)>,
    /// A frozen Enterprise object could not be rebuilt or recovered (§5.5).
    pub state_lost: bool,
}

/// A built effective policy.
#[derive(Clone, Debug)]
pub struct Effective {
    /// `POLICY` digest.
    pub digest: Digest,
    /// Gateway-facing settings.
    pub glue: GlueSettings,
    /// Contributing policies, least specific first.
    pub chain: Vec<(Level, PolicyKey)>,
    /// Data-plane plugins of `extensions`.
    pub plugins: Vec<String>,
}

/// The policy an object reference is read for. A reference is read for the policy whose spec
/// names it, so ReferenceGrants of that policy's namespace decide.
#[derive(Clone, Copy)]
enum RefOwner<'a> {
    /// One policy: every reference is its own.
    Policy(&'a PolicyKey),
    /// An effective policy: the documents its members hold, else a reference belongs to the
    /// most specific chain member whose spec names it (and that a grant permits, when several
    /// do).
    Chain(&'a [(Level, &'a ResolvedPolicy)], &'a PolicyKey),
    /// A policy built again from the documents it held.
    Held(&'a [HeldDoc], &'a PolicyKey),
}

impl<'a> RefOwner<'a> {
    /// The namespace that pays for what the references need.
    fn namespace(&self) -> &'a str {
        let (RefOwner::Policy(p) | RefOwner::Chain(_, p) | RefOwner::Held(_, p)) = self;
        &p.namespace
    }

    fn key_for(&self, kind: &str, r: &ObjectRef, grants: &ReferenceGrantIndex) -> PolicyKey {
        match self {
            RefOwner::Policy(p) | RefOwner::Held(_, p) => (*p).clone(),
            RefOwner::Chain(chain, blame) => {
                let ns = r.namespace.as_deref().unwrap_or_default();
                let mut naming = chain
                    .iter()
                    .rev()
                    .map(|(_, rp)| rp)
                    .filter(|rp| spec_names(&rp.spec, kind, r));
                let first = naming.clone().next();
                naming
                    .find(|rp| grants.allows_object(&rp.key.namespace, kind, ns, &r.name))
                    .or(first)
                    .map_or_else(|| (*blame).clone(), |rp| rp.key.clone())
            }
        }
    }

    /// The document held for a reference; the most specific chain member first.
    fn held(&self, is: impl Fn(&HeldRef) -> bool) -> Option<&'a HeldDoc> {
        match self {
            RefOwner::Policy(_) => None,
            RefOwner::Held(docs, _) => docs.iter().find(|d| is(&d.of)),
            RefOwner::Chain(chain, _) => chain
                .iter()
                .rev()
                .flat_map(|(_, rp)| rp.held.iter())
                .find(|d| is(&d.of)),
        }
    }
}

/// True when a (normalized) policy spec names the object `r` of `kind`.
fn spec_names(spec: &FastWafPolicySpec, kind: &str, r: &ObjectRef) -> bool {
    standalone_layers(spec).into_iter().any(|s| {
        if kind == apispec::KIND {
            s.openapi
                .iter()
                .flat_map(|o| o.sources.iter().flatten())
                .filter_map(|src| src.api_spec_ref.as_ref())
                .chain(protocol_refs(s))
                .any(|x| x == r)
        } else {
            s.signatures
                .iter()
                .flat_map(|sig| sig.rule_set_refs.iter().flatten())
                .chain(s.virtual_patch_refs.iter().flatten())
                .chain(
                    s.ip_reputation
                        .iter()
                        .flat_map(|i| i.rule_set_refs.iter().flatten()),
                )
                .any(|x| x == r)
        }
    })
}

/// The `FastWafApiSpec` references of `protocols`.
fn protocol_refs(s: &PolicySettings) -> impl Iterator<Item = &ObjectRef> {
    let p = s.protocols.as_ref();
    let graphql = p.and_then(|p| p.graphql.as_ref()?.schema_ref.as_ref());
    let grpc = p.and_then(|p| p.grpc.as_ref()?.descriptor_set_ref.as_ref());
    graphql.into_iter().chain(grpc)
}

/// What the references of merged settings resolved to.
struct Refs {
    api: Option<Digest>,
    rule_set: Digest,
    counted: Vec<CountedRules>,
    packs: Vec<ResolvedPack>,
    held: Vec<HeldDoc>,
    complete: bool,
    inspection: inspection::Documents,
}

#[derive(Clone)]
struct CachedDoc {
    doc: FetchedDocument,
    at: Instant,
    refresh: Option<Duration>,
}

/// Fetch outcomes by `(kind, result)` and remote fetch durations by kind.
pub type FetchCounts = (
    Vec<((&'static str, &'static str), u64)>,
    Vec<(&'static str, f64)>,
);

/// Fetch state of a source that keeps its last good document
/// ([`crate::plugin::PolicySource::keeps_last_good`]).
#[derive(Clone, Debug)]
struct RemoteState {
    /// No fetch before this instant (refresh interval with jitter, or backoff after errors).
    next_attempt: Instant,
    /// `next_attempt` as wall-clock time (status).
    next_at: DateTime<Utc>,
    /// Consecutive failures.
    failures: u32,
    /// The last error while failing.
    last_error: Option<SourceError>,
    /// Namespace of the reading policies (quotas).
    namespace: String,
    /// A background fetch is running.
    in_flight: bool,
}

/// The outcome of a background fetch of a remote source.
struct Completed {
    key: String,
    kind: SourceKind,
    policy: PolicyKey,
    source_name: String,
    refresh: Duration,
    result: Result<FetchedDocument, SourceError>,
    seconds: f64,
}

/// Background fetches of remote sources: a reconcile pass never waits on an origin longer
/// than its fetch budget, fetches run with bounded concurrency overall and per namespace (one
/// namespace's slow origins cannot take every slot), and results are applied by the next pass.
struct FetchPool {
    global: Arc<Semaphore>,
    namespaces: HashMap<String, Arc<Semaphore>>,
    done: Arc<Mutex<Vec<Completed>>>,
    /// Fetches started in the current pass and still running.
    pass: Arc<AtomicUsize>,
    /// A fetch started in the current pass.
    started: bool,
    /// The pass waits for its fetches (completions then need no wake-up).
    waiting: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
    /// Woken when a fetch completes outside a pass (the controller then reconciles).
    wake: Option<Arc<Notify>>,
}

impl FetchPool {
    fn new() -> Self {
        FetchPool {
            global: Arc::new(Semaphore::new(MAX_REMOTE_FETCHES)),
            namespaces: HashMap::new(),
            done: Arc::default(),
            pass: Arc::default(),
            started: false,
            waiting: Arc::default(),
            done_notify: Arc::new(Notify::new()),
            wake: None,
        }
    }
}

/// What [`Resolver::source_status`] reports for a remote source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteStatus {
    /// When the next fetch is due.
    pub next_at: Option<DateTime<Utc>>,
    /// The last error while the last good document serves.
    pub last_error: Option<String>,
}

/// First retry after a failed remote fetch; doubles per failure up to [`MAX_BACKOFF`] (never
/// beyond the refresh interval).
pub const FIRST_BACKOFF: Duration = Duration::from_secs(10);
/// Longest retry delay after failed remote fetches.
pub const MAX_BACKOFF: Duration = Duration::from_secs(600);
/// Remote fetches running at once, over every namespace.
pub const MAX_REMOTE_FETCHES: usize = 8;
/// Remote fetches running at once for the policies of one namespace.
pub const MAX_REMOTE_FETCHES_PER_NAMESPACE: usize = 2;
/// Distinct remote sources (source entries) the policies of one namespace may use.
pub const MAX_REMOTE_SOURCES_PER_NAMESPACE: usize = 64;
/// Bytes of remote documents cached for one namespace (at least one largest document).
pub const NAMESPACE_REMOTE_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes of remote documents cached overall (at least four largest documents).
pub const TOTAL_REMOTE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest refresh interval of a remote source.
pub const MAX_REFRESH: Duration = Duration::from_secs(24 * 3600);
/// How long a pass waits for the fetches it started (the rest apply in a later pass).
pub const PASS_FETCH_WAIT: Duration = Duration::from_secs(2);
/// How long the first pass after start waits for the fetches it started.
pub const FIRST_PASS_FETCH_WAIT: Duration = Duration::from_secs(30);
/// Memory of the cached imports of OpenAPI documents.
const IMPORT_CACHE_BYTES: usize = 192 * 1024 * 1024;
/// Memory of each cache of rule documents, CVE rule packs, combined rule sets and documented
/// responses.
const RULE_CACHE_BYTES: usize = 64 * 1024 * 1024;
/// About how much memory a parsed document takes for each byte of its JSON form.
const PARSED_FACTOR: usize = 3;
/// Stands for the installation itself where a namespace pays for memory.
const INSTALLATION: &str = "";
/// The most one object of a policy may take in a snapshot: its API model with all sources, its
/// rule set, its documented responses. A snapshot with an object above
/// [`fastwaf_snapshot::MAX_OBJECT_BYTES`] is refused as a whole, for every tenant.
pub const MAX_POLICY_OBJECT_BYTES: usize = 24 * 1024 * 1024;
/// The most the different API models of one namespace may take together.
pub const MAX_NAMESPACE_MODEL_BYTES: usize = 96 * 1024 * 1024;

/// Objects the policies of all namespaces may put into one snapshot. A snapshot with more than
/// [`fastwaf_snapshot::MAX_OBJECTS`] is refused as a whole; the rest is for the installation's
/// own objects and those of a policy that is being built.
const MAX_POLICY_OBJECTS: usize = fastwaf_snapshot::MAX_OBJECTS - 500;

/// About how much memory a list of diagnostics takes.
fn diagnostics_size(list: &[Diagnostic]) -> usize {
    list.iter()
        .map(|d| {
            let text = [&d.source, &d.pointer]
                .into_iter()
                .flatten()
                .map(String::len);
            size_of::<Diagnostic>() + d.message.len() + text.sum::<usize>()
        })
        .sum()
}

/// The canonical bytes of an object of a policy, unless they would not fit a snapshot.
fn object_bytes<T: serde::Serialize>(
    what: &str,
    value: &T,
) -> Result<(Digest, Arc<[u8]>), Diagnostic> {
    let bytes =
        to_canonical_vec(value).map_err(|e| Diagnostic::error(codes::IR_INVALID, e.to_string()))?;
    if bytes.len() > MAX_POLICY_OBJECT_BYTES {
        return Err(Diagnostic::error(
            codes::IR_INVALID,
            format!(
                "{what} takes {} bytes; at most {MAX_POLICY_OBJECT_BYTES} fit",
                bytes.len()
            ),
        ));
    }
    Ok((Digest::sha256(&bytes), bytes.into()))
}

/// Delay before retry number `failures` (1 = first failure).
pub fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(16);
    FIRST_BACKOFF.saturating_mul(1u32 << shift).min(MAX_BACKOFF)
}

/// `interval` plus up to 10 % jitter, derived from `seed` and the clock (so replicas and
/// sources do not refresh in lockstep).
pub fn with_jitter(interval: Duration, seed: &str) -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    let digest = Digest::sha256(format!("{seed}:{nanos}").as_bytes());
    let bytes = digest.to_hex();
    let n = u64::from_str_radix(&bytes[..8], 16).unwrap_or_default();
    let max = interval.as_millis() / 10;
    let extra = if max == 0 {
        0
    } else {
        u64::try_from(u128::from(n) % max).unwrap_or_default()
    };
    interval + Duration::from_millis(extra)
}

type ImportKey = (Digest, String, Option<String>, bool, bool);
/// With the length of the spec as JSON.
type ImportResult = Result<(Arc<Imported>, usize), Vec<Diagnostic>>;
type RulesResult = Result<Arc<Vec<RuleIr>>, Vec<Diagnostic>>;
type CombinedResult = Result<(Digest, Arc<[u8]>), Vec<Diagnostic>>;
type ResponsesResult = Result<Arc<(ResponseModelIr, Vec<Diagnostic>)>, Vec<Diagnostic>>;
type PackResult = Result<Arc<VirtualPatchPack>, Vec<Diagnostic>>;

/// The CVE rule packs installed with FastWAF (labelled rule sets of the controller namespace).
#[derive(Default)]
struct InstalledPacks {
    /// Last good pack per object name.
    by_key: BTreeMap<String, ResolvedPack>,
    /// What applies: one pack per name, ordered by name.
    applied: Vec<ResolvedPack>,
    /// Versions of the objects at the last read.
    version: Option<String>,
    /// Problems of the last read; warnings of every policy that takes the default packs.
    warnings: Vec<Diagnostic>,
}

/// One installed pack document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackDoc {
    /// Where it comes from.
    pub origin: String,
    /// The native pack document.
    pub bytes: bytes::Bytes,
}

fn defaults_unavailable(message: String) -> Diagnostic {
    Diagnostic::warning(codes::POLICY_PACK_DEFAULTS_UNAVAILABLE, message)
        .with_source("policy")
        .with_pointer("/virtualPatchDefaults".to_owned())
}

/// Caches and builders across reconciles.
pub struct Resolver {
    plugins: ControllerPlugins,
    limits: SourceLimits,
    import_limits: ImportLimits,
    builtin: BuiltinRules,
    docs: HashMap<String, CachedDoc>,
    imports: Bounded<ImportKey, ImportResult>,
    /// Documented responses, for `responseInspection.validation`.
    responses: Bounded<ImportKey, ResponsesResult>,
    /// Packed address sets by the digests of their documents.
    address_sets: HashMap<Vec<Digest>, Result<Arc<IpSetIr>, String>>,
    rule_docs: Bounded<Digest, RulesResult>,
    pack_docs: Bounded<Digest, PackResult>,
    combined: Bounded<Vec<Digest>, CombinedResult>,
    compile: Arc<Mutex<CompileCache>>,
    compile_limits: CompileLimits,
    last_good: HashMap<String, ResolvedPolicy>,
    /// The last generation of every policy that resolved with all its documents, by uid: what
    /// is stored for the next start, and after a start what was stored before it.
    stored: BTreeMap<String, StoredPolicy>,
    /// Stored policies whose restore failed (logged once).
    restore_failed: HashSet<String>,
    /// Installed packs stored before a restart, by object name.
    restored_packs: BTreeMap<String, StoredPack>,
    installed: InstalledPacks,
    /// Objects built in the current pass.
    objects: Objects,
    /// API models built in the current pass, by [`api_key`], with their source lists.
    built_api: HashMap<Digest, (Digest, Vec<OpenApiSourceSpec>)>,
    /// §5.5 recovery index: API model digest by [`api_key`], for frozen source lists.
    recovery: HashMap<Digest, Digest>,
    /// API models recovered from data-plane pods, by digest.
    recovered: HashMap<Digest, Arc<[u8]>>,
    /// API models this pass needed from recovery but did not hold, with the policies.
    wanted: BTreeMap<Digest, BTreeSet<PolicyKey>>,
    /// Parsed API models for policy extensions, by digest.
    parsed_api: HashMap<Digest, Arc<ApiModel>>,
    /// Fetch state of remote sources, by [`remote_key`].
    remote: HashMap<String, RemoteState>,
    /// Fetch outcomes since the last [`Resolver::take_fetch_counts`], by (kind, result).
    fetch_counts: BTreeMap<(&'static str, &'static str), u64>,
    /// Remote fetch durations since the last [`Resolver::take_fetch_counts`], by kind.
    fetch_seconds: Vec<(&'static str, f64)>,
    /// Background fetches of remote sources.
    pool: FetchPool,
    /// Document cache keys used in the current pass (the others are dropped at the next one).
    touched: HashSet<String>,
    /// Passes started.
    passes: u64,
    /// Source bytes behind `imports`.
    /// Byte limits of an API model and of those of one namespace.
    model_limits: (usize, usize),
    /// Sizes of the API models built in the current pass, by namespace.
    model_bytes: HashMap<String, HashMap<Digest, usize>>,
    /// The most objects of policies in a snapshot.
    max_objects: usize,
    /// Objects added in the current pass, by the namespace of the policy that needed them first.
    object_counts: HashMap<String, usize>,
    /// Byte limits of the remote document cache: per namespace and overall.
    remote_quota: (u64, u64),
    /// Installation keys of payload capture (policies' `keyId` is checked against them).
    payload_keys: crate::payload::PayloadKeys,
    /// The pods that have a shared store for rate limits.
    distributed: DistributedRateLimits,
    geo: GeoDatabases,
    webhook_secrets: Option<Vec<String>>,
    file_scan: Duration,
    /// Effective policies are for the proxies of FastWAF's own gateway.
    gateway_proxies: bool,
}

/// Key of an API model in the §5.5 recovery index: sha256 over the canonical JSON of the
/// source list (reference namespaces filled in) and the strict flag.
pub fn api_key(sources: &[OpenApiSourceSpec], strict: bool) -> Digest {
    let v = serde_json::json!({"sources": sources, "strict": strict});
    let bytes = fastwaf_ir::canonical::value_to_canonical_vec(&v).unwrap_or_default();
    Digest::sha256(&bytes)
}

/// Inputs shared by every fetch of one reconcile.
#[derive(Clone)]
pub struct FetchEnv {
    /// API client (`None` offline).
    pub client: Option<kube::Client>,
    /// ReferenceGrants.
    pub grants: Arc<ReferenceGrantIndex>,
    /// `FastWafApiSpec` objects (from the watch).
    pub api_specs: Arc<HashMap<NsName, Arc<FastWafApiSpec>>>,
    /// `FastWafRuleSet` objects (from the watch).
    pub rule_sets: Arc<HashMap<NsName, Arc<FastWafRuleSet>>>,
}

fn import_key(doc: &FetchedDocument, src: &OpenApiSourceSpec, strict: bool) -> ImportKey {
    (
        doc.digest,
        src.name.clone(),
        src.base_path.clone(),
        src.match_hosts.unwrap_or(false),
        strict,
    )
}

fn doc_key(spec: &SourceSpec) -> String {
    let s = &spec.source;
    match spec.kind {
        SourceKind::Inline => format!(
            "inline:{}",
            Digest::sha256(s.inline.as_deref().unwrap_or_default().as_bytes())
        ),
        SourceKind::File => format!(
            "file:{}",
            s.file.as_ref().map(|f| f.path.as_str()).unwrap_or_default()
        ),
        k => format!(
            "{}:{}",
            k.as_str(),
            serde_json::to_string(s).unwrap_or_default()
        ),
    }
}

/// Cache key of a remote source: its kind, the reading policy's namespace (credentials, CA
/// and key references are checked per namespace, so a document fetched for one namespace is
/// never served to another) and the whole source entry.
fn remote_key(spec: &SourceSpec, namespace: &str) -> String {
    format!(
        "{}:{namespace}:{}",
        spec.kind.as_str(),
        serde_json::to_string(&spec.source).unwrap_or_default()
    )
}

/// DNS-1123 label (namespace).
fn dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// Reference fields as the API server accepts them: DNS-1123 subdomain name, DNS-1123 label
/// namespace.
fn valid_ref(ns: &str, name: &str) -> bool {
    dns_label(ns) && name.len() <= 253 && name.split('.').all(dns_label)
}

/// Checks that `policy` may read the object `r` of `kind`; returns its namespace and name as
/// messages show them.
fn check_ref(
    kind: &'static str,
    r: &ObjectRef,
    policy: &PolicyKey,
    env: &FetchEnv,
) -> Result<(NsName, String), SourceError> {
    let ns = r.namespace.as_deref().unwrap_or(&policy.namespace);
    if !valid_ref(ns, &r.name) {
        return Err(SourceError::Invalid(format!(
            "{kind} reference: invalid name or namespace"
        )));
    }
    let shown = format!("{kind} {ns}/{}", r.name);
    if !env
        .grants
        .allows_object(&policy.namespace, kind, ns, &r.name)
    {
        return Err(SourceError::NotPermitted(format!(
            "{shown}: no ReferenceGrant in namespace {ns} allows FastWafPolicy objects of namespace {} to read it",
            policy.namespace
        )));
    }
    Ok(((ns.to_owned(), r.name.clone()), shown))
}

/// The API client of a fetch (a client to nowhere when the environment has none).
fn client_for(env: &FetchEnv) -> Result<kube::Client, SourceError> {
    match &env.client {
        Some(c) => Ok(c.clone()),
        None => kube::Client::try_from(kube::Config::new(
            "http://127.0.0.1:1"
                .parse()
                .map_err(|_| SourceError::Fetch("client".into()))?,
        ))
        .map_err(|e| SourceError::Fetch(e.to_string())),
    }
}

/// Checks the `sha256` pin of a source against a document, wherever the document came from.
fn check_pin(spec: &SourceSpec, doc: &FetchedDocument) -> Result<(), SourceError> {
    match &spec.source.sha256 {
        Some(pin) if doc.digest.to_hex() != *pin => Err(SourceError::Invalid(format!(
            "{}: sha256 does not match the pinned digest",
            doc.origin
        ))),
        _ => Ok(()),
    }
}

pub(crate) fn spec_version_label(v: SpecVersion) -> &'static str {
    match v {
        SpecVersion::Swagger20 => "2.0",
        SpecVersion::Oas30 => "3.0",
        SpecVersion::Oas31 => "3.1",
    }
}

/// Fills in the policy namespace on every object reference (so merged settings carry
/// self-contained references).
pub fn normalize(spec: &mut FastWafPolicySpec, ns: &str) {
    let fill = |r: &mut ObjectRef| {
        if r.namespace.is_none() {
            r.namespace = Some(ns.to_owned());
        }
    };
    for s in [&mut spec.defaults, &mut spec.overrides]
        .into_iter()
        .flatten()
    {
        if let Some(o) = &mut s.openapi {
            for src in o.sources.iter_mut().flatten() {
                if let Some(r) = &mut src.api_spec_ref {
                    fill(r);
                }
            }
        }
        if let Some(sig) = &mut s.signatures {
            for r in sig.rule_set_refs.iter_mut().flatten() {
                fill(r);
            }
        }
        for r in s.virtual_patch_refs.iter_mut().flatten() {
            fill(r);
        }
        if let Some(p) = &mut s.protocols {
            for r in [
                p.graphql.as_mut().and_then(|g| g.schema_ref.as_mut()),
                p.grpc.as_mut().and_then(|g| g.descriptor_set_ref.as_mut()),
            ]
            .into_iter()
            .flatten()
            {
                fill(r);
            }
        }
        if let Some(i) = &mut s.ip_reputation {
            for r in i.rule_set_refs.iter_mut().flatten() {
                fill(r);
            }
        }
    }
}

fn standalone_layers(spec: &FastWafPolicySpec) -> Vec<&PolicySettings> {
    spec.defaults.iter().chain(spec.overrides.iter()).collect()
}

impl Resolver {
    /// A resolver over the given plugins and built-in rule set.
    pub fn new(plugins: ControllerPlugins, builtin: BuiltinRules, limits: SourceLimits) -> Self {
        let import_limits = ImportLimits {
            max_document_bytes: usize::try_from(limits.max_document_bytes).unwrap_or(usize::MAX),
            ..ImportLimits::default()
        };
        let remote_quota = (
            NAMESPACE_REMOTE_BYTES.max(limits.max_document_bytes),
            TOTAL_REMOTE_BYTES.max(limits.max_document_bytes.saturating_mul(4)),
        );
        let compile = CompileCache::new(builtin.digest);
        Resolver {
            plugins,
            limits,
            import_limits,
            builtin,
            docs: HashMap::new(),
            imports: Bounded::new(IMPORT_CACHE_BYTES),
            responses: Bounded::new(RULE_CACHE_BYTES),
            address_sets: HashMap::new(),
            rule_docs: Bounded::new(RULE_CACHE_BYTES),
            pack_docs: Bounded::new(RULE_CACHE_BYTES),
            combined: Bounded::new(RULE_CACHE_BYTES),
            compile: Arc::new(Mutex::new(compile)),
            compile_limits: CompileLimits::default(),
            last_good: HashMap::new(),
            stored: BTreeMap::new(),
            restore_failed: HashSet::new(),
            restored_packs: BTreeMap::new(),
            installed: InstalledPacks::default(),
            objects: Objects::new(),
            built_api: HashMap::new(),
            recovery: HashMap::new(),
            recovered: HashMap::new(),
            wanted: BTreeMap::new(),
            parsed_api: HashMap::new(),
            remote: HashMap::new(),
            fetch_counts: BTreeMap::new(),
            fetch_seconds: Vec::new(),
            pool: FetchPool::new(),
            touched: HashSet::new(),
            passes: 0,
            model_limits: (MAX_POLICY_OBJECT_BYTES, MAX_NAMESPACE_MODEL_BYTES),
            model_bytes: HashMap::new(),
            max_objects: MAX_POLICY_OBJECTS,
            object_counts: HashMap::new(),
            remote_quota,
            payload_keys: crate::payload::PayloadKeys::default(),
            distributed: DistributedRateLimits::default(),
            geo: GeoDatabases::default(),
            webhook_secrets: None,
            file_scan: Duration::ZERO,
            gateway_proxies: false,
        }
    }

    /// How long the scanner of the data plane may take (`dataPlane.fileScanSeconds`).
    pub fn set_file_scan(&mut self, seconds: u64) {
        self.file_scan = Duration::from_secs(seconds);
    }

    /// Which Secrets the data plane mounts (`dataPlane.webhookSecrets`).
    pub fn set_webhook_secrets(&mut self, names: Vec<String>) {
        self.webhook_secrets = Some(names);
    }

    /// Which address databases the data plane has (`dataPlane.geo`).
    pub fn set_geo_databases(&mut self, geo: GeoDatabases) {
        self.geo = geo;
    }

    /// Says which pods have the shared store of `rateLimits[].distributed`. Without it the
    /// limits count per pod.
    pub fn set_distributed_rate_limits(&mut self, on: DistributedRateLimits) {
        self.distributed = on;
    }

    /// Lowers the following effective policies for the proxies of FastWAF's own gateway, or
    /// for the shared data plane again.
    pub fn for_gateway_proxies(&mut self, on: bool) {
        self.gateway_proxies = on;
    }

    /// Sets the installation keys of payload capture.
    pub fn set_payload_keys(&mut self, keys: crate::payload::PayloadKeys) {
        self.payload_keys = keys;
    }

    /// Wakes `notify` when a background fetch completes outside a pass, so the controller
    /// reconciles with the new document.
    pub fn set_wake(&mut self, notify: Arc<Notify>) {
        self.pool.wake = Some(notify);
    }

    /// True when the current pass started a background fetch.
    pub fn fetches_started(&self) -> bool {
        self.pool.started
    }

    /// How long the current pass should wait for the fetches it started.
    pub fn fetch_wait(&self) -> Duration {
        if self.passes <= 1 {
            FIRST_PASS_FETCH_WAIT
        } else {
            PASS_FETCH_WAIT
        }
    }

    /// Waits up to `budget` for the fetches the current pass started, then applies every
    /// completed fetch. Fetches still running apply in a later pass.
    pub async fn wait_for_fetches(&mut self, budget: Duration) {
        let deadline = tokio::time::Instant::now() + budget;
        self.pool.waiting.store(true, Ordering::SeqCst);
        while self.pool.pass.load(Ordering::SeqCst) > 0 {
            if tokio::time::timeout_at(deadline, self.pool.done_notify.notified())
                .await
                .is_err()
            {
                break;
            }
        }
        self.pool.waiting.store(false, Ordering::SeqCst);
        self.drain_fetches();
    }

    /// Bytes of cached remote documents: for namespace `ns` and overall, without `skip`.
    fn remote_bytes(&self, ns: &str, skip: &str) -> (u64, u64) {
        let mut in_ns = 0u64;
        let mut total = 0u64;
        for (k, st) in &self.remote {
            if k == skip {
                continue;
            }
            let n = self.docs.get(k).map_or(0, |c| c.doc.bytes.len() as u64);
            total += n;
            if st.namespace == ns {
                in_ns += n;
            }
        }
        (in_ns, total)
    }

    /// Refuses a document that would take the namespace's or the controller's remote document
    /// cache over its limit.
    fn check_quota(&self, key: &str, ns: &str, doc: &FetchedDocument) -> Result<(), SourceError> {
        let (ns_max, total_max) = self.remote_quota;
        let (in_ns, total) = self.remote_bytes(ns, key);
        let n = doc.bytes.len() as u64;
        if in_ns + n > ns_max {
            return Err(SourceError::Invalid(format!(
                "the remote documents of namespace {ns} would exceed {ns_max} bytes"
            )));
        }
        if total + n > total_max {
            return Err(SourceError::Fetch(
                "the controller's remote document cache is full".into(),
            ));
        }
        Ok(())
    }

    /// Applies the background fetches that completed.
    fn drain_fetches(&mut self) {
        let done = std::mem::take(&mut *self.pool.done.lock().unwrap_or_else(|e| e.into_inner()));
        for c in done {
            self.apply_fetch(c);
        }
    }

    fn apply_fetch(&mut self, c: Completed) {
        let Some(st) = self.remote.get(&c.key) else {
            return;
        };
        let (failures, ns) = (st.failures, st.namespace.clone());
        self.fetch_seconds.push((c.kind.as_str(), c.seconds));
        let now = Instant::now();
        let key = c.key;
        let cached = self.docs.get(&key).map(|d| d.doc.clone());
        let result = c
            .result
            .and_then(|doc| self.check_quota(&key, &ns, &doc).map(|()| doc));
        match result {
            Ok(doc) => {
                let unchanged = cached
                    .as_ref()
                    .is_some_and(|x| x.digest == doc.digest && x.version == doc.version);
                self.count_fetch(c.kind, if unchanged { "unchanged" } else { "ok" });
                let wait = with_jitter(c.refresh, &key);
                self.remote.insert(
                    key.clone(),
                    RemoteState {
                        next_attempt: now + wait,
                        next_at: crate::now()
                            + chrono::Duration::from_std(wait).unwrap_or_default(),
                        failures: 0,
                        last_error: None,
                        namespace: ns,
                        in_flight: false,
                    },
                );
                self.docs.insert(
                    key,
                    CachedDoc {
                        doc,
                        at: now,
                        refresh: Some(c.refresh),
                    },
                );
            }
            Err(e) => {
                self.count_fetch(c.kind, "error");
                let failures = failures.saturating_add(1);
                let wait = with_jitter(backoff(failures).min(c.refresh), &key);
                let keep = !matches!(e, SourceError::NotPermitted(_));
                if !keep {
                    self.docs.remove(&key);
                }
                tracing::warn!(
                    policy = %format!("{}/{}", c.policy.namespace, c.policy.name),
                    source = %c.source_name,
                    kind = c.kind.as_str(),
                    failures,
                    retry_in_s = wait.as_secs(),
                    error = %e,
                    serving_last_good = keep && cached.is_some(),
                    "remote spec source fetch failed"
                );
                self.remote.insert(
                    key,
                    RemoteState {
                        next_attempt: now + wait,
                        next_at: crate::now()
                            + chrono::Duration::from_std(wait).unwrap_or_default(),
                        failures,
                        last_error: Some(e),
                        namespace: ns,
                        in_flight: false,
                    },
                );
            }
        }
    }

    /// Starts a background fetch of `spec` for `policy`.
    fn spawn_fetch(
        &mut self,
        source: Arc<dyn crate::plugin::PolicySource>,
        spec: &SourceSpec,
        policy: &PolicyKey,
        ctx: SourceCtx,
        key: String,
    ) {
        let refresh = source
            .refresh_interval(spec)
            .unwrap_or(Duration::from_secs(300))
            .clamp(Duration::from_secs(1), MAX_REFRESH);
        let ns = policy.namespace.clone();
        let st = self
            .remote
            .entry(key.clone())
            .or_insert_with(|| RemoteState {
                next_attempt: Instant::now(),
                next_at: crate::now(),
                failures: 0,
                last_error: None,
                namespace: ns.clone(),
                in_flight: false,
            });
        st.in_flight = true;
        let ns_slots = Arc::clone(
            self.pool
                .namespaces
                .entry(ns)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_REMOTE_FETCHES_PER_NAMESPACE))),
        );
        let global = Arc::clone(&self.pool.global);
        let done = Arc::clone(&self.pool.done);
        let pass = Arc::clone(&self.pool.pass);
        let waiting = Arc::clone(&self.pool.waiting);
        let done_notify = Arc::clone(&self.pool.done_notify);
        let wake = self.pool.wake.clone();
        pass.fetch_add(1, Ordering::SeqCst);
        self.pool.started = true;
        let spec = spec.clone();
        let policy = policy.clone();
        tokio::spawn(async move {
            let ns_permit = ns_slots.acquire_owned().await;
            let global_permit = global.acquire_owned().await;
            let started = Instant::now();
            let result = source
                .fetch(&spec, &ctx)
                .await
                .and_then(|doc| check_pin(&spec, &doc).map(|()| doc));
            let seconds = started.elapsed().as_secs_f64();
            drop(global_permit);
            drop(ns_permit);
            done.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Completed {
                    key,
                    kind: spec.kind,
                    policy,
                    source_name: spec.source.name.clone(),
                    refresh,
                    result,
                    seconds,
                });
            pass.fetch_sub(1, Ordering::SeqCst);
            done_notify.notify_one();
            if !waiting.load(Ordering::SeqCst)
                && let Some(w) = wake
            {
                w.notify_one();
            }
        });
    }

    /// Sets the §5.5 recovery index (API model digest by [`api_key`]) for this pass.
    pub fn set_recovery(&mut self, index: HashMap<Digest, Digest>) {
        self.recovered.retain(|d, _| index.values().any(|v| v == d));
        self.recovery = index;
    }

    /// Adds API models recovered from data-plane pods (verified by digest here).
    pub fn add_recovered(&mut self, objects: HashMap<Digest, Arc<[u8]>>) {
        for (d, bytes) in objects {
            if Digest::sha256(&bytes) == d {
                self.recovered.insert(d, bytes);
            }
        }
    }

    /// API models needed from recovery in this pass, with the policies that need them.
    pub fn wanted(&self) -> &BTreeMap<Digest, BTreeSet<PolicyKey>> {
        &self.wanted
    }

    /// API models built in this pass whose source list equals one of `lists`, by
    /// [`api_key`] (what a policy's stored subset records for §5.5 recovery).
    pub fn api_models_for(&self, lists: &[Vec<OpenApiSourceSpec>]) -> BTreeMap<Digest, Digest> {
        self.built_api
            .iter()
            .filter(|(_, (_, l))| lists.contains(l))
            .map(|(k, (d, _))| (*k, *d))
            .collect()
    }

    /// The built-in rule set.
    pub fn builtin(&self) -> &BuiltinRules {
        &self.builtin
    }

    /// Starts a pass: clears the per-pass object map and drops last-good entries of deleted
    /// policies.
    pub fn begin(&mut self, live_uids: &HashSet<String>) {
        self.objects.clear();
        self.built_api.clear();
        self.model_bytes.clear();
        self.object_counts.clear();
        self.wanted.clear();
        self.last_good.retain(|uid, _| live_uids.contains(uid));
        self.stored.retain(|uid, _| live_uids.contains(uid));
        self.drain_fetches();
        if self.passes > 0 {
            let touched = std::mem::take(&mut self.touched);
            self.remote.retain(|k, _| touched.contains(k));
            self.docs.retain(|k, _| touched.contains(k));
        }
        self.touched.clear();
        self.passes += 1;
        self.compile
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .expire();
        self.pool.pass = Arc::default();
        self.pool.started = false;
        let remote = &self.remote;
        self.pool.namespaces.retain(|ns, slots| {
            slots.available_permits() < MAX_REMOTE_FETCHES_PER_NAMESPACE
                || remote.values().any(|s| &s.namespace == ns)
        });
        self.objects.insert(
            self.builtin.digest,
            (ObjectKind::Ruleset, Arc::clone(&self.builtin.bytes)),
        );
    }

    /// Objects built in this pass (see [`Resolver::take_objects`]).
    pub fn objects(&self) -> &Objects {
        &self.objects
    }

    /// Takes the objects built in this pass.
    pub fn take_objects(&mut self) -> Objects {
        std::mem::take(&mut self.objects)
    }

    async fn fetch(
        &mut self,
        spec: &SourceSpec,
        policy: &PolicyKey,
        env: &FetchEnv,
    ) -> Result<FetchedDocument, SourceError> {
        if let Some(r) = spec.source.api_spec_ref.as_ref() {
            let doc = self.fetch_api_spec(r, ApiSpecType::Openapi, policy, env)?;
            check_pin(spec, &doc)?;
            return Ok(doc);
        }
        if let Some(source) = self.plugins.source(spec.kind).cloned() {
            source.permits(spec, policy)?;
            if source.keeps_last_good() {
                return self.fetch_remote(source, spec, policy, env).await;
            }
        }
        let key = doc_key(spec);
        self.touched.insert(key.clone());
        if let Some(c) = self.docs.get(&key) {
            let fresh = match spec.kind {
                SourceKind::Inline => true,
                _ => c.refresh.is_some_and(|r| c.at.elapsed() < r),
            };
            if fresh {
                let doc = c.doc.clone();
                check_pin(spec, &doc)?;
                return Ok(doc);
            }
        }
        let source = self
            .plugins
            .source(spec.kind)
            .cloned()
            .ok_or(SourceError::Unsupported(spec.kind.as_str()))?;
        let client = client_for(env)?;
        let ctx = SourceCtx {
            policy: policy.clone(),
            client,
            limits: self.limits.clone(),
            previous: None,
        };
        let doc = source.fetch(spec, &ctx).await?;
        self.docs.insert(
            key,
            CachedDoc {
                doc: doc.clone(),
                at: Instant::now(),
                refresh: source.refresh_interval(spec),
            },
        );
        check_pin(spec, &doc)?;
        Ok(doc)
    }

    /// The document of the `FastWafApiSpec` `r` names for `policy`, which must be of type
    /// `wanted`.
    fn fetch_api_spec(
        &mut self,
        r: &ObjectRef,
        wanted: ApiSpecType,
        policy: &PolicyKey,
        env: &FetchEnv,
    ) -> Result<FetchedDocument, SourceError> {
        let (key, shown) = check_ref(apispec::KIND, r, policy, env)?;
        let o = env
            .api_specs
            .get(&key)
            .cloned()
            .ok_or_else(|| SourceError::NotFound(shown.clone()))?;
        if o.spec.r#type != wanted {
            return Err(SourceError::Invalid(format!(
                "{shown} has type {}, not {}",
                o.spec.r#type.as_str(),
                wanted.as_str()
            )));
        }
        let max = self.limits.max_document_bytes;
        self.object_doc(format!("spec:{}/{}", key.0, key.1), &o.metadata, || {
            apispec::document(&o, max)
        })
    }

    /// The document made from a watched object, cached while its uid and generation stay.
    fn object_doc(
        &mut self,
        key: String,
        meta: &kube::api::ObjectMeta,
        make: impl FnOnce() -> Result<FetchedDocument, SourceError>,
    ) -> Result<FetchedDocument, SourceError> {
        self.touched.insert(key.clone());
        let version = apispec::version_of(meta);
        if let Some(c) = self.docs.get(&key)
            && c.doc.version.as_deref() == Some(version.as_str())
        {
            return Ok(c.doc.clone());
        }
        let doc = make()?;
        self.docs.insert(
            key,
            CachedDoc {
                doc: doc.clone(),
                at: Instant::now(),
                refresh: None,
            },
        );
        Ok(doc)
    }

    /// The rule set `r` names for `policy`, which must be of one of the types `wanted`.
    fn fetch_rule_set(
        &mut self,
        r: &ObjectRef,
        wanted: &[RuleSetType],
        policy: &PolicyKey,
        env: &FetchEnv,
    ) -> Result<(FetchedDocument, PatchActionSpec), SourceError> {
        let (key, shown) = check_ref(ruleset::KIND, r, policy, env)?;
        let o = env
            .rule_sets
            .get(&key)
            .cloned()
            .ok_or_else(|| SourceError::NotFound(shown.clone()))?;
        if !wanted.contains(&o.spec.r#type) {
            let names: Vec<&str> = wanted.iter().map(|t| t.as_str()).collect();
            return Err(SourceError::Invalid(format!(
                "{shown} has type {}, not {}",
                o.spec.r#type.as_str(),
                names.join(" or ")
            )));
        }
        let doc = self.object_doc(format!("rules:{}/{}", key.0, key.1), &o.metadata, || {
            o.document()
        })?;
        Ok((doc, o.spec.action))
    }

    fn count_fetch(&mut self, kind: SourceKind, result: &'static str) {
        *self
            .fetch_counts
            .entry((kind.as_str(), result))
            .or_default() += 1;
    }

    /// Fetch outcomes by `(kind, result)` and remote fetch durations by kind since the last
    /// call (`result`: `ok`, `unchanged`, `error`).
    pub fn take_fetch_counts(&mut self) -> FetchCounts {
        (
            std::mem::take(&mut self.fetch_counts).into_iter().collect(),
            std::mem::take(&mut self.fetch_seconds),
        )
    }

    /// When the next remote source fetch is due (`None` without remote sources). Running
    /// fetches are left out: their completion wakes the controller.
    pub fn next_remote_due(&self) -> Option<Instant> {
        self.remote
            .values()
            .filter(|s| !s.in_flight)
            .map(|s| s.next_attempt)
            .min()
    }

    /// The fetch state of a remote source as read by a policy in `namespace`.
    pub fn source_status(&self, spec: &SourceSpec, namespace: &str) -> Option<RemoteStatus> {
        let st = self.remote.get(&remote_key(spec, namespace))?;
        Some(RemoteStatus {
            next_at: Some(st.next_at),
            last_error: st.last_error.as_ref().map(ToString::to_string),
        })
    }

    /// Serves a source that keeps its last good document. Fetches run in the background
    /// ([`FetchPool`]) at most once per refresh interval (with jitter), with backoff after
    /// failures; the pass serves the last good document (never after `NotPermitted`) after
    /// [`crate::plugin::PolicySource::authorize`] confirms the policy may still read it.
    async fn fetch_remote(
        &mut self,
        source: Arc<dyn crate::plugin::PolicySource>,
        spec: &SourceSpec,
        policy: &PolicyKey,
        env: &FetchEnv,
    ) -> Result<FetchedDocument, SourceError> {
        self.drain_fetches();
        let key = remote_key(spec, &policy.namespace);
        self.touched.insert(key.clone());
        if !self.remote.contains_key(&key)
            && self
                .remote
                .values()
                .filter(|s| s.namespace == policy.namespace)
                .count()
                >= MAX_REMOTE_SOURCES_PER_NAMESPACE
        {
            return Err(SourceError::Invalid(format!(
                "the policies of namespace {} use more than {MAX_REMOTE_SOURCES_PER_NAMESPACE} remote sources",
                policy.namespace
            )));
        }
        let cached = self.docs.get(&key).map(|c| c.doc.clone());
        let ctx = SourceCtx {
            policy: policy.clone(),
            client: client_for(env)?,
            limits: self.limits.clone(),
            previous: cached.clone(),
        };
        let now = Instant::now();
        let due = self
            .remote
            .get(&key)
            .is_none_or(|st| !st.in_flight && now >= st.next_attempt);
        if due {
            self.spawn_fetch(Arc::clone(&source), spec, policy, ctx.clone(), key.clone());
        }
        let last_error = self.remote.get(&key).and_then(|s| s.last_error.clone());
        let Some(doc) = cached else {
            return Err(
                last_error.unwrap_or_else(|| SourceError::Fetch("first fetch in progress".into()))
            );
        };
        match source.authorize(spec, &ctx).await {
            Ok(()) => Ok(doc),
            Err(e @ SourceError::NotPermitted(_)) => {
                self.docs.remove(&key);
                if let Some(st) = self.remote.get_mut(&key) {
                    st.last_error = Some(e.clone());
                }
                Err(e)
            }
            Err(e) => {
                tracing::warn!(
                    policy = %format!("{}/{}", policy.namespace, policy.name),
                    source = %spec.source.name,
                    error = %e,
                    "remote source access re-check failed; serving the last good document"
                );
                Ok(doc)
            }
        }
    }

    fn import_options(&self, src: &OpenApiSourceSpec, strict: bool) -> ImportOptions {
        let mut opts = ImportOptions::new(src.name.clone());
        opts.limits = self.import_limits.clone();
        opts.strict = strict;
        opts.base_path = src.base_path.clone();
        opts.match_hosts = src.match_hosts.unwrap_or(false);
        opts
    }

    /// The documented responses of a document that [`Self::import_doc`] accepted.
    fn import_response_model(
        &mut self,
        namespace: &str,
        doc: &FetchedDocument,
        src: &OpenApiSourceSpec,
        strict: bool,
    ) -> ResponsesResult {
        let key = import_key(doc, src, strict);
        if let Some(r) = self.responses.get(&key) {
            return r;
        }
        let r = import_responses(&doc.bytes, &self.import_options(src, strict))
            .map(Arc::new)
            .map_err(|e| e.diagnostics);
        let size = r.as_ref().map_or_else(
            |d| diagnostics_size(d),
            |r| PARSED_FACTOR * json_size(&r.0) + diagnostics_size(&r.1),
        );
        self.responses.insert(namespace, key, r.clone(), size);
        r
    }

    fn import_doc(
        &mut self,
        namespace: &str,
        doc: &FetchedDocument,
        src: &OpenApiSourceSpec,
        strict: bool,
    ) -> ImportResult {
        let key = import_key(doc, src, strict);
        if let Some(r) = self.imports.get(&key) {
            return r;
        }
        let opts = self.import_options(src, strict);
        let r = import(&doc.bytes, &opts)
            .map(|i| {
                let size = json_size(&i.spec);
                (Arc::new(i), size)
            })
            .map_err(|e| e.diagnostics);
        let size = r.as_ref().map_or_else(
            |d| diagnostics_size(d),
            |(i, size)| size.saturating_mul(PARSED_FACTOR) + diagnostics_size(&i.diagnostics),
        );
        self.imports.insert(namespace, key, r.clone(), size);
        r
    }

    fn load_rules(
        &mut self,
        namespace: &str,
        doc: &FetchedDocument,
    ) -> Result<Arc<Vec<RuleIr>>, Vec<Diagnostic>> {
        if let Some(r) = self.rule_docs.get(&doc.digest) {
            return r;
        }
        let r = match load_rule_set_yaml(&doc.bytes, &LoadLimits::default()) {
            Ok(l) => {
                let errors: Vec<Diagnostic> = l
                    .diagnostics
                    .into_iter()
                    .filter(Diagnostic::is_error)
                    .collect();
                if errors.is_empty() {
                    Ok(Arc::new(l.rule_set.rules))
                } else {
                    Err(errors)
                }
            }
            Err(e) => Err(e.diagnostics),
        };
        let size = PARSED_FACTOR * doc.bytes.len()
            + r.as_ref().map_or_else(|d| diagnostics_size(d), |_| 0);
        self.rule_docs
            .insert(namespace, doc.digest, r.clone(), size);
        r
    }

    fn load_pack(&mut self, namespace: &str, digest: Digest, bytes: &[u8]) -> PackResult {
        if let Some(r) = self.pack_docs.get(&digest) {
            return r;
        }
        let r = match load_virtual_patch_pack_yaml(bytes, &LoadLimits::default()) {
            Ok(l) => {
                let errors: Vec<Diagnostic> = l
                    .diagnostics
                    .into_iter()
                    .filter(Diagnostic::is_error)
                    .collect();
                if errors.is_empty() {
                    Ok(Arc::new(l.pack))
                } else {
                    Err(errors)
                }
            }
            Err(e) => Err(e.diagnostics),
        };
        let size =
            PARSED_FACTOR * bytes.len() + r.as_ref().map_or_else(|d| diagnostics_size(d), |_| 0);
        self.pack_docs.insert(namespace, digest, r.clone(), size);
        r
    }

    /// The CVE rule packs installed with FastWAF that apply now (empty when
    /// `cvePacks.default` is `off`).
    pub fn installed_packs(&self) -> &[ResolvedPack] {
        &self.installed.applied
    }

    /// Problems of the last read of the installed packs.
    pub fn installed_pack_warnings(&self) -> &[Diagnostic] {
        &self.installed.warnings
    }

    /// Takes the default packs from the watched rule sets: those of `namespace` labelled
    /// [`ruleset::LABEL_DEFAULT_PACK`]. Call after [`Resolver::begin`] (packs are
    /// compile-checked against the built-in rules).
    pub async fn refresh_installed_packs(
        &mut self,
        settings: &CvePackSettings,
        namespace: &str,
        env: &FetchEnv,
    ) {
        if settings.default == OnOff::Off {
            self.installed = InstalledPacks::default();
            return;
        }
        let found: BTreeMap<&str, &Arc<FastWafRuleSet>> = env
            .rule_sets
            .iter()
            .filter(|((ns, _), o)| ns == namespace && o.is_default_pack())
            .map(|((_, name), o)| (name.as_str(), o))
            .collect();
        let version = found
            .iter()
            .map(|(name, o)| format!("{name}@{}", apispec::version_of(&o.metadata)))
            .collect::<Vec<_>>()
            .join(",");
        if self.installed.version.as_ref() == Some(&version) {
            return;
        }
        let mut docs = BTreeMap::new();
        for (name, o) in found {
            match o.document() {
                Ok(d) => {
                    docs.insert(
                        name.to_owned(),
                        PackDoc {
                            origin: d.origin,
                            bytes: d.bytes,
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(rule_set = %name, error = %e, "installed CVE rule pack not readable")
                }
            }
        }
        self.set_installed_docs(docs, Some(version)).await;
    }

    /// Replaces the installed pack documents, by object name. A document that does not load,
    /// does not compile or holds a pack name another one already holds keeps its last good
    /// pack, with a warning; removed objects leave.
    pub async fn set_installed_docs(
        &mut self,
        docs: BTreeMap<String, PackDoc>,
        version: Option<String>,
    ) {
        let mut warnings = Vec::new();
        if docs.is_empty() {
            warnings.push(defaults_unavailable(
                "no installed CVE rule pack found; no default pack applies".to_owned(),
            ));
        }
        let mut by_key = BTreeMap::new();
        for (key, PackDoc { origin, bytes }) in docs {
            match self.load_installed(origin.clone(), &bytes).await {
                Ok(rp) => {
                    by_key.insert(key, rp);
                }
                Err(why) => {
                    let mut kept = self.installed.by_key.get(&key).cloned();
                    if kept.is_none()
                        && let Some(p) = self.restored_packs.get(&key).cloned()
                    {
                        kept = self.load_installed(p.origin, &p.bytes).await.ok();
                    }
                    let head = match &kept {
                        Some(k) => format!(
                            "last good pack {} {} keeps applying",
                            k.pack.name, k.pack.version
                        ),
                        None => "no pack applies from it".to_owned(),
                    };
                    tracing::warn!(document = %origin, problem = %why, "installed CVE rule pack rejected");
                    warnings.push(defaults_unavailable(format!(
                        "installed CVE rule pack {origin} rejected, {head}: {why}"
                    )));
                    if let Some(k) = kept {
                        by_key.insert(key, k);
                    }
                }
            }
        }
        let mut applied: BTreeMap<String, ResolvedPack> = BTreeMap::new();
        for rp in by_key.values() {
            if let Some(first) = applied.get(&rp.pack.name) {
                warnings.push(defaults_unavailable(format!(
                    "installed CVE rule packs: {} and {} both hold pack {}; {} applies",
                    first.origin, rp.origin, rp.pack.name, first.origin
                )));
                continue;
            }
            applied.insert(rp.pack.name.clone(), rp.clone());
        }
        self.installed = InstalledPacks {
            by_key,
            applied: applied.into_values().collect(),
            version,
            warnings,
        };
    }

    async fn load_installed(
        &mut self,
        origin: String,
        bytes: &bytes::Bytes,
    ) -> Result<ResolvedPack, String> {
        let digest = Digest::sha256(bytes);
        let pack = self
            .load_pack(INSTALLATION, digest, bytes)
            .map_err(|d| summarize("invalid", &d))?;
        self.check_pack(INSTALLATION, &pack).await?;
        Ok(ResolvedPack {
            digest,
            origin,
            bytes: bytes.clone(),
            pack,
        })
    }

    /// Loads and compile-checks the rules of one object on their own (`status` of a
    /// `FastWafRuleSet`). Nothing that was compiled for it stays in memory.
    pub async fn check_rule_set(
        &mut self,
        o: &FastWafRuleSet,
    ) -> Result<CheckedRules, (&'static str, String)> {
        let doc = o.document().map_err(|e| ("Invalid", e.to_string()))?;
        let namespace = o.metadata.namespace.clone().unwrap_or_default();
        let invalid = |d: Vec<Diagnostic>| ("Invalid", summarize("invalid", &d));
        let checked = |count| CheckedRules {
            digest: doc.digest,
            count,
            backtracking: Vec::new(),
        };
        match o.spec.r#type {
            RuleSetType::IpReputation => {
                let lists = crate::reputation::lists(&o.native()).map_err(|m| ("Invalid", m))?;
                Ok(checked(crate::reputation::pack(&lists).1))
            }
            RuleSetType::VirtualPatches => {
                let pack = self
                    .load_pack(&namespace, doc.digest, &doc.bytes)
                    .map_err(invalid)?;
                let r = self.check_pack(&namespace, &pack).await;
                r.map_err(|m| ("Invalid", m))?;
                Ok(checked(pack.rules.len()))
            }
            RuleSetType::Signatures => {
                let rules = self.load_rules(&namespace, &doc).map_err(invalid)?;
                self.combine(&[(doc.digest, Arc::clone(&rules))])
                    .map_err(invalid)?;
                self.check_signatures(&rules)
                    .await
                    .map_err(|m| ("Invalid", m))?;
                let slow = rules
                    .iter()
                    .filter(|r| r.engine == RegexEngine::Backtrack)
                    .map(|r| r.id.clone());
                Ok(CheckedRules {
                    backtracking: slow.collect(),
                    ..checked(rules.len())
                })
            }
        }
    }

    /// Compiles rules without the built-in ones, which every policy adds to them, and drops the
    /// result.
    async fn check_signatures(&self, rules: &[RuleIr]) -> Result<(), String> {
        let set = RuleSet {
            name: "user".to_owned(),
            version: String::new(),
            rules: rules.to_vec(),
        };
        let (digest, bytes) = object_bytes("the rule set", &set).map_err(|d| d.to_string())?;
        drop(set);
        let ir = crate::lower::baseline_policy(digest);
        let objects = Objects::from([(digest, (ObjectKind::Ruleset, bytes))]);
        let state = Arc::clone(&self.compile);
        let builtin = self.objects_of(std::iter::empty());
        let limits = self.compile_limits.clone();
        let registry = self.plugins.inspection.clone();
        let run = move || {
            let compiled = compile_once(&ir, &objects, &registry, &limits);
            let memory = compiled.as_ref().map_or(0, rule_set_memory);
            check_result(compiled)?;
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            Ok((memory, st.builtin_memory(&builtin, &registry, &limits)))
        };
        let (memory, builtin) = tokio::task::spawn_blocking(run)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|d: Vec<Diagnostic>| summarize("does not compile", &d))?;
        let limit = self.compile_limits.rule_set_size_limit;
        if memory.saturating_add(builtin) > limit {
            return Err(format!(
                "does not compile: the rules take {memory} bytes compiled; with the {builtin} bytes of the built-in rules that is more than {limit}"
            ));
        }
        Ok(())
    }

    /// Reads the document of one object on its own (`status` of a `FastWafApiSpec`).
    pub fn check_api_spec(
        &mut self,
        o: &FastWafApiSpec,
    ) -> Result<(Digest, Checked), (&'static str, String)> {
        let max = self.limits.max_document_bytes;
        let doc = apispec::document(o, max).map_err(|e| ("Invalid", e.to_string()))?;
        let kind = o.spec.r#type;
        let read = match kind {
            ApiSpecType::Openapi => None,
            ApiSpecType::ProtobufDescriptorSet => {
                Some(apispec::descriptor_set(&doc, max).map(|b| b.len()))
            }
            ApiSpecType::GraphqlSchema => Some(apispec::graphql_schema(&doc, max).map(|t| t.len())),
        };
        if let Some(r) = read {
            let n = r.map_err(|m| ("Invalid", format!("{}: {m}", doc.origin)))?;
            return Ok((doc.digest, Checked::Other(kind, n)));
        }
        let src = OpenApiSourceSpec {
            name: "spec".to_owned(),
            ..OpenApiSourceSpec::default()
        };
        let imported = self
            .import_doc(
                o.metadata.namespace.as_deref().unwrap_or_default(),
                &doc,
                &src,
                false,
            )
            .map_err(|d| ("Invalid", summarize("the document does not parse", &d)))?
            .0;
        Ok((doc.digest, Checked::Openapi(imported)))
    }

    /// Compile-checks a pack on its own (so a pack that loads but does not compile never
    /// reaches an effective policy).
    async fn check_pack(&mut self, namespace: &str, pack: &VirtualPatchPack) -> Result<(), String> {
        let mut ir = crate::lower::baseline_policy(self.builtin.digest);
        ir.virtual_patches = pack.rules.iter().map(|r| r.virtual_patch(pack)).collect();
        self.check_ir(namespace, ir).await
    }

    async fn check_ir(&mut self, namespace: &str, ir: PolicyIr) -> Result<(), String> {
        if let Some(d) = ir.validate().into_iter().find(Diagnostic::is_error) {
            return Err(d.to_string());
        }
        let bytes = to_canonical_vec(&ir).map_err(|e| e.to_string())?;
        let digest = Digest::sha256(&bytes);
        match self
            .compile_checks(namespace, vec![(digest, ir)])
            .await
            .remove(&digest)
        {
            Some(Err(d)) => Err(summarize("does not compile", &d)),
            _ => Ok(()),
        }
    }

    /// Loads the CVE rule packs of `settings.virtualPatchRefs`, held documents first.
    fn resolve_packs(
        &mut self,
        settings: &PolicySettings,
        owner: RefOwner<'_>,
        env: &FetchEnv,
        out: &mut Refs,
    ) -> Result<(), Resolution> {
        for r in settings.virtual_patch_refs.iter().flatten() {
            let of = HeldRef::Pack(r.clone());
            let doc = match owner.held(|h| *h == of) {
                Some(h) => h.doc.clone(),
                None => {
                    let policy = owner.key_for(ruleset::KIND, r, &env.grants);
                    self.fetch_rule_set(r, &[RuleSetType::VirtualPatches], &policy, env)
                        .map_err(|e| Resolution::RefsFailed {
                            reason: e.reason(),
                            message: format!("virtualPatchRef {}: {e}", r.name),
                        })?
                        .0
                }
            };
            let pack = self
                .load_pack(owner.namespace(), doc.digest, &doc.bytes)
                .map_err(|d| Resolution::RefsFailed {
                    reason: "SpecInvalid",
                    message: summarize(&format!("virtualPatchRef {}: {}", r.name, doc.origin), &d),
                })?;
            out.packs.push(ResolvedPack {
                digest: doc.digest,
                origin: doc.origin.clone(),
                bytes: doc.bytes.clone(),
                pack,
            });
            out.held.push(HeldDoc { of, doc });
        }
        Ok(())
    }

    /// The `RULESET` for a list of user rule documents (empty = the built-in set).
    fn rule_set_for(
        &mut self,
        namespace: &str,
        user: &[(Digest, Arc<Vec<RuleIr>>)],
    ) -> Result<Digest, Vec<Diagnostic>> {
        if user.is_empty() {
            return Ok(self.builtin.digest);
        }
        let key: Vec<Digest> = user.iter().map(|(d, _)| *d).collect();
        let r = match self.combined.get(&key) {
            Some(r) => r,
            None => {
                let r = self.combine(user);
                let size = r
                    .as_ref()
                    .map_or_else(|d| diagnostics_size(d), |(_, b)| b.len());
                self.combined.insert(namespace, key, r.clone(), size);
                r
            }
        };
        let (digest, bytes) = r?;
        self.objects.insert(digest, (ObjectKind::Ruleset, bytes));
        Ok(digest)
    }

    /// The built-in rule set with the rules of user documents.
    fn combine(&self, user: &[(Digest, Arc<Vec<RuleIr>>)]) -> CombinedResult {
        let mut rules = self.builtin.rule_set.rules.clone();
        for (_, u) in user {
            rules.extend(u.iter().cloned());
        }
        let documents: Vec<String> = user
            .iter()
            .map(|(d, _)| d.to_hex()[..12].to_owned())
            .collect();
        let set = RuleSet {
            name: "crs+user".to_owned(),
            version: format!("{}+{}", self.builtin.rule_set.version, documents.join(".")),
            rules,
        };
        let errors: Vec<Diagnostic> = set
            .validate()
            .into_iter()
            .filter(Diagnostic::is_error)
            .collect();
        if !errors.is_empty() {
            return Err(errors);
        }
        object_bytes("the rule set", &set).map_err(|e| vec![e])
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_refs(
        &mut self,
        settings: &PolicySettings,
        policy: &PolicyKey,
        owner: RefOwner<'_>,
        env: &FetchEnv,
        strict: bool,
        openapi_status: Option<&mut Vec<OpenApiStatus>>,
        warnings: &mut Vec<Diagnostic>,
    ) -> Result<Refs, Resolution> {
        let mut held = Vec::new();
        let mut specs: Vec<ApiSpec> = Vec::new();
        let mut statuses = Vec::new();
        let mut docs = inspection::Documents::default();
        let list: Vec<OpenApiSourceSpec> = settings
            .openapi
            .as_ref()
            .and_then(|o| o.sources.clone())
            .unwrap_or_default();
        let key = api_key(&list, strict);
        let mut fetch_failed: Option<Resolution> = None;
        let mut model_size = 0_usize;
        for src in &list {
            // The API server refuses such an entry, but does not check stored objects again when
            // the CRD changes: a field it no longer knows is just gone.
            let Some(spec) = SourceSpec::from_openapi(src) else {
                fetch_failed = Some(Resolution::RefsFailed {
                    reason: "SpecInvalid",
                    message: format!(
                        "openapi source {}: exactly one of apiSpecRef, inline, file, url, git, oci is required",
                        src.name
                    ),
                });
                break;
            };
            let reader = match &spec.source.api_spec_ref {
                Some(r) => owner.key_for(apispec::KIND, r, &env.grants),
                None => policy.clone(),
            };
            let found = match owner.held(|h| matches!(h, HeldRef::OpenApi(s) if **s == *src)) {
                Some(h) => Ok(h.doc.clone()),
                None => self.fetch(&spec, &reader, env).await,
            };
            let doc = match found {
                Ok(d) => {
                    held.push(HeldDoc {
                        of: HeldRef::OpenApi(Box::new(src.clone())),
                        doc: d.clone(),
                    });
                    d
                }
                Err(e) => {
                    fetch_failed = Some(Resolution::RefsFailed {
                        reason: e.reason(),
                        message: format!("openapi source {}: {e}", src.name),
                    });
                    break;
                }
            };
            let (imported, size) = self
                .import_doc(&policy.namespace, &doc, src, strict)
                .map_err(|d| Resolution::RefsFailed {
                    reason: "SpecInvalid",
                    message: summarize(&format!("openapi source {}", src.name), &d),
                })?;
            // Before the copy of the spec, which is what takes the memory.
            model_size = model_size.saturating_add(size);
            let (max, _) = self.model_limits;
            if model_size > max {
                return Err(Resolution::RefsFailed {
                    reason: "SpecInvalid",
                    message: format!(
                        "openapi source {}: the API model of the policy, all sources together, takes more than {max} bytes",
                        src.name
                    ),
                });
            }
            warnings.extend(
                imported
                    .diagnostics
                    .iter()
                    .filter(|d| !d.is_error())
                    .cloned(),
            );
            if imported.stats.skip_signatures > 0 {
                warnings.push(
                    Diagnostic::warning(
                        codes::SPEC_SKIP_SIGNATURES,
                        format!(
                            "x-fastwaf-skip-signatures turns signatures off at {} place{}",
                            imported.stats.skip_signatures,
                            if imported.stats.skip_signatures == 1 {
                                ""
                            } else {
                                "s"
                            }
                        ),
                    )
                    .with_source(format!("openapi:{}", src.name)),
                );
            }
            let remote = self.source_status(&spec, &reader.namespace);
            if let Some(err) = remote.as_ref().and_then(|r| r.last_error.as_ref()) {
                warnings.push(
                    Diagnostic::warning(
                        codes::POLICY_SOURCE_STALE,
                        format!(
                            "openapi source {}: {err}; serving the last good document fetched at {}",
                            src.name,
                            doc.fetched_at.format("%Y-%m-%dT%H:%M:%SZ")
                        ),
                    )
                    .with_source("policy"),
                );
            }
            statuses.push(OpenApiStatus {
                name: src.name.clone(),
                digest: doc.digest.to_string(),
                version: spec_version_label(imported.spec.version).to_owned(),
                operations: i64::try_from(imported.spec.operations.len()).unwrap_or(i64::MAX),
                warnings: i64::try_from(imported.diagnostics.len()).unwrap_or(i64::MAX),
                fetched_at: remote
                    .as_ref()
                    .map(|_| doc.fetched_at.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                revision: remote
                    .as_ref()
                    .and(doc.version.as_ref())
                    .map(|v| v.chars().take(256).collect()),
                verified_by: remote
                    .as_ref()
                    .and(doc.verified_by.as_ref())
                    .map(|v| v.chars().take(256).collect()),
                next_refresh_at: remote
                    .as_ref()
                    .and_then(|r| r.next_at)
                    .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                last_error: remote
                    .and_then(|r| r.last_error)
                    .map(|e| e.chars().take(512).collect()),
            });
            specs.push(imported.spec.clone());
            if inspection::active_validation(settings).is_some() {
                let model = self
                    .import_response_model(&policy.namespace, &doc, src, strict)
                    .map_err(|d| Resolution::RefsFailed {
                        reason: "SpecInvalid",
                        message: summarize(&format!("openapi source {}", src.name), &d),
                    })?;
                for d in model.1.iter().filter(|d| !d.is_error()) {
                    if !warnings.contains(d) {
                        warnings.push(d.clone());
                    }
                }
                docs.responses.push(model.0.clone());
            }
        }
        let complete = fetch_failed.is_none();
        let api = if let Some(failed) = fetch_failed {
            let permitted = !matches!(
                &failed,
                Resolution::RefsFailed {
                    reason: "RefNotPermitted",
                    ..
                }
            );
            let Some(model) = self.recovery.get(&key).copied().filter(|_| permitted) else {
                return Err(failed);
            };
            let Some(bytes) = self.recovered.get(&model).cloned() else {
                self.wanted.entry(model).or_default().insert(policy.clone());
                return Err(failed);
            };
            if let Resolution::RefsFailed { message, .. } = &failed {
                warnings.push(Diagnostic::warning(
                    codes::POLICY_ENTERPRISE_FIELD,
                    format!(
                        "{message}; serving the API model {model} recovered from the data plane"
                    ),
                ));
            }
            self.objects
                .insert(model, (ObjectKind::ApiModel, Arc::clone(&bytes)));
            self.built_api.insert(key, (model, list.clone()));
            statuses.clear();
            docs.responses.clear();
            Some(model)
        } else if specs.is_empty() {
            None
        } else {
            let model = ApiModel { specs };
            let (d, bytes) =
                object_bytes("the API model", &model).map_err(|e| Resolution::Invalid {
                    diagnostics: vec![e],
                })?;
            let models = self
                .model_bytes
                .entry(policy.namespace.clone())
                .or_default();
            let others: usize = models
                .iter()
                .filter(|(o, _)| **o != d)
                .map(|(_, n)| n)
                .sum();
            let (_, max) = self.model_limits;
            if others.saturating_add(bytes.len()) > max {
                return Err(Resolution::RefsFailed {
                    reason: "SpecInvalid",
                    message: format!(
                        "the API models of the policies in namespace {} take more than {max} bytes together",
                        policy.namespace
                    ),
                });
            }
            models.insert(d, bytes.len());
            self.objects.insert(d, (ObjectKind::ApiModel, bytes));
            self.built_api.insert(key, (d, list.clone()));
            Some(d)
        };
        let mut user = Vec::new();
        let mut counted = Vec::new();
        for r in settings
            .signatures
            .as_ref()
            .and_then(|s| s.rule_set_refs.as_ref())
            .into_iter()
            .flatten()
        {
            let found =
                owner.held(|h| matches!(h, HeldRef::Rules { reference, .. } if reference == r));
            let (doc, action) = match found {
                Some(HeldDoc {
                    of: HeldRef::Rules { action, .. },
                    doc,
                }) => (doc.clone(), *action),
                _ => {
                    let reader = owner.key_for(ruleset::KIND, r, &env.grants);
                    self.fetch_rule_set(r, &[RuleSetType::Signatures], &reader, env)
                        .map_err(|e| Resolution::RefsFailed {
                            reason: e.reason(),
                            message: format!("ruleSetRef {}: {e}", r.name),
                        })?
                }
            };
            let rules =
                self.load_rules(&policy.namespace, &doc)
                    .map_err(|d| Resolution::RefsFailed {
                        reason: "SpecInvalid",
                        message: summarize(&format!("ruleSetRef {}: {}", r.name, doc.origin), &d),
                    })?;
            match action {
                PatchActionSpec::Block => user.push((doc.digest, rules)),
                PatchActionSpec::Log => counted.push(CountedRules {
                    name: r.name.clone(),
                    rules,
                }),
            }
            held.push(HeldDoc {
                of: HeldRef::Rules {
                    reference: r.clone(),
                    action,
                },
                doc,
            });
        }
        let rule_set = self
            .rule_set_for(&policy.namespace, &user)
            .map_err(|d| Resolution::Invalid { diagnostics: d })?;
        if let Some(out) = openapi_status {
            *out = statuses;
        }
        let mut refs = Refs {
            api,
            rule_set,
            counted,
            packs: Vec::new(),
            held,
            complete,
            inspection: docs,
        };
        self.resolve_packs(settings, owner, env, &mut refs)?;
        self.resolve_inspection(settings, policy, owner, env, &mut refs, warnings)
            .await?;
        Ok(refs)
    }

    /// Reads the documents of `protocols`, `ipReputation` and `rateLimits[].identity`, held
    /// documents first.
    async fn resolve_inspection(
        &mut self,
        settings: &PolicySettings,
        policy: &PolicyKey,
        owner: RefOwner<'_>,
        env: &FetchEnv,
        out: &mut Refs,
        warnings: &mut Vec<Diagnostic>,
    ) -> Result<(), Resolution> {
        let failed = |field: &str, e: &SourceError| Resolution::RefsFailed {
            reason: e.reason(),
            message: format!("{field}: {e}"),
        };
        let invalid = |field: &str, origin: &str, m: String| Resolution::RefsFailed {
            reason: "SpecInvalid",
            message: format!("{field}: {origin}: {m}"),
        };
        out.inspection.geo = self.geo;
        out.inspection.webhook_secrets = self.webhook_secrets.clone();
        out.inspection.file_scan = self.file_scan;
        out.inspection.distributed = if self.gateway_proxies {
            self.distributed.gateway_proxies
        } else {
            self.distributed.shared_data_plane
        };
        let max = self.limits.max_document_bytes;
        let described = [
            (
                "protocols.graphql.schemaRef",
                ApiSpecType::GraphqlSchema,
                inspection::active_graphql(settings).and_then(|g| g.schema_ref.as_ref()),
            ),
            (
                "protocols.grpc.descriptorSetRef",
                ApiSpecType::ProtobufDescriptorSet,
                inspection::active_grpc(settings).and_then(|g| g.descriptor_set_ref.as_ref()),
            ),
        ];
        for (field, kind, r) in described {
            let Some(r) = r else { continue };
            let graphql = kind == ApiSpecType::GraphqlSchema;
            let of = if graphql {
                HeldRef::GraphqlSchema(r.clone())
            } else {
                HeldRef::DescriptorSet(r.clone())
            };
            let doc = match owner.held(|h| *h == of) {
                Some(h) => h.doc.clone(),
                None => {
                    let reader = owner.key_for(apispec::KIND, r, &env.grants);
                    self.fetch_api_spec(r, kind, &reader, env)
                        .map_err(|e| failed(field, &e))?
                }
            };
            let bad = |m| invalid(field, &doc.origin, m);
            if graphql {
                out.inspection.graphql_schema =
                    Some(apispec::graphql_schema(&doc, max).map_err(bad)?);
            } else {
                let set = apispec::descriptor_set(&doc, max).map_err(bad)?;
                out.inspection.descriptor_set = Some(STANDARD.encode(set));
            }
            out.held.push(HeldDoc { of, doc });
        }
        if let Some(i) = inspection::active_reputation(settings) {
            const FIELD: &str = "ipReputation.ruleSetRefs";
            let mut docs = Vec::new();
            for r in i.rule_set_refs.iter().flatten() {
                let of = HeldRef::Addresses(r.clone());
                let doc = match owner.held(|h| *h == of) {
                    Some(h) => h.doc.clone(),
                    None => {
                        let reader = owner.key_for(ruleset::KIND, r, &env.grants);
                        let wanted = [RuleSetType::IpReputation, RuleSetType::VirtualPatches];
                        self.fetch_rule_set(r, &wanted, &reader, env)
                            .map_err(|e| failed(FIELD, &e))?
                            .0
                    }
                };
                docs.push(doc.clone());
                out.held.push(HeldDoc { of, doc });
            }
            if !docs.is_empty() {
                let set = self
                    .address_set(&docs)
                    .map_err(|m| Resolution::RefsFailed {
                        reason: "SpecInvalid",
                        message: format!("{FIELD}: {m}"),
                    })?;
                out.inspection.addresses = Some((*set).clone());
            }
        }
        let issuers = settings.caller_identity.iter().flat_map(|c| &c.jwt.issuers);
        for (i, issuer) in issuers.enumerate() {
            let (name, jwks) = (&issuer.issuer, &issuer.jwks);
            let field = format!("callerIdentity.jwt.issuers[{i}].jwks");
            let keys = if let Some(text) = &jwks.inline {
                inspection::read_key_set(text.as_bytes())
                    .map_err(|m| invalid(&field, "inline", m))?
            } else {
                let of = HeldRef::KeySet(Box::new(jwks.clone()));
                let source = OpenApiSourceSpec {
                    name: "jwks".to_owned(),
                    url: jwks.url.clone().map(|url| UrlSourceSpec {
                        url,
                        secret_ref: jwks.secret_ref.clone(),
                        ca_certificates: jwks.ca_certificates.clone(),
                    }),
                    refresh_interval: jwks.refresh_interval.clone(),
                    ..OpenApiSourceSpec::default()
                };
                let Some(spec) = SourceSpec::from_openapi(&source) else {
                    return Err(invalid(&field, "jwks", "inline or url is required".into()));
                };
                let doc = match owner.held(|h| *h == of) {
                    Some(h) => h.doc.clone(),
                    None => self
                        .fetch(&spec, policy, env)
                        .await
                        .map_err(|e| failed(&field, &e))?,
                };
                if let Some(err) = self
                    .source_status(&spec, &policy.namespace)
                    .and_then(|r| r.last_error)
                {
                    warnings.push(
                        Diagnostic::warning(
                            codes::POLICY_SOURCE_STALE,
                            format!(
                                "{field}: {err}; serving the last good key set fetched at {}",
                                doc.fetched_at.format("%Y-%m-%dT%H:%M:%SZ")
                            ),
                        )
                        .with_source("policy"),
                    );
                }
                let keys = apispec::content(&doc, max)
                    .and_then(|b| inspection::read_key_set(&b))
                    .map_err(|m| invalid(&field, &doc.origin, m))?;
                out.held.push(HeldDoc { of, doc });
                keys
            };
            out.inspection.keys.insert(name.clone(), keys);
        }
        Ok(())
    }

    /// The packed address set of rule set documents.
    fn address_set(&mut self, docs: &[FetchedDocument]) -> Result<Arc<IpSetIr>, String> {
        let key: Vec<Digest> = docs.iter().map(|d| d.digest).collect();
        if let Some(r) = self.address_sets.get(&key) {
            return r.clone();
        }
        let make = || {
            let mut all = crate::reputation::Lists::new();
            for d in docs {
                let native = serde_json::from_slice(&d.bytes).map_err(|e| e.to_string())?;
                let lists =
                    crate::reputation::lists(&native).map_err(|m| format!("{}: {m}", d.origin))?;
                for (category, nets) in lists {
                    all.entry(category).or_default().extend(nets);
                }
            }
            let (set, n) = crate::reputation::pack(&all);
            if n > crate::reputation::MAX_ENTRIES {
                return Err(format!(
                    "{n} address ranges; at most {} fit",
                    crate::reputation::MAX_ENTRIES
                ));
            }
            Ok(Arc::new(set))
        };
        let r = make();
        if self.address_sets.len() > 16 {
            self.address_sets.clear();
        }
        self.address_sets.insert(key, r.clone());
        r
    }

    /// Adds the plugin objects of the built-in inspection fields and returns their references.
    fn add_inspection(
        &mut self,
        built: &[ExtensionIr],
    ) -> Result<Vec<ExtensionRef>, Vec<Diagnostic>> {
        let known = known_plugins(&self.plugins.inspection);
        let (mut refs, mut errors) = (Vec::new(), Vec::new());
        for e in built {
            let field = inspection::field_of(&e.plugin).unwrap_or_default();
            if !known.contains(&e.plugin) {
                errors.push(
                    Diagnostic::error(
                        codes::DATAPLANE_MISSING_PLUGIN,
                        format!(
                            "{field} needs the data-plane plugin {}, which this FastWAF build does not have",
                            e.plugin
                        ),
                    )
                    .with_source("policy")
                    .with_pointer(field_pointer(field)),
                );
                continue;
            }
            match self.add_object(ObjectKind::Extension, e) {
                Ok(digest) => refs.push(ExtensionRef {
                    plugin: e.plugin.clone(),
                    digest,
                }),
                Err(e) => errors.push(Diagnostic::error(codes::IR_INVALID, e.to_string())),
            }
        }
        if errors.is_empty() {
            Ok(refs)
        } else {
            Err(errors)
        }
    }

    /// Merged settings with their documents → `PolicyIr`, with its extension objects added.
    fn lower_policy(
        &mut self,
        merged: &PolicySettings,
        origins: Vec<PolicyOrigin>,
        refs: &Refs,
        now: DateTime<Utc>,
    ) -> Result<Lowered, Vec<Diagnostic>> {
        let built = inspection::build(merged, &refs.inspection)?;
        let mut lowered = lower(&LowerInput {
            settings: merged,
            origins,
            rule_set: refs.rule_set,
            counted: &refs.counted,
            api: refs.api,
            now,
            packs: &refs.packs,
            defaults: &self.installed.applied,
            response: built.response,
            distributed: if self.gateway_proxies {
                self.distributed.gateway_proxies
            } else {
                self.distributed.shared_data_plane
            },
        })?;
        lowered.ir.timeouts.file_scan_ms = built.file_scan_ms;
        lowered.ir.extensions = self.add_inspection(&built.extensions)?;
        lowered
            .ir
            .extensions
            .extend(self.compile_extensions(merged, refs.api)?);
        lowered.warnings.extend(built.warnings);
        Ok(lowered)
    }

    /// Resolves one policy generation: Enterprise settings (entitlement and the ADR-23 freeze
    /// against `stored`, the policy's last accepted Enterprise subset), references, imports,
    /// and a compile check of the policy's own settings over the built-in defaults.
    pub async fn resolve_policy(
        &mut self,
        p: &PolicyView,
        ent: &EntitlementState,
        stored: Option<&EnterpriseSubset>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> PolicyResolution {
        let decision = decide(&p.spec, &self.plugins.extensions, ent, stored);
        let mut spec = decision.spec;
        normalize(&mut spec, &p.key.namespace);
        let current = self
            .resolve_spec(p, spec, RefOwner::Policy(&p.key), env, now)
            .await;
        if let Resolution::Ok(rp) = &current {
            self.last_good.insert(p.uid.clone(), (**rp).clone());
            if rp.complete {
                let new = StoredPolicy {
                    key: rp.key.clone(),
                    generation: rp.generation,
                    spec: rp.spec.clone(),
                    docs: rp.held.clone(),
                };
                if !self
                    .stored
                    .get(&p.uid)
                    .is_some_and(|old| old.same_content(&new))
                {
                    self.stored.insert(p.uid.clone(), new);
                }
            }
        } else if !self.last_good.contains_key(&p.uid) {
            self.restore_policy(p, ent, stored, env, now).await;
        }
        let serving = match &current {
            Resolution::Ok(rp) => Some((**rp).clone()),
            _ => self.last_good.get(&p.uid).cloned(),
        };
        let state_lost = decision.frozen
            && serving.is_none()
            && matches!(current, Resolution::RefsFailed { .. })
            && self.wanted.values().any(|s| s.contains(&p.key));
        PolicyResolution {
            current,
            serving,
            license_required: decision.license_required,
            frozen: decision.frozen,
            kept_stored: decision.kept_stored,
            store: decision.store,
            licensed: decision.licensed,
            state_lost,
        }
    }

    /// Builds the last good generation stored before a restart from its own documents, for a
    /// policy whose current generation does not resolve.
    async fn restore_policy(
        &mut self,
        p: &PolicyView,
        ent: &EntitlementState,
        stored: Option<&EnterpriseSubset>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) {
        let Some(old) = self.stored.get(&p.uid).cloned() else {
            return;
        };
        let decision = decide(&old.spec, &self.plugins.extensions, ent, stored);
        let mut spec = decision.spec;
        normalize(&mut spec, &p.key.namespace);
        let mut view = p.clone();
        view.generation = old.generation;
        let r = self
            .resolve_spec(&view, spec, RefOwner::Held(&old.docs, &p.key), env, now)
            .await;
        let shown = format!("{}/{}", p.key.namespace, p.key.name);
        match r {
            Resolution::Ok(rp) => {
                tracing::info!(policy = %shown, generation = old.generation, "last good policy restored after a restart");
                self.last_good.insert(p.uid.clone(), *rp);
            }
            other => {
                if self.restore_failed.insert(p.uid.clone()) {
                    tracing::warn!(policy = %shown, outcome = ?other, "the stored last good policy does not resolve");
                }
            }
        }
    }

    /// Takes over the last good state stored before a restart. What this resolver held before
    /// is dropped: another leader may have served newer policies since.
    pub fn restore(&mut self, set: LastGoodSet) {
        self.last_good.clear();
        self.restore_failed.clear();
        self.installed = InstalledPacks::default();
        self.stored = set.policies;
        self.restored_packs = set.packs;
    }

    /// The last good state to store: every live policy that ever resolved, and the installed
    /// packs in force.
    pub fn last_good_set(&self) -> LastGoodSet {
        LastGoodSet {
            policies: self.stored.clone(),
            packs: self
                .installed
                .by_key
                .iter()
                .map(|(k, rp)| {
                    (
                        k.clone(),
                        StoredPack {
                            origin: rp.origin.clone(),
                            bytes: rp.bytes.clone(),
                        },
                    )
                })
                .collect(),
            installation: None,
        }
    }

    /// Compiles the registered policy extensions whose fields are set in `merged` into
    /// `EXTENSION` objects (§5.1) and returns their references for `PolicyIr.extensions`.
    fn compile_extensions(
        &mut self,
        merged: &PolicySettings,
        api: Option<Digest>,
    ) -> Result<Vec<ExtensionRef>, Vec<Diagnostic>> {
        if self.plugins.extensions.is_empty() {
            return Ok(Vec::new());
        }
        let v = serde_json::to_value(merged)
            .map_err(|e| vec![Diagnostic::error(codes::POLICY_INVALID, e.to_string())])?;
        let active: Vec<_> = self
            .plugins
            .extensions
            .iter()
            .filter(|ext| {
                ext.fields()
                    .iter()
                    .any(|ptr| v.pointer(ptr).is_some_and(|x| !x.is_null()))
            })
            .cloned()
            .collect();
        if active.is_empty() {
            return Ok(Vec::new());
        }
        let model = match api {
            Some(d) => match self.parsed_api.get(&d) {
                Some(m) => Some(Arc::clone(m)),
                None => {
                    let parsed = self
                        .objects
                        .get(&d)
                        .and_then(|(_, b)| serde_json::from_slice::<ApiModel>(b).ok())
                        .map(Arc::new);
                    if let Some(m) = &parsed {
                        if self.parsed_api.len() > 16 {
                            self.parsed_api.clear();
                        }
                        self.parsed_api.insert(d, Arc::clone(m));
                    }
                    parsed
                }
            },
            None => None,
        };
        let mut refs = Vec::new();
        let mut errors = Vec::new();
        for ext in active {
            match ext.compile(&v, model.as_deref()) {
                Ok(obj) if obj.ir.plugin != ext.id() => errors.push(Diagnostic::error(
                    codes::POLICY_INVALID,
                    format!(
                        "extension {} produced an object for plugin {}",
                        ext.id(),
                        obj.ir.plugin
                    ),
                )),
                Ok(obj) => match object_bytes(&obj.ir.plugin, &obj.ir) {
                    Ok((digest, bytes)) => {
                        self.objects.insert(digest, (ObjectKind::Extension, bytes));
                        refs.push(ExtensionRef {
                            plugin: obj.ir.plugin.clone(),
                            digest,
                        });
                    }
                    Err(e) => errors.push(e),
                },
                Err(ds) => errors.extend(ds),
            }
        }
        if errors.is_empty() {
            Ok(refs)
        } else {
            Err(errors)
        }
    }

    /// Whether the policies of `namespace` may add objects to the snapshot. A namespace gets no
    /// more than what is still free for the others, so none of them can fill it.
    fn check_objects(&self, namespace: &str) -> Result<(), Diagnostic> {
        let own = self.object_counts.get(namespace).copied().unwrap_or(0);
        if own + self.objects.len() < self.max_objects {
            return Ok(());
        }
        Err(Diagnostic::error(
            codes::POLICY_INVALID,
            format!("the policies of namespace {namespace} need too many different objects"),
        ))
    }

    /// Counts the objects added since there were `before`.
    fn count_objects(&mut self, namespace: &str, before: usize) {
        let added = self.objects.len().saturating_sub(before);
        if added > 0 {
            *self.object_counts.entry(namespace.to_owned()).or_default() += added;
        }
    }

    async fn resolve_spec(
        &mut self,
        p: &PolicyView,
        spec: FastWafPolicySpec,
        owner: RefOwner<'_>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> Resolution {
        if let Err(d) = self.check_objects(&p.key.namespace) {
            return Resolution::Invalid {
                diagnostics: vec![d],
            };
        }
        let before = self.objects.len();
        let resolved = self.resolve_spec_objects(p, spec, owner, env, now).await;
        self.count_objects(&p.key.namespace, before);
        resolved
    }

    async fn resolve_spec_objects(
        &mut self,
        p: &PolicyView,
        spec: FastWafPolicySpec,
        owner: RefOwner<'_>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> Resolution {
        let mut warnings = Vec::new();
        let mut openapi = Vec::new();
        let layers: Vec<Layer<'_>> = standalone_layers(&spec)
            .into_iter()
            .map(|settings| Layer {
                level: Level::Route,
                settings,
                overrides: false,
            })
            .collect();
        let merged = merge_chain(&layers);
        match self.payload_keys.check(&merged, &p.key.namespace) {
            Ok(w) => warnings.extend(w),
            Err(diagnostics) => return Resolution::Invalid { diagnostics },
        }
        let strict = merged.mode == Some(ModeSpec::Strict);
        let refs = match self
            .resolve_refs(
                &merged,
                &p.key,
                owner,
                env,
                strict,
                Some(&mut openapi),
                &mut warnings,
            )
            .await
        {
            Ok(v) => v,
            Err(r) => return r,
        };
        let defaults = self.installed.applied.clone();
        if needs_installed(&merged) {
            warnings.extend(self.installed.warnings.iter().cloned());
        }
        let lowered = match self.lower_policy(&merged, Vec::new(), &refs, now) {
            Ok(l) => l,
            Err(diagnostics) => return Resolution::Invalid { diagnostics },
        };
        warnings.extend(
            lowered
                .warnings
                .into_iter()
                .filter(|d| d.code != codes::POLICY_FEATURE_INACTIVE),
        );
        let bytes = match to_canonical_vec(&lowered.ir) {
            Ok(b) => b,
            Err(e) => {
                return Resolution::Invalid {
                    diagnostics: vec![Diagnostic::error(codes::IR_INVALID, e.to_string())],
                };
            }
        };
        let digest = Digest::sha256(&bytes);
        match self
            .compile_checks(&p.key.namespace, vec![(digest, lowered.ir)])
            .await
            .remove(&digest)
        {
            Some(Err(diagnostics)) => return Resolution::Invalid { diagnostics },
            Some(Ok(ws)) => warnings.extend(
                ws.into_iter()
                    .filter(|d| d.code != codes::POLICY_RATE_LIMIT_UNKNOWN),
            ),
            None => {}
        }
        Resolution::Ok(Box::new(ResolvedPolicy {
            key: p.key.clone(),
            uid: p.uid.clone(),
            generation: p.generation,
            packs: pack_status(&merged, &refs.packs, &defaults, now),
            held: refs.held,
            complete: refs.complete,
            spec,
            warnings,
            openapi,
        }))
    }

    /// Builds the effective policy of a chain (least specific first). Errors blame the most
    /// specific contributor.
    pub async fn effective(
        &mut self,
        chain: &[(Level, &ResolvedPolicy)],
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> Result<(Effective, PolicyIr, Vec<Diagnostic>), Vec<Diagnostic>> {
        self.effective_with(chain, None, env, now).await
    }

    /// [`Self::effective`] with `last` merged after every layer of the chain (it wins over all
    /// of them). The controller uses it for the policy of a route it refuses to serve.
    pub async fn effective_with(
        &mut self,
        chain: &[(Level, &ResolvedPolicy)],
        last: Option<&PolicySettings>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> Result<(Effective, PolicyIr, Vec<Diagnostic>), Vec<Diagnostic>> {
        let namespace = chain.last().map(|(_, rp)| rp.key.namespace.as_str());
        if let Some(ns) = namespace {
            self.check_objects(ns).map_err(|d| vec![d])?;
        }
        let before = self.objects.len();
        let built = self.effective_objects(chain, last, env, now).await;
        if let Some(ns) = namespace {
            self.count_objects(ns, before);
        }
        built
    }

    async fn effective_objects(
        &mut self,
        chain: &[(Level, &ResolvedPolicy)],
        last: Option<&PolicySettings>,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> Result<(Effective, PolicyIr, Vec<Diagnostic>), Vec<Diagnostic>> {
        let mut layers: Vec<Layer<'_>> = Vec::new();
        for (level, rp) in chain {
            if let Some(d) = &rp.spec.defaults {
                layers.push(Layer {
                    level: *level,
                    settings: d,
                    overrides: false,
                });
            }
        }
        for (level, rp) in chain.iter().rev() {
            if let Some(o) = &rp.spec.overrides {
                layers.push(Layer {
                    level: *level,
                    settings: o,
                    overrides: true,
                });
            }
        }
        if let Some(settings) = last {
            layers.push(Layer {
                level: Level::Gateway,
                settings,
                overrides: false,
            });
        }
        let mut merged = merge_chain(&layers);
        let specs: Vec<&FastWafPolicySpec> = chain.iter().map(|(_, rp)| &rp.spec).collect();
        let mut warnings = keep_enforced(&specs, &self.installed.applied, &mut merged);
        let strict = merged.mode == Some(ModeSpec::Strict);
        let blame = chain
            .last()
            .map(|(_, rp)| rp.key.clone())
            .unwrap_or_else(|| PolicyKey::new("", ""));
        let refs = match self
            .resolve_refs(
                &merged,
                &blame,
                RefOwner::Chain(chain, &blame),
                env,
                strict,
                None,
                &mut warnings,
            )
            .await
        {
            Ok(v) => v,
            Err(Resolution::RefsFailed { message, .. }) => {
                return Err(vec![Diagnostic::error(codes::POLICY_INVALID, message)]);
            }
            Err(Resolution::Invalid { diagnostics }) => return Err(diagnostics),
            Err(Resolution::Ok(_)) => return Err(Vec::new()),
        };
        let origins: Vec<PolicyOrigin> = chain
            .iter()
            .rev()
            .map(|(level, rp)| PolicyOrigin {
                key: rp.key.clone(),
                uid: rp.uid.clone(),
                generation: rp.generation,
                level: *level,
            })
            .collect();
        let lowered = self.lower_policy(&merged, origins, &refs, now)?;
        warnings.extend(lowered.warnings);
        let (digest, bytes) = object_bytes("the policy", &lowered.ir).map_err(|e| vec![e])?;
        self.objects.insert(digest, (ObjectKind::Policy, bytes));
        let glue = glue_settings(&lowered.ir);
        Ok((
            Effective {
                digest,
                glue,
                chain: chain.iter().map(|(l, rp)| (*l, rp.key.clone())).collect(),
                plugins: lowered
                    .ir
                    .extensions
                    .iter()
                    .map(|e| e.plugin.clone())
                    .collect(),
            },
            lowered.ir,
            warnings,
        ))
    }

    /// Adds the baseline policy object (with the installed CVE rule packs) and returns its
    /// digest.
    pub fn baseline(&mut self, now: DateTime<Utc>) -> Digest {
        let ir =
            crate::lower::baseline_with_packs(self.builtin.digest, &self.installed.applied, now);
        let bytes = to_canonical_vec(&ir).unwrap_or_default();
        let digest = Digest::sha256(&bytes);
        self.objects
            .insert(digest, (ObjectKind::Policy, bytes.into()));
        digest
    }

    /// Adds an installation object (`SETTINGS`, `BINDINGS`) and returns its digest.
    pub fn add_object<T: serde::Serialize>(
        &mut self,
        kind: ObjectKind,
        value: &T,
    ) -> anyhow::Result<Digest> {
        let bytes = to_canonical_vec(value)?;
        let digest = Digest::sha256(&bytes);
        self.objects.insert(digest, (kind, bytes.into()));
        Ok(digest)
    }

    /// The objects that the policies name.
    fn objects_of<'a>(&self, policies: impl Iterator<Item = &'a PolicyIr>) -> Objects {
        let mut out = Objects::new();
        for ir in policies {
            let shared = [
                Some(self.builtin.digest),
                Some(ir.signatures.rule_set),
                ir.api,
            ];
            let extensions = ir.extensions.iter().map(|e| e.digest);
            for d in shared.into_iter().flatten().chain(extensions) {
                if let Some(o) = self.objects.get(&d) {
                    out.insert(d, o.clone());
                }
            }
        }
        out.entry(self.builtin.digest)
            .or_insert_with(|| (ObjectKind::Ruleset, Arc::clone(&self.builtin.bytes)));
        out
    }

    /// Compile-checks policies with `fastwaf_engine::compile_policy` on a blocking thread:
    /// the errors of a policy that does not compile, or the compile warnings that belong in
    /// the policy status ([`STATUS_COMPILE_WARNINGS`]). Results are cached by digest; what was
    /// compiled counts for `namespace`.
    pub async fn compile_checks(
        &mut self,
        namespace: &str,
        policies: Vec<(Digest, PolicyIr)>,
    ) -> HashMap<Digest, Result<Vec<Diagnostic>, Vec<Diagnostic>>> {
        let objects = self.objects_of(policies.iter().map(|(_, ir)| ir));
        let state = Arc::clone(&self.compile);
        let limits = self.compile_limits.clone();
        let registry = self.plugins.inspection.clone();
        let namespace = namespace.to_owned();
        let run = move || {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let known = known_plugins(&registry);
            let mut out = HashMap::new();
            for (d, mut ir) in policies {
                if let Some(r) = st.result(&d) {
                    out.insert(d, r);
                    continue;
                }
                ir.extensions.retain(|e| known.contains(&e.plugin));
                ir.rate_limit_options.clear();
                let r = check_result(st.compile(&namespace, &ir, &objects, &registry, &limits));
                st.remember(d, r.clone());
                out.insert(d, r);
            }
            out
        };
        tokio::task::spawn_blocking(run).await.unwrap_or_default()
    }
}

/// What a compile check reports.
fn check_result(r: Result<CompiledPolicy, Vec<Diagnostic>>) -> CheckResult {
    let r = r
        .map(|c| {
            c.warnings
                .into_iter()
                .filter(|d| STATUS_COMPILE_WARNINGS.contains(&d.code))
                .collect()
        })
        .map_err(|ds| {
            ds.into_iter()
                .filter(Diagnostic::is_error)
                .map(name_field)
                .collect::<Vec<_>>()
        });
    match r {
        Err(ds) if ds.is_empty() => Ok(Vec::new()),
        other => other,
    }
}

fn known_plugins(registry: &PluginRegistry) -> BTreeSet<String> {
    registry.plugin_ids().into_iter().map(|p| p.id).collect()
}

/// `protocols.graphql` → `/protocols/graphql`.
fn field_pointer(field: &str) -> String {
    format!("/{}", field.replace("[]", "").replace('.', "/"))
}

/// Points an error of a plugin at the policy field its object comes from.
fn name_field(mut d: Diagnostic) -> Diagnostic {
    if let Some(field) = d
        .pointer
        .as_deref()
        .and_then(|p| p.strip_prefix("/extensions/"))
        .and_then(inspection::field_of)
    {
        d.pointer = Some(field_pointer(field));
    }
    d
}

/// Engine compile warnings shown in the policy status; the others repeat import or lowering
/// warnings. A policy checked on its own does not report `policy.rateLimitUnknown`, because a
/// Gateway or listener policy may define the limit: the effective policy reports it.
pub const STATUS_COMPILE_WARNINGS: [&str; 2] =
    [codes::ROUTE_CONFLICT, codes::POLICY_RATE_LIMIT_UNKNOWN];

/// `prefix: first error (and N more)`; never document content.
pub fn summarize(prefix: &str, diagnostics: &[Diagnostic]) -> String {
    let errors: Vec<&Diagnostic> = diagnostics.iter().filter(|d| d.is_error()).collect();
    match errors.first() {
        None => format!("{prefix}: invalid"),
        Some(first) if errors.len() == 1 => format!("{prefix}: {first}"),
        Some(first) => format!("{prefix}: {first} (and {} more)", errors.len() - 1),
    }
}

/// Groups chains by their resolved policies (helper for callers that hold resolutions in a map).
pub fn serving_chain<'a>(
    chain: &[(Level, PolicyKey)],
    resolutions: &'a BTreeMap<PolicyKey, PolicyResolution>,
) -> Vec<(Level, &'a ResolvedPolicy)> {
    chain
        .iter()
        .filter_map(|(l, k)| {
            resolutions
                .get(k)
                .and_then(|r| r.serving.as_ref())
                .map(|rp| (*l, rp))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::tests::{policy, target};
    use crate::crd::{BodyLimitsSpec, OpenApiSpec, Quantity};

    fn small_rules() -> BuiltinRules {
        BuiltinRules::from_rule_set(RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        })
        .unwrap()
    }

    fn env() -> FetchEnv {
        FetchEnv {
            client: None,
            grants: Arc::default(),
            api_specs: Arc::default(),
            rule_sets: Arc::default(),
        }
    }

    fn resolver() -> Resolver {
        Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        )
    }

    const SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;

    fn api_ref(ns: &str, name: &str, pin: Option<&str>) -> SourceSpec {
        SourceSpec::from_openapi(&OpenApiSourceSpec {
            name: "orders".into(),
            api_spec_ref: Some(ObjectRef {
                name: name.into(),
                namespace: Some(ns.into()),
            }),
            sha256: pin.map(str::to_owned),
            ..Default::default()
        })
        .unwrap()
    }

    /// A fetch environment with the `FastWafApiSpec` `infra/shared`.
    fn shared_spec() -> (Resolver, FetchEnv, Digest) {
        let mut o = FastWafApiSpec::new(
            "shared",
            crate::apispec::FastWafApiSpecSpec {
                r#type: Default::default(),
                document: Some(SPEC.into()),
                gzip: None,
            },
        );
        o.metadata.namespace = Some("infra".into());
        o.metadata.uid = Some("uid-shared".into());
        o.metadata.generation = Some(1);
        let env = FetchEnv {
            api_specs: Arc::new(HashMap::from([(
                ("infra".to_owned(), "shared".to_owned()),
                Arc::new(o),
            )])),
            ..env()
        };
        (resolver(), env, Digest::sha256(SPEC.as_bytes()))
    }

    fn grant_from(ns: &str, to_kind: &str) -> Arc<crate::plugin::ReferenceGrantIndex> {
        Arc::new(crate::plugin::ReferenceGrantIndex::new([
            crate::plugin::GrantRule {
                namespace: "infra".into(),
                from_group: crate::crd::GROUP.into(),
                from_kind: crate::crd::KIND.into(),
                from_namespace: ns.into(),
                to_group: crate::crd::GROUP.into(),
                to_kind: to_kind.into(),
                to_name: Some("shared".into()),
            },
        ]))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grants_are_checked_on_every_fetch_including_cached_documents() {
        let (mut r, env, _) = shared_spec();
        let spec = api_ref("infra", "shared", None);
        let owner = PolicyKey::new("infra", "edge");
        assert!(r.fetch(&spec, &owner, &env).await.is_ok());
        let other = PolicyKey::new("shop", "orders-api");
        assert!(matches!(
            r.fetch(&spec, &other, &env).await,
            Err(SourceError::NotPermitted(_))
        ));
        let granted = FetchEnv {
            grants: grant_from("shop", apispec::KIND),
            ..env.clone()
        };
        assert!(r.fetch(&spec, &other, &granted).await.is_ok());
        let other_kind = FetchEnv {
            grants: grant_from("shop", ruleset::KIND),
            ..env.clone()
        };
        assert!(r.fetch(&spec, &other, &other_kind).await.is_err());
        assert!(matches!(
            r.fetch(&spec, &other, &env).await,
            Err(SourceError::NotPermitted(_))
        ));
    }

    /// In an effective policy a reference is read for the policy that names it: a route policy
    /// inherits the Gateway policy's own API spec, but cannot name it itself without a grant.
    #[tokio::test(flavor = "multi_thread")]
    async fn effective_policies_read_each_reference_for_the_policy_that_names_it() {
        let (mut r, env, _) = shared_spec();
        r.begin(&HashSet::from(["uid-gw".to_owned(), "uid-rt".to_owned()]));
        let shared = |ns: Option<&str>| PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![OpenApiSourceSpec {
                    name: "orders".into(),
                    api_spec_ref: Some(ObjectRef {
                        name: "shared".into(),
                        namespace: ns.map(str::to_owned),
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ent = EntitlementState::community();
        let mut gw = policy(
            "infra",
            "edge",
            1,
            vec![target("Gateway", "public", None)],
            shared(None),
        );
        gw.uid = "uid-gw".into();
        let gw = r.resolve_policy(&gw, &ent, None, &env, crate::now()).await;
        let Resolution::Ok(gw) = gw.current else {
            panic!("{:?}", gw.current)
        };
        let mut rt = policy(
            "shop",
            "orders-api",
            1,
            vec![target("HTTPRoute", "orders", None)],
            PolicySettings::default(),
        );
        rt.uid = "uid-rt".into();
        let rt = r.resolve_policy(&rt, &ent, None, &env, crate::now()).await;
        let Resolution::Ok(rt) = rt.current else {
            panic!("{:?}", rt.current)
        };
        let (_, ir, _) = r
            .effective(
                &[(Level::Gateway, &gw), (Level::Route, &rt)],
                &env,
                crate::now(),
            )
            .await
            .expect("the inherited reference is the Gateway policy's own");
        assert!(ir.api.is_some());

        let mut named = (*rt).clone();
        named.spec.defaults = Some(shared(Some("infra")));
        let err = r
            .effective(&[(Level::Route, &named)], &env, crate::now())
            .await
            .unwrap_err();
        assert!(err[0].message.contains("no ReferenceGrant"), "{err:?}");
        assert!(
            r.effective(
                &[(Level::Gateway, &gw), (Level::Route, &named)],
                &env,
                crate::now()
            )
            .await
            .is_ok(),
            "the Gateway policy names the same object in its own namespace"
        );
    }

    /// A policy whose document disappears keeps protecting with the last good one: in the same
    /// process, and after a restart that begins with the stored state.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_keeps_a_policy_whose_source_is_gone() {
        let (mut r, env, _) = shared_spec();
        let ent = EntitlementState::community();
        let mut gw = policy(
            "infra",
            "edge",
            1,
            vec![target("Gateway", "public", None)],
            PolicySettings {
                openapi: Some(OpenApiSpec {
                    sources: Some(vec![api_ref("infra", "shared", None).source]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        gw.uid = "uid-gw".into();
        let live = HashSet::from(["uid-gw".to_owned()]);
        r.begin(&live);
        let first = r.resolve_policy(&gw, &ent, None, &env, crate::now()).await;
        let Resolution::Ok(rp) = &first.current else {
            panic!("{first:?}")
        };
        let (_, before, _) = r
            .effective(&[(Level::Gateway, rp)], &env, crate::now())
            .await
            .unwrap();
        assert!(before.api.is_some());

        let gone = super::tests::env();
        let mut same = r;
        let stored = same.last_good_set();
        let mut restarted = resolver();
        restarted.restore(stored);
        for (what, r) in [("same process", &mut same), ("restart", &mut restarted)] {
            for generation in [1, 2] {
                let mut gw = gw.clone();
                gw.generation = generation;
                r.begin(&live);
                let res = r.resolve_policy(&gw, &ent, None, &gone, crate::now()).await;
                match &res.current {
                    Resolution::RefsFailed { reason, message } => {
                        assert_eq!(*reason, "RefNotFound");
                        assert!(message.contains("FastWafApiSpec infra/shared"), "{message}");
                    }
                    other => panic!("{what}: {other:?}"),
                }
                let serving = res.serving.expect(what);
                assert_eq!(serving.generation, 1);
                let (_, ir, _) = r
                    .effective(&[(Level::Gateway, &serving)], &gone, crate::now())
                    .await
                    .unwrap();
                assert_eq!(ir.api, before.api, "{what}");
            }
            assert_eq!(r.last_good_set().policies["uid-gw"].docs.len(), 1);
        }

        let mut without = resolver();
        without.begin(&live);
        let res = without
            .resolve_policy(&gw, &ent, None, &gone, crate::now())
            .await;
        assert!(res.serving.is_none(), "nothing was ever served");

        restarted.begin(&HashSet::new());
        assert!(restarted.last_good_set().policies.is_empty());
    }

    fn signatures(name: &str, action: PatchActionSpec) -> FastWafRuleSet {
        let doc = serde_json::json!({
            "apiVersion": fastwaf_rules::loader::API_VERSION,
            "kind": fastwaf_rules::loader::KIND,
            "metadata": {"name": name, "version": "1"},
            "rules": [{
                "id": "shop.0001",
                "family": "sqli",
                "paranoia": 1,
                "targets": ["query.values"],
                "match": {"contains": "forbidden-word"},
                "severity": "critical",
            }],
        });
        let mut o = FastWafRuleSet::from_native(&doc, None).unwrap();
        o.spec.action = action;
        o.metadata.namespace = Some("infra".into());
        o.metadata.uid = Some(format!("uid-{name}"));
        o.metadata.generation = Some(1);
        o
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_checked_rule_set_leaves_nothing_compiled_in_memory() {
        let mut builtin = small_rules().rule_set.as_ref().clone();
        let mut own = signatures("own", PatchActionSpec::Block);
        let rules = load_rule_set_yaml(&own.document().unwrap().bytes, &LoadLimits::default());
        builtin.rules = rules.unwrap().rule_set.rules;
        let builtin = BuiltinRules::from_rule_set(builtin).unwrap();
        let plugins = ControllerPlugins::community("/nonexistent");
        let mut r = Resolver::new(plugins, builtin, SourceLimits::default());
        let taken = r.check_rule_set(&own).await.unwrap_err();
        assert!(taken.1.contains("duplicate rule id"), "{taken:?}");
        for i in 0..5 {
            own.spec.rules[0]["id"] = format!("own.{i}").into();
            assert_eq!(r.check_rule_set(&own).await.unwrap().count, 1);
        }
        assert_eq!(r.compile.lock().unwrap().bytes(), 0);
        assert!(r.objects().is_empty());
        r.compile_limits.rule_set_size_limit = 16;
        let large = r.check_rule_set(&own).await.unwrap_err();
        assert!(large.1.contains("does not compile"), "{large:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rule_sets_resolve_by_type_and_action() {
        let ent = EntitlementState::community();
        for (action, scored) in [(PatchActionSpec::Block, 1), (PatchActionSpec::Log, 0)] {
            let env = FetchEnv {
                rule_sets: Arc::new(HashMap::from([(
                    ("infra".to_owned(), "shared".to_owned()),
                    Arc::new(signatures("shared", action)),
                )])),
                grants: grant_from("shop", ruleset::KIND),
                ..env()
            };
            let mut r = resolver();
            r.begin(&HashSet::from(["uid-p".to_owned()]));
            let check = r
                .check_rule_set(&env.rule_sets[&("infra".to_owned(), "shared".to_owned())])
                .await;
            assert_eq!(check.unwrap().count, 1);
            let named = vec![ObjectRef {
                name: "shared".into(),
                namespace: Some("infra".into()),
            }];
            let mut p = policy(
                "shop",
                "p",
                1,
                vec![target("HTTPRoute", "orders", None)],
                PolicySettings {
                    signatures: Some(crate::crd::SignaturesSpec {
                        rule_set_refs: Some(named.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            p.uid = "uid-p".into();
            let res = r.resolve_policy(&p, &ent, None, &env, crate::now()).await;
            let Resolution::Ok(rp) = &res.current else {
                panic!("{:?}", res.current)
            };
            let (_, ir, _) = r
                .effective(&[(Level::Route, rp)], &env, crate::now())
                .await
                .unwrap();
            let counted = ir
                .virtual_patches
                .iter()
                .filter(|v| v.id.contains("shop.0001"))
                .count();
            assert_eq!(counted, 1 - scored, "{action:?}");
            let kept = r.compile.lock().unwrap().bytes();
            assert_eq!(kept > 0, scored == 1, "{action:?}: {kept} bytes");

            p.spec.defaults = Some(PolicySettings {
                virtual_patch_refs: Some(named),
                ..Default::default()
            });
            p.generation = 2;
            let res = r.resolve_policy(&p, &ent, None, &env, crate::now()).await;
            assert!(
                matches!(&res.current, Resolution::RefsFailed { message, .. }
                    if message.contains("FastWafRuleSet infra/shared has type Signatures")),
                "{:?}",
                res.current
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pins_are_checked_on_cached_documents() {
        let (mut r, env, digest) = shared_spec();
        let owner = PolicyKey::new("infra", "edge");
        assert!(
            r.fetch(&api_ref("infra", "shared", None), &owner, &env)
                .await
                .is_ok()
        );
        let wrong = "0".repeat(64);
        assert!(matches!(
            r.fetch(&api_ref("infra", "shared", Some(&wrong)), &owner, &env)
                .await,
            Err(SourceError::Invalid(m)) if m.contains("pinned digest")
        ));
        let right = digest.to_hex();
        assert!(
            r.fetch(&api_ref("infra", "shared", Some(&right)), &owner, &env)
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn object_references_are_validated_before_use() {
        let (mut r, env, _) = shared_spec();
        let owner = PolicyKey::new("infra", "edge");
        for (ns, name) in [
            ("infra", "../../other/fastwafapispecs/shared"),
            ("infra", "shared?watch=1"),
            ("in/fra", "shared"),
            ("infra", "Shared"),
        ] {
            assert!(
                matches!(
                    r.fetch(&api_ref(ns, name, None), &owner, &env).await,
                    Err(SourceError::Invalid(_))
                ),
                "{ns}/{name}"
            );
        }
        assert!(valid_ref("infra", "orders.v1-spec"));
        assert!(!valid_ref("infra", "a/b"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn inline_openapi_resolves_and_invalid_keeps_last_good() {
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        );
        r.begin(&HashSet::from(["uid-p".to_owned()]));
        let mut settings = PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![OpenApiSourceSpec {
                    name: "orders".into(),
                    inline: Some(SPEC.into()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let p = policy(
            "shop",
            "p",
            1,
            vec![target("HTTPRoute", "orders", None)],
            settings.clone(),
        );
        let ent = EntitlementState::community();
        let res = r.resolve_policy(&p, &ent, None, &env(), crate::now()).await;
        let Resolution::Ok(rp) = &res.current else {
            panic!("{:?}", res.current)
        };
        assert_eq!(rp.openapi[0].operations, 1);
        assert_eq!(rp.openapi[0].version, "3.1");
        settings.body_limits = Some(BodyLimitsSpec {
            max_body_bytes: Some(Quantity::Str("64Mi".into())),
            ..Default::default()
        });
        let mut p2 = policy(
            "shop",
            "p",
            1,
            vec![target("HTTPRoute", "orders", None)],
            settings,
        );
        p2.generation = 2;
        let res2 = r
            .resolve_policy(&p2, &ent, None, &env(), crate::now())
            .await;
        assert!(matches!(res2.current, Resolution::Invalid { .. }));
        assert_eq!(
            res2.serving.unwrap().generation,
            1,
            "last good keeps serving"
        );
        let (eff, ir, _) = r
            .effective(&[(Level::Route, rp)], &env(), crate::now())
            .await
            .unwrap();
        assert!(ir.api.is_some());
        assert_eq!(ir.origins[0].key, PolicyKey::new("shop", "p"));
        let objects = r.take_objects();
        assert!(objects.contains_key(&eff.digest));
        assert!(objects.values().any(|(k, _)| *k == ObjectKind::ApiModel));
    }

    #[tokio::test]
    async fn api_models_too_large_for_a_snapshot_fail_only_their_policy() {
        let mut r = resolver();
        r.begin(&HashSet::from(["uid-p".to_owned()]));
        let with = |n: usize, prefix: &str| {
            let sources = (0..n).map(|i| OpenApiSourceSpec {
                name: format!("s{i}"),
                inline: Some(SPEC.into()),
                base_path: Some(format!("/{prefix}{i}")),
                ..Default::default()
            });
            let settings = PolicySettings {
                openapi: Some(OpenApiSpec {
                    sources: Some(sources.collect()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            policy(
                "shop",
                "p",
                1,
                vec![target("HTTPRoute", "orders", None)],
                settings,
            )
        };
        let ent = EntitlementState::community();
        let resolve = async |r: &mut Resolver, p: &_| {
            r.resolve_policy(p, &ent, None, &env(), crate::now())
                .await
                .current
        };
        assert!(matches!(
            resolve(&mut r, &with(1, "a")).await,
            Resolution::Ok(_)
        ));
        let one = r.model_bytes["shop"].values().sum::<usize>();
        for (limits, sources, prefix, want) in [
            ((3 * one, 100 * one), 16, "a", "all sources together"),
            ((3 * one, one + one / 2), 1, "b", "namespace shop"),
        ] {
            r.model_limits = limits;
            let before = r.objects.len();
            match resolve(&mut r, &with(sources, prefix)).await {
                Resolution::RefsFailed { message, .. } => {
                    assert!(message.contains(want), "{message}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(r.objects.len(), before);
        }
    }

    #[tokio::test]
    async fn one_namespace_cannot_fill_the_snapshot_with_objects() {
        let mut r = resolver();
        r.begin(&HashSet::new());
        r.max_objects = 41;
        let ent = EntitlementState::community();
        let mut built = async |ns: &str, i: i64| {
            let settings = PolicySettings {
                limits: Some(crate::crd::LimitsSpec {
                    max_headers: Some(50 + i),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let target = target("HTTPRoute", "orders", None);
            let p = policy(ns, &format!("p{i}"), 1, vec![target], settings);
            let r = &mut r;
            let current = r
                .resolve_policy(&p, &ent, None, &env(), crate::now())
                .await
                .current;
            let Resolution::Ok(rp) = current else {
                return false;
            };
            r.effective(&[(Level::Route, &*rp)], &env(), crate::now())
                .await
                .is_ok()
        };
        let mut shop = 0;
        for i in 0..60 {
            shop += usize::from(built("shop", i).await);
        }
        assert!((15..=25).contains(&shop), "{shop}");
        assert!(built("team-b", 100).await);
        assert!(r.objects.len() <= 41);
    }

    #[test]
    fn a_failed_import_is_counted_with_its_diagnostics() {
        let d = Diagnostic::error(codes::POLICY_INVALID, "x".repeat(200))
            .with_pointer("/a".repeat(4 * 1024 * 1024));
        assert!(d.pointer.as_ref().is_some_and(|p| p.len() <= 512));
        assert!(diagnostics_size(&vec![d; 1000]) > 700_000);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn route_conflicts_unknown_extensions_and_operation_limits_reach_the_status_warnings() {
        const CONFLICT: &str = r#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{
            "/orders/{id}":{"get":{"operationId":"getOrder","x-fastwaf-rate-limit":"orders","x-fastwaf-skip-signatures":true,"responses":{"200":{"description":"ok"}}}},
            "/orders/{orderId}":{"get":{"operationId":"getOrderAgain","x-fastwaf-made-up":true,"responses":{"200":{"description":"ok"}}}}}}"#;
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        );
        r.begin(&HashSet::from(["uid-p".to_owned()]));
        let settings = PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![OpenApiSourceSpec {
                    name: "orders".into(),
                    inline: Some(CONFLICT.into()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let p = policy(
            "shop",
            "p",
            1,
            vec![target("HTTPRoute", "orders", None)],
            settings,
        );
        let ent = EntitlementState::community();
        let res = r.resolve_policy(&p, &ent, None, &env(), crate::now()).await;
        let Resolution::Ok(rp) = &res.current else {
            panic!("{:?}", res.current)
        };
        let conflict: Vec<String> = rp
            .warnings
            .iter()
            .filter(|d| d.code == codes::ROUTE_CONFLICT)
            .map(ToString::to_string)
            .collect();
        assert_eq!(conflict.len(), 1, "{:?}", rp.warnings);
        assert!(
            conflict[0].contains("GET /orders/{orderId}"),
            "{conflict:?}"
        );
        assert!(
            rp.warnings
                .iter()
                .any(|d| d.code == codes::SPEC_SKIP_SIGNATURES && d.message.ends_with("at 1 place")),
            "{:?}",
            rp.warnings
        );
        assert!(
            rp.warnings
                .iter()
                .any(|d| d.code == codes::SPEC_UNKNOWN_EXTENSION
                    && d.message.contains("x-fastwaf-made-up")),
            "{:?}",
            rp.warnings
        );
        assert!(
            !rp.warnings
                .iter()
                .any(|d| d.code == codes::POLICY_RATE_LIMIT_UNKNOWN),
            "a Gateway policy may define the limit: {:?}",
            rp.warnings
        );
        let (eff, ir, _) = r
            .effective(&[(Level::Route, rp)], &env(), crate::now())
            .await
            .unwrap();
        let checks = r.compile_checks("shop", vec![(eff.digest, ir)]).await;
        let Some(Ok(ws)) = checks.get(&eff.digest) else {
            panic!("{checks:?}")
        };
        let codes_seen: Vec<&str> = ws.iter().map(|d| d.code).collect();
        assert_eq!(
            codes_seen,
            [codes::ROUTE_CONFLICT, codes::POLICY_RATE_LIMIT_UNKNOWN]
        );
    }

    const STRAPI: &str = include_str!("../../../rules/cve/strapi.yaml");

    fn pack_ids(ir: &PolicyIr) -> Vec<String> {
        ir.virtual_patches
            .iter()
            .filter(|p| p.owner.as_deref().is_some_and(|o| o.starts_with("pack:")))
            .map(|p| p.id.clone())
            .collect()
    }

    fn docs(text: &str) -> BTreeMap<String, PackDoc> {
        BTreeMap::from([(
            "strapi".to_owned(),
            PackDoc {
                origin: "FastWafRuleSet fastwaf-system/strapi".into(),
                bytes: bytes::Bytes::copy_from_slice(text.as_bytes()),
            },
        )])
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn installed_packs_apply_by_default_and_keep_the_last_good() {
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        );
        r.begin(&HashSet::from(["uid-p".to_owned()]));
        r.set_installed_docs(docs(STRAPI), Some("1".into())).await;
        assert!(r.installed_pack_warnings().is_empty());
        assert_eq!(r.installed_packs().len(), 1);

        let p = policy(
            "shop",
            "p",
            1,
            vec![target("HTTPRoute", "cms", None)],
            PolicySettings::default(),
        );
        let ent = EntitlementState::community();
        let res = r.resolve_policy(&p, &ent, None, &env(), crate::now()).await;
        let Resolution::Ok(rp) = &res.current else {
            panic!("{:?}", res.current)
        };
        assert_eq!(rp.packs.len(), 1);
        assert_eq!(rp.packs[0].source, crate::crd::PackSourceStatus::Default);
        let (_, ir, _) = r
            .effective(&[(Level::Route, rp)], &env(), crate::now())
            .await
            .unwrap();
        assert_eq!(pack_ids(&ir), ["strapi-0001", "strapi-0002", "strapi-0003"]);
        let base = r.baseline(crate::now());
        let objects = r.take_objects();
        let (_, bytes) = objects.get(&base).unwrap();
        let baseline: PolicyIr = serde_json::from_slice(bytes).unwrap();
        assert_eq!(
            pack_ids(&baseline),
            ["strapi-0001", "strapi-0002", "strapi-0003"]
        );

        r.begin(&HashSet::from(["uid-p".to_owned()]));
        let broken = STRAPI.replace(
            "    reviewBy: \"2027-06-30\"\n",
            "    reviewBy: \"2027-06-30\"\n    expires: \"2027-01-01T00:00:00Z\"\n",
        );
        r.set_installed_docs(docs(&broken), Some("2".into())).await;
        assert_eq!(r.installed_packs().len(), 1, "the last good pack stays");
        let w = r.installed_pack_warnings();
        assert_eq!(w[0].code, codes::POLICY_PACK_DEFAULTS_UNAVAILABLE);
        assert!(w[0].message.contains("keeps applying"), "{}", w[0].message);
        let res = r.resolve_policy(&p, &ent, None, &env(), crate::now()).await;
        let Resolution::Ok(rp) = &res.current else {
            panic!("a broken installed pack never fails a policy")
        };
        assert!(
            rp.warnings
                .iter()
                .any(|d| d.code == codes::POLICY_PACK_DEFAULTS_UNAVAILABLE)
        );
        let (_, ir, _) = r
            .effective(&[(Level::Route, rp)], &env(), crate::now())
            .await
            .unwrap();
        assert_eq!(pack_ids(&ir).len(), 3);

        let opt_out = policy(
            "shop",
            "p",
            2,
            vec![target("HTTPRoute", "cms", None)],
            PolicySettings {
                virtual_patch_defaults: Some(false),
                ..Default::default()
            },
        );
        let res = r
            .resolve_policy(&opt_out, &ent, None, &env(), crate::now())
            .await;
        let Resolution::Ok(rp) = &res.current else {
            panic!("{:?}", res.current)
        };
        assert!(rp.packs.is_empty());
        assert!(rp.warnings.is_empty(), "{:?}", rp.warnings);

        r.set_installed_docs(BTreeMap::new(), Some("3".into()))
            .await;
        assert!(r.installed_packs().is_empty(), "a removed key leaves");
        assert!(
            r.installed_pack_warnings()[0]
                .message
                .contains("no installed CVE rule pack found")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_keeps_the_last_good_installed_pack() {
        let mut r = resolver();
        r.begin(&HashSet::new());
        r.set_installed_docs(docs(STRAPI), Some("1".into())).await;
        let stored = r.last_good_set();
        assert_eq!(stored.packs.len(), 1);
        let mut restarted = resolver();
        restarted.restore(stored);
        restarted.begin(&HashSet::new());
        restarted
            .set_installed_docs(docs("kind: nothing"), Some("2".into()))
            .await;
        assert_eq!(restarted.installed_packs().len(), 1);
        assert!(
            restarted.installed_pack_warnings()[0]
                .message
                .contains("keeps applying")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn built_in_packs_load_as_rule_sets() {
        let mut r = resolver();
        r.begin(&HashSet::new());
        let packs = ruleset::builtin_packs(&BTreeMap::new());
        assert_eq!(packs.len(), fastwaf_rules::CVE_PACKS.len());
        let settings = CvePackSettings::default();
        let rule_sets: HashMap<NsName, Arc<FastWafRuleSet>> = packs
            .into_iter()
            .map(|mut o| {
                assert!(ruleset::is_managed(&o));
                let name = o.metadata.name.clone().unwrap();
                o.metadata.namespace = Some("fastwaf-system".into());
                o.metadata.uid = Some(format!("uid-{name}"));
                (("fastwaf-system".to_owned(), name), Arc::new(o))
            })
            .collect();
        let env = FetchEnv {
            rule_sets: Arc::new(rule_sets),
            ..env()
        };
        r.refresh_installed_packs(&settings, "fastwaf-system", &env)
            .await;
        assert_eq!(r.installed_packs().len(), fastwaf_rules::CVE_PACKS.len());
        assert!(r.installed_pack_warnings().is_empty());
        r.refresh_installed_packs(&settings, "elsewhere", &env)
            .await;
        assert!(r.installed_packs().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn installed_packs_off_apply_nothing() {
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        );
        r.begin(&HashSet::new());
        r.set_installed_docs(docs(STRAPI), Some("1".into())).await;
        let off = CvePackSettings {
            default: OnOff::Off,
            ..CvePackSettings::default()
        };
        r.refresh_installed_packs(&off, "fastwaf-system", &env())
            .await;
        assert!(r.installed_packs().is_empty());
        assert!(r.installed_pack_warnings().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_broken_spec_is_refs_failed() {
        let mut r = Resolver::new(
            ControllerPlugins::community("/nonexistent"),
            small_rules(),
            SourceLimits::default(),
        );
        r.begin(&HashSet::new());
        let settings = PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![OpenApiSourceSpec {
                    name: "bad".into(),
                    inline: Some("{not json".into()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let p = policy(
            "shop",
            "p",
            1,
            vec![target("HTTPRoute", "orders", None)],
            settings,
        );
        let res = r
            .resolve_policy(
                &p,
                &EntitlementState::community(),
                None,
                &env(),
                crate::now(),
            )
            .await;
        match res.current {
            Resolution::RefsFailed { reason, message } => {
                assert_eq!(reason, "SpecInvalid");
                assert!(message.starts_with("openapi source bad"));
            }
            other => panic!("{other:?}"),
        }
        assert!(res.serving.is_none());
    }

    /// A remote source that answers from a script and counts its calls.
    #[derive(Default)]
    struct Scripted {
        answers: Mutex<Vec<Result<&'static str, SourceError>>>,
        calls: std::sync::atomic::AtomicUsize,
        seen_previous: Mutex<Vec<bool>>,
        /// Each fetch takes this long (tokio time).
        delay: Duration,
        /// Refresh interval (default 300 s).
        refresh: Option<Duration>,
        /// `authorize` refuses.
        deny: std::sync::atomic::AtomicBool,
        /// Fetches running now and the most seen at once, per namespace and overall.
        running: Mutex<(BTreeMap<String, usize>, usize)>,
        peak: Mutex<(BTreeMap<String, usize>, usize)>,
    }

    impl crate::plugin::PolicySource for Scripted {
        fn kind(&self) -> SourceKind {
            SourceKind::Url
        }
        fn feature(&self) -> Option<fastwaf_core::Feature> {
            Some(fastwaf_core::Feature::OpenapiRemoteSources)
        }
        fn fetch<'a>(
            &'a self,
            _spec: &'a SourceSpec,
            ctx: &'a SourceCtx,
        ) -> fastwaf_core::BoxFut<'a, Result<FetchedDocument, SourceError>> {
            Box::pin(async move {
                self.calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.seen_previous
                    .lock()
                    .unwrap()
                    .push(ctx.previous.is_some());
                let ns = ctx.policy.namespace.clone();
                {
                    let mut r = self.running.lock().unwrap();
                    *r.0.entry(ns.clone()).or_default() += 1;
                    r.1 += 1;
                    let mut p = self.peak.lock().unwrap();
                    let n = r.0[&ns];
                    let e = p.0.entry(ns.clone()).or_default();
                    *e = (*e).max(n);
                    p.1 = p.1.max(r.1);
                }
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                {
                    let mut r = self.running.lock().unwrap();
                    *r.0.get_mut(&ns).unwrap() -= 1;
                    r.1 -= 1;
                }
                let text = {
                    let mut a = self.answers.lock().unwrap();
                    if a.is_empty() { Ok(SPEC) } else { a.remove(0) }
                }?;
                Ok(FetchedDocument {
                    bytes: bytes::Bytes::from_static(text.as_bytes()),
                    media_type: Some("application/json".into()),
                    digest: Digest::sha256(text.as_bytes()),
                    origin: "url:https://specs.example.com/a.json".into(),
                    fetched_at: crate::now(),
                    version: Some("\"v1\"".into()),
                    verified_by: None,
                })
            })
        }
        fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
            Some(self.refresh.unwrap_or(Duration::from_secs(300)))
        }
        fn keeps_last_good(&self) -> bool {
            true
        }
        fn authorize<'a>(
            &'a self,
            _spec: &'a SourceSpec,
            _ctx: &'a SourceCtx,
        ) -> fastwaf_core::BoxFut<'a, Result<(), SourceError>> {
            let deny = self.deny.load(std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move {
                if deny {
                    Err(SourceError::NotPermitted("secret no longer allowed".into()))
                } else {
                    Ok(())
                }
            })
        }
    }

    fn url_spec() -> SourceSpec {
        url_spec_at("https://specs.example.com/a.json")
    }

    fn url_spec_at(url: &str) -> SourceSpec {
        SourceSpec::from_openapi(&OpenApiSourceSpec {
            name: "orders".into(),
            url: Some(crate::crd::UrlSourceSpec {
                url: url.into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap()
    }

    fn resolver_with(src: &Arc<Scripted>) -> Resolver {
        let mut plugins = ControllerPlugins::community("/nonexistent");
        plugins.sources.push(src.clone());
        Resolver::new(plugins, small_rules(), SourceLimits::default())
    }

    async fn settle(r: &mut Resolver) {
        r.wait_for_fetches(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn remote_sources_keep_the_last_good_document_per_namespace() {
        let src = Arc::new(Scripted {
            answers: Mutex::new(vec![
                Ok(SPEC),
                Err(SourceError::Fetch("connection refused".into())),
                Ok(SPEC),
                Err(SourceError::NotPermitted("secret not allowed".into())),
            ]),
            ..Default::default()
        });
        let mut r = resolver_with(&src);
        let shop = PolicyKey::new("shop", "orders");
        let spec = url_spec();
        let key = remote_key(&spec, "shop");
        let calls = || src.calls.load(std::sync::atomic::Ordering::Relaxed);

        let e = r.fetch(&spec, &shop, &env()).await.unwrap_err();
        assert!(e.to_string().contains("in progress"), "{e}");
        assert!(r.fetches_started());
        settle(&mut r).await;
        let doc = r.fetch(&spec, &shop, &env()).await.unwrap();
        assert_eq!(calls(), 1);
        let st = r.source_status(&spec, "shop").unwrap();
        assert!(st.last_error.is_none() && st.next_at.is_some());
        assert!(r.next_remote_due().is_some());

        r.fetch(&spec, &shop, &env()).await.unwrap();
        settle(&mut r).await;
        assert_eq!(calls(), 1, "not fetched again before the refresh is due");

        r.remote.get_mut(&key).unwrap().next_attempt = Instant::now();
        r.fetch(&spec, &shop, &env()).await.unwrap();
        settle(&mut r).await;
        let stale = r.fetch(&spec, &shop, &env()).await.unwrap();
        assert_eq!(stale.digest, doc.digest, "the last good document serves");
        assert_eq!(calls(), 2);
        let st = r.source_status(&spec, "shop").unwrap();
        assert!(st.last_error.unwrap().contains("connection refused"));
        let wait = r.remote[&key].next_attempt - Instant::now();
        assert!(wait <= FIRST_BACKOFF + FIRST_BACKOFF / 10, "{wait:?}");

        let other = PolicyKey::new("payments", "orders");
        assert!(r.fetch(&spec, &other, &env()).await.is_err());
        settle(&mut r).await;
        r.fetch(&spec, &other, &env()).await.unwrap();
        assert_eq!(calls(), 3, "another namespace never shares the cached copy");
        assert!(
            r.source_status(&spec, "payments")
                .unwrap()
                .last_error
                .is_none()
        );

        r.remote.get_mut(&key).unwrap().next_attempt = Instant::now();
        r.fetch(&spec, &shop, &env()).await.unwrap();
        settle(&mut r).await;
        let e = r.fetch(&spec, &shop, &env()).await.unwrap_err();
        assert!(matches!(e, SourceError::NotPermitted(_)), "{e}");
        assert!(
            !r.docs.contains_key(&key),
            "NotPermitted drops the cached copy"
        );
        let e = r.fetch(&spec, &shop, &env()).await.unwrap_err();
        assert!(matches!(e, SourceError::NotPermitted(_)), "{e}");
        settle(&mut r).await;
        assert_eq!(calls(), 4, "the error is kept until the retry is due");
        assert_eq!(
            *src.seen_previous.lock().unwrap(),
            vec![false, true, false, true],
            "the last good document is offered for revalidation"
        );
        let (counts, seconds) = r.take_fetch_counts();
        assert!(counts.contains(&(("url", "error"), 2)), "{counts:?}");
        assert!(counts.contains(&(("url", "ok"), 2)), "{counts:?}");
        assert_eq!(seconds.len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_remote_sources_do_not_hold_the_pass() {
        let src = Arc::new(Scripted {
            delay: Duration::from_secs(60),
            ..Default::default()
        });
        let mut r = resolver_with(&src);
        r.begin(&HashSet::new());
        let started = tokio::time::Instant::now();
        for ns in ["t1", "t2", "t3", "t4", "t5", "t6"] {
            for i in 0..4 {
                let spec = url_spec_at(&format!("https://slow.example.com/{i}.json"));
                assert!(
                    r.fetch(&spec, &PolicyKey::new(ns, "p"), &env())
                        .await
                        .is_err()
                );
            }
        }
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the pass did not wait"
        );
        r.wait_for_fetches(PASS_FETCH_WAIT).await;
        assert!(started.elapsed() <= PASS_FETCH_WAIT + Duration::from_millis(100));
        tokio::time::sleep(Duration::from_secs(600)).await;
        settle(&mut r).await;
        let peak = src.peak.lock().unwrap().clone();
        assert!(peak.1 <= MAX_REMOTE_FETCHES, "{peak:?}");
        assert!(
            peak.0
                .values()
                .all(|n| *n <= MAX_REMOTE_FETCHES_PER_NAMESPACE),
            "{peak:?}"
        );
        assert_eq!(src.calls.load(std::sync::atomic::Ordering::Relaxed), 24);
        let spec = url_spec_at("https://slow.example.com/0.json");
        assert!(
            r.fetch(&spec, &PolicyKey::new("t6", "p"), &env())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn remote_documents_leave_with_their_policies_and_stay_within_quota() {
        let src = Arc::new(Scripted::default());
        let mut r = resolver_with(&src);
        let shop = PolicyKey::new("shop", "orders");
        r.begin(&HashSet::new());
        let a = url_spec_at("https://specs.example.com/a.json");
        let b = url_spec_at("https://specs.example.com/b.json");
        let _ = r.fetch(&a, &shop, &env()).await;
        settle(&mut r).await;
        assert!(r.fetch(&a, &shop, &env()).await.is_ok());

        r.remote_quota = (SPEC.len() as u64 + 10, u64::MAX);
        let _ = r.fetch(&b, &shop, &env()).await;
        settle(&mut r).await;
        let e = r.fetch(&b, &shop, &env()).await.unwrap_err();
        assert!(e.to_string().contains("would exceed"), "{e}");
        let other = PolicyKey::new("payments", "orders");
        let _ = r.fetch(&b, &other, &env()).await;
        settle(&mut r).await;
        assert!(
            r.fetch(&b, &other, &env()).await.is_ok(),
            "quota is per namespace"
        );

        r.begin(&HashSet::new());
        let _ = r.fetch(&a, &shop, &env()).await;
        r.begin(&HashSet::new());
        assert!(r.docs.contains_key(&remote_key(&a, "shop")), "still used");
        assert!(!r.docs.contains_key(&remote_key(&b, "payments")));
        r.begin(&HashSet::new());
        assert!(
            r.remote.is_empty() && r.docs.is_empty(),
            "nothing references them"
        );

        r.remote_quota = (u64::MAX, u64::MAX);
        for i in 0..MAX_REMOTE_SOURCES_PER_NAMESPACE {
            let spec = url_spec_at(&format!("https://specs.example.com/{i}.json"));
            let _ = r.fetch(&spec, &shop, &env()).await;
        }
        let spec = url_spec_at("https://specs.example.com/one-more.json");
        let e = r.fetch(&spec, &shop, &env()).await.unwrap_err();
        assert!(e.to_string().contains("remote sources"), "{e}");
        settle(&mut r).await;
    }

    #[tokio::test]
    async fn cached_remote_documents_recheck_access_and_refresh_is_capped() {
        let src = Arc::new(Scripted {
            refresh: Some(Duration::from_secs(100 * 365 * 24 * 3600)),
            ..Default::default()
        });
        let mut r = resolver_with(&src);
        let shop = PolicyKey::new("shop", "orders");
        let spec = url_spec();
        let key = remote_key(&spec, "shop");
        let _ = r.fetch(&spec, &shop, &env()).await;
        settle(&mut r).await;
        assert!(r.fetch(&spec, &shop, &env()).await.is_ok());
        let wait = r.remote[&key].next_attempt - Instant::now();
        assert!(wait <= MAX_REFRESH + MAX_REFRESH / 10, "{wait:?}");

        src.deny.store(true, std::sync::atomic::Ordering::Relaxed);
        let e = r.fetch(&spec, &shop, &env()).await.unwrap_err();
        assert!(matches!(e, SourceError::NotPermitted(_)), "{e}");
        assert!(
            !r.docs.contains_key(&key),
            "a revoked reader loses the cached copy"
        );
        assert_eq!(src.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn backoff_and_jitter_are_bounded() {
        assert_eq!(backoff(1), FIRST_BACKOFF);
        assert_eq!(backoff(2), FIRST_BACKOFF * 2);
        assert_eq!(backoff(40), MAX_BACKOFF);
        for i in 0..50 {
            let d = with_jitter(Duration::from_secs(100), &format!("k{i}"));
            assert!(
                d >= Duration::from_secs(100) && d < Duration::from_secs(110),
                "{d:?}"
            );
        }
        assert_eq!(
            with_jitter(Duration::from_millis(5), "k"),
            Duration::from_millis(5)
        );
    }
}
