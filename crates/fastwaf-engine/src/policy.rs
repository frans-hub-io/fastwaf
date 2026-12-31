//! `CompiledPolicy` and `compile_policy` (contract §4.3).
//!
//! Compiles limits, normalization and body settings, static rules ([`StaticMatcher`]), virtual
//! patches ([`CompiledRules`]), the signature rule set shared by `RULESET` digest with the
//! policy's filtered view ([`CompiledRuleSet`]), the positive model ([`CompiledApi`]),
//! exclusions ([`ExclusionIndex`]), the plugins of `extensions` (detectors, response
//! processors, request guards, limit keys and message inspectors) and the rate limiters of
//! `rateLimits` ([`crate::ratelimit`]).
//!
//! Detectors for `match: {detect: <id>}` rules are the registry's detectors plus the built-in
//! `sqli` and `xss` ([`fastwaf_rules::builtin_detectors`]) for ids the registry does not
//! provide. Rules of a `RULESET` that fail to compile are dropped with warnings (the set comes
//! from the transpiler, which lists them); a virtual patch that fails to compile fails the
//! policy.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledCallerVerifier, CompiledDetector, CompiledGuard, CompiledLimitKeyer,
    CompiledLimiter, CompiledMessageInspector, CompiledResponseProcessor, Detector, Diagnostic,
    Digest, LimiterBackend, MediaRange, PluginContext, PluginObject, PluginRegistry, Severity,
};
use fastwaf_ir::{ApiModel, CanonicalJson, ExtensionIr, PatchStage, PolicyIr, ResponseIr, RuleSet};
use fastwaf_rules::bounded::StopFn;
use fastwaf_rules::{
    CompiledRuleSet as RulesSet, CompiledScope, RuleFilter, RuleSelection, builtin_detectors,
};

use crate::api::CompiledApi;
pub use crate::exclusions::ExclusionIndex;
use crate::ratelimit::LocalLimiterBackend;
use crate::schema::PatternLimits;
pub use crate::statics::StaticMatcher;

/// Compile limits (contract §4.4 defaults, plus the engine's validator budgets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    /// Per pattern `regex` `size_limit` (1 MiB).
    pub pattern_size_limit: usize,
    /// Per pattern `regex` `dfa_size_limit` (2 MiB).
    pub pattern_dfa_size_limit: usize,
    /// Whole rule set compiled size (64 MiB).
    pub rule_set_size_limit: usize,
    /// `fancy-regex` backtrack limit (10 000).
    pub backtrack_limit: usize,
    /// Live schema instances per validation pass.
    pub max_schema_instances: u32,
    /// Bytes of one JSON number in a request body.
    pub max_number_bytes: u32,
    /// Bytes captured for `uniqueItems` per request body.
    pub unique_items_bytes: usize,
    /// Violations recorded with a pointer per request (all are counted).
    pub max_violations: u32,
    /// Bytes of one line of an NDJSON body (1 MiB).
    pub max_ndjson_line_bytes: usize,
    /// Keys one local rate limit tracks before it evicts the least recently seen (65 536, or
    /// [`crate::ratelimit::set_max_keys_per_limit`]).
    pub rate_limit_max_keys: usize,
}

impl Default for CompileLimits {
    fn default() -> Self {
        CompileLimits {
            pattern_size_limit: 1024 * 1024,
            pattern_dfa_size_limit: 2 * 1024 * 1024,
            rule_set_size_limit: 64 * 1024 * 1024,
            backtrack_limit: 10_000,
            max_schema_instances: 4096,
            max_number_bytes: 256,
            unique_items_bytes: 1024 * 1024,
            max_violations: 32,
            max_ndjson_line_bytes: 1024 * 1024,
            rate_limit_max_keys: crate::ratelimit::max_keys_per_limit(),
        }
    }
}

impl CompileLimits {
    pub(crate) fn pattern_limits(&self) -> PatternLimits {
        PatternLimits {
            size_limit: self.pattern_size_limit,
            dfa_size_limit: self.pattern_dfa_size_limit,
        }
    }

    /// The rule compiler's limits for these compile limits.
    pub fn rule_limits(&self) -> fastwaf_rules::CompileLimits {
        fastwaf_rules::CompileLimits {
            regex_size_limit: self.pattern_size_limit,
            regex_dfa_size_limit: self.pattern_dfa_size_limit,
            max_compiled_bytes: self.rule_set_size_limit,
            backtrack_limit: self.backtrack_limit,
            ..fastwaf_rules::CompileLimits::default()
        }
    }
}

type ApiEntry = (Arc<CompiledApi>, Arc<[Diagnostic]>);
type RuleSetEntry = (Arc<RulesSet>, Arc<[Diagnostic]>);

/// The snapshot objects a policy refers to, by digest. The `CompiledApi` cache shares one
/// compiled positive model between policies that reference the same `ApiModel`.
#[derive(Default)]
pub struct ObjectStore {
    api_models: HashMap<Digest, Arc<ApiModel>>,
    rule_sets: HashMap<Digest, Arc<RuleSet>>,
    extensions: HashMap<Digest, Arc<ExtensionIr>>,
    compiled_apis: Mutex<HashMap<Digest, ApiEntry>>,
    compiled_rule_sets: Mutex<HashMap<Digest, RuleSetEntry>>,
}

impl fmt::Debug for ObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStore")
            .field("api_models", &self.api_models.len())
            .field("rule_sets", &self.rule_sets.len())
            .finish()
    }
}

impl ObjectStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an `API_MODEL` object under its digest.
    pub fn insert_api_model(&mut self, digest: Digest, model: ApiModel) {
        self.api_models.insert(digest, Arc::new(model));
    }

    /// Adds an `API_MODEL` object and returns its canonical digest.
    pub fn add_api_model(&mut self, model: ApiModel) -> Result<Digest, Diagnostic> {
        let digest = model
            .digest()
            .map_err(|e| Diagnostic::error(codes::IR_INVALID, e.to_string()))?;
        self.insert_api_model(digest, model);
        Ok(digest)
    }

    /// Adds a `RULESET` object under its digest.
    pub fn insert_rule_set(&mut self, digest: Digest, rules: RuleSet) {
        self.rule_sets.insert(digest, Arc::new(rules));
    }

    /// The `API_MODEL` with this digest.
    pub fn api_model(&self, digest: &Digest) -> Option<&Arc<ApiModel>> {
        self.api_models.get(digest)
    }

    /// Adds a `RULESET` object and returns its canonical digest.
    pub fn add_rule_set(&mut self, rules: RuleSet) -> Result<Digest, Diagnostic> {
        let digest = rules
            .digest()
            .map_err(|e| Diagnostic::error(codes::IR_INVALID, e.to_string()))?;
        self.insert_rule_set(digest, rules);
        Ok(digest)
    }

    /// The `RULESET` with this digest.
    pub fn rule_set(&self, digest: &Digest) -> Option<&Arc<RuleSet>> {
        self.rule_sets.get(digest)
    }

    /// Adds an `EXTENSION` object under its digest.
    pub fn insert_extension(&mut self, digest: Digest, extension: ExtensionIr) {
        self.extensions.insert(digest, Arc::new(extension));
    }

    /// The `EXTENSION` with this digest.
    pub fn extension(&self, digest: &Digest) -> Option<&Arc<ExtensionIr>> {
        self.extensions.get(digest)
    }

    /// Takes over the compiled rule set and positive model of a policy that is already in use, so
    /// that a policy compiled later shares them instead of compiling its own copy. A policy
    /// compiled with other limits is left out, and so are objects that `wanted` refuses.
    pub fn reuse(
        &mut self,
        policy: &CompiledPolicy,
        limits: &CompileLimits,
        wanted: impl Fn(&Digest) -> bool,
    ) {
        let same = CompileLimits {
            rate_limit_max_keys: limits.rate_limit_max_keys,
            ..policy.limits.clone()
        };
        if same != *limits {
            return;
        }
        let (rules, api) = &policy.shared_warnings;
        if let (Some(set), Ok(cache)) = (
            policy.signatures.rule_set(),
            self.compiled_rule_sets.get_mut(),
        ) && wanted(&policy.ir.signatures.rule_set)
        {
            cache
                .entry(policy.ir.signatures.rule_set)
                .or_insert_with(|| (Arc::clone(set), Arc::clone(rules)));
        }
        if let (Some(digest), Some(model), Ok(cache)) =
            (policy.ir.api, &policy.api, self.compiled_apis.get_mut())
            && wanted(&digest)
        {
            cache
                .entry(digest)
                .or_insert_with(|| (Arc::clone(model), Arc::clone(api)));
        }
    }

    /// Whether the compiled form of this `RULESET` or `API_MODEL` is at hand, so the object itself
    /// is not needed.
    pub fn is_compiled(&self, digest: &Digest) -> bool {
        self.compiled_rule_sets
            .lock()
            .is_ok_and(|c| c.contains_key(digest))
            || self
                .compiled_apis
                .lock()
                .is_ok_and(|c| c.contains_key(digest))
    }

    /// The compiled `RULESET`, compiled once per digest and shared by every policy that uses
    /// it. The cache assumes one detector registry per process.
    fn compiled_rule_set(
        &self,
        digest: &Digest,
        detectors: &[Arc<dyn Detector>],
        limits: &CompileLimits,
    ) -> Option<Result<RuleSetEntry, Vec<Diagnostic>>> {
        if let Ok(cache) = self.compiled_rule_sets.lock()
            && let Some(hit) = cache.get(digest)
        {
            return Some(Ok(hit.clone()));
        }
        let set = self.rule_sets.get(digest)?;
        match RulesSet::compile(set, detectors, &limits.rule_limits()) {
            Ok(out) => {
                let diags = out
                    .diagnostics
                    .into_iter()
                    .map(|mut d| {
                        d.severity = Severity::Warning;
                        d
                    })
                    .collect();
                let entry = (Arc::new(out.rule_set), diags);
                if let Ok(mut cache) = self.compiled_rule_sets.lock() {
                    cache.insert(*digest, entry.clone());
                }
                Some(Ok(entry))
            }
            Err(e) => Some(Err(e.diagnostics)),
        }
    }

    fn compiled_api(&self, digest: &Digest, limits: &CompileLimits) -> Option<ApiEntry> {
        if let Ok(cache) = self.compiled_apis.lock()
            && let Some(hit) = cache.get(digest)
        {
            return Some(hit.clone());
        }
        let model = self.api_models.get(digest)?;
        let mut diags = model.validate();
        if !diags.iter().any(Diagnostic::is_error) {
            let api = CompiledApi::compile(model, limits.pattern_limits(), &mut diags);
            let entry: ApiEntry = (Arc::new(api), diags.into());
            if let Ok(mut cache) = self.compiled_apis.lock() {
                cache.insert(*digest, entry.clone());
            }
            return Some(entry);
        }
        Some((
            Arc::new(CompiledApi::compile(
                &ApiModel::default(),
                limits.pattern_limits(),
                &mut Vec::new(),
            )),
            diags.into(),
        ))
    }
}

/// The signature rule set of a policy (steps 5 and 7): the compiled set, shared by `RULESET`
/// digest between policies, and this policy's filtered view (paranoia, families, disabled ids).
#[derive(Clone, Debug, Default)]
pub struct CompiledRuleSet {
    set: Option<Arc<RulesSet>>,
    selection: Option<RuleSelection>,
}

impl CompiledRuleSet {
    /// A view of `set` filtered by `filter`.
    pub fn new(set: Arc<RulesSet>, filter: &RuleFilter) -> Self {
        let selection = set.select(filter);
        CompiledRuleSet {
            set: Some(set),
            selection: Some(selection),
        }
    }

    /// The shared compiled set.
    pub fn rule_set(&self) -> Option<&Arc<RulesSet>> {
        self.set.as_ref()
    }

    /// The filtered view.
    pub fn selection(&self) -> Option<&RuleSelection> {
        self.selection.as_ref()
    }

    /// Number of active rules in the view.
    pub fn len(&self) -> usize {
        self.selection
            .as_ref()
            .map_or(0, RuleSelection::active_count)
    }

    /// True when no rule is active.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Tags of a rule of the set.
    pub fn tags(&self, id: &str) -> Option<&[String]> {
        self.set.as_ref()?.rule(id).map(|r| r.tags)
    }
}

/// One virtual patch's metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchInfo {
    /// Patch id.
    pub id: String,
    /// Rule id the patch's findings carry.
    pub rule_id: String,
    /// Stage.
    pub stage: PatchStage,
    /// Expiry.
    pub expires: Option<DateTime<Utc>>,
}

/// Compiled native rules: virtual patches (step 2 on head fields, and on body fields at the
/// end of the body), evaluated with their own `ScanState`.
#[derive(Debug, Default)]
pub struct CompiledRules {
    set: Option<RulesSet>,
    selection: Option<RuleSelection>,
    patches: Vec<PatchInfo>,
    /// Rule ids of the patches with a scope, and the compiled scopes.
    scopes: Vec<(String, CompiledScope)>,
}

impl CompiledRules {
    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        self.patches.len()
    }

    /// True when there are no rules.
    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }

    /// The compiled set and the all-rules selection.
    pub fn parts(&self) -> Option<(&RulesSet, &RuleSelection)> {
        Some((self.set.as_ref()?, self.selection.as_ref()?))
    }

    /// The patch whose rule has this id.
    pub fn patch(&self, rule_id: &str) -> Option<&PatchInfo> {
        self.patches.iter().find(|p| p.rule_id == rule_id)
    }

    /// Every patch.
    pub fn patches(&self) -> &[PatchInfo] {
        &self.patches
    }

    /// True when some patch has a scope.
    pub fn has_scopes(&self) -> bool {
        !self.scopes.is_empty()
    }

    /// The selection for one request: the all-rules selection without the patches whose
    /// scope the request does not match (`methods`: the request method, then method-override
    /// header values; `paths`: the normalized path, then its alternate form). `None` when every
    /// patch applies.
    /// Once `stop` returns true every further patch stays on.
    pub fn scoped_selection(
        &self,
        methods: &[&[u8]],
        paths: &[&str],
        stop: StopFn<'_>,
    ) -> Option<RuleSelection> {
        let (set, base) = self.parts()?;
        let mut out: Option<RuleSelection> = None;
        for (id, scope) in &self.scopes {
            if !scope.matches_until(methods, paths, stop) {
                out.get_or_insert_with(|| base.clone()).deactivate(set, id);
            }
        }
        out
    }

    /// Tags of a patch rule.
    pub fn tags(&self, id: &str) -> Option<&[String]> {
        self.set.as_ref()?.rule(id).map(|r| r.tags)
    }
}

/// Which gateway phases the policy needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseNeeds {
    /// Request body (always true: limits, well-formedness and free text need it).
    pub request_body: bool,
    /// Response headers: a response processor, or a guard that learns from responses.
    pub response_headers: bool,
    /// Response body.
    pub response_body: bool,
}

/// A policy compiled for the data plane.
pub struct CompiledPolicy {
    /// Digest of the `PolicyIr` (canonical JSON).
    pub digest: Digest,
    /// The IR (audit: origins, mode).
    pub ir: Arc<PolicyIr>,
    /// Static rules.
    pub statics: StaticMatcher,
    /// Body `Content-Type` ranges accepted when no OpenAPI operation declares the body's types
    /// (`body.allowedContentTypes`, or the built-in list when that is empty).
    pub allowed_content_types: Vec<MediaRange>,
    /// Virtual patches.
    pub patches: Arc<CompiledRules>,
    /// Positive model, shared by `ApiModel` digest.
    pub api: Option<Arc<CompiledApi>>,
    /// Signatures: the shared rule set and this policy's filtered view.
    pub signatures: Arc<CompiledRuleSet>,
    /// Exclusions.
    pub exclusions: ExclusionIndex,
    /// Body-level detector plugins compiled from `extensions` (called at step 7 for bodies of
    /// the media types they claim).
    pub detectors: Vec<Box<dyn CompiledDetector>>,
    /// Rate limiters, one per `ir.rate_limits` entry and in the same order (step 3).
    pub limiters: Vec<Box<dyn CompiledLimiter>>,
    /// Per `ir.rate_limits` entry: true when an operation names it in `x-fastwaf-rate-limit`.
    /// Such a limit counts only the requests of the operations that name it, each operation
    /// on its own, after route matching; it is not checked at step 3.
    pub op_scoped: Vec<bool>,
    /// Per operation of `api` (same index): the `ir.rate_limits` index its
    /// `x-fastwaf-rate-limit` names.
    pub op_limits: Vec<Option<usize>>,
    /// Request guards, checked before the rate limits.
    pub guards: Vec<Box<dyn CompiledGuard>>,
    /// Reads the caller from the token of a request.
    pub caller: Option<Box<dyn CompiledCallerVerifier>>,
    /// Identity keys for rate limits.
    pub limit_keyers: Vec<Box<dyn CompiledLimitKeyer>>,
    /// Message inspectors.
    pub message_inspectors: Vec<Box<dyn CompiledMessageInspector>>,
    /// Response processors.
    pub response: Vec<Box<dyn CompiledResponseProcessor>>,
    /// Whether the head must be kept past the request headers: a plugin sees it later.
    pub keep_head: bool,
    /// Delivery and limits of response bodies, and the media ranges that are inspected.
    pub response_body: Option<(ResponseIr, Vec<MediaRange>)>,
    /// Phase needs.
    pub needs: PhaseNeeds,
    /// Compile limits in force (validator budgets used at request time).
    pub limits: CompileLimits,
    /// Warnings from compiling (route conflicts, dropped patterns).
    pub warnings: Vec<Diagnostic>,
    /// The part of `warnings` that belongs to the shared rule set and to the shared positive
    /// model, for a policy that takes them over ([`ObjectStore::reuse`]).
    shared_warnings: (Arc<[Diagnostic]>, Arc<[Diagnostic]>),
}

impl fmt::Debug for CompiledPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledPolicy")
            .field("digest", &self.digest)
            .field("mode", &self.ir.mode)
            .field("api", &self.api)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// The detectors `match: {detect: <id>}` rules can use: the registry's, plus the built-in
/// `sqli` and `xss` for ids the registry does not provide.
pub fn rule_detectors(registry: &PluginRegistry) -> Vec<Arc<dyn Detector>> {
    let mut out: Vec<Arc<dyn Detector>> = registry.detectors.clone();
    for d in builtin_detectors() {
        if !out.iter().any(|x| x.id() == d.id()) {
            out.push(d);
        }
    }
    out
}

fn compile_patches(
    ir: &PolicyIr,
    detectors: &[Arc<dyn Detector>],
    limits: &CompileLimits,
    now: DateTime<Utc>,
    diags: &mut Vec<Diagnostic>,
) -> CompiledRules {
    let mut rules = Vec::new();
    let mut patches = Vec::new();
    let mut origin = Vec::new();
    let mut scopes = Vec::new();
    let mut scope_failed = false;
    let rule_limits = limits.rule_limits();
    for (i, p) in ir.virtual_patches.iter().enumerate() {
        if p.expires.is_some_and(|e| e <= now) {
            diags.push(
                Diagnostic::warning(
                    codes::POLICY_PATCH_EXPIRED,
                    format!("virtual patch {} expired and is not applied", p.id),
                )
                .with_source("policy")
                .with_pointer(format!("/virtualPatches/{i}")),
            );
            continue;
        }
        let mut rule = p.rule.clone();
        if rule.id.is_empty() {
            rule.id = p.id.clone();
        }
        if let Some(scope) = &p.scope {
            match CompiledScope::compile(scope, &rule_limits) {
                Ok(c) => scopes.push((rule.id.clone(), c)),
                Err(errs) => {
                    scope_failed = true;
                    diags.extend(errs.into_iter().map(|(code, sub, msg)| {
                        Diagnostic::error(code, msg)
                            .with_source("policy")
                            .with_pointer(format!("/virtualPatches/{i}/scope{sub}"))
                    }));
                }
            }
        }
        patches.push(PatchInfo {
            id: p.id.clone(),
            rule_id: rule.id.clone(),
            stage: p.stage,
            expires: p.expires,
        });
        origin.push(i);
        rules.push(rule);
    }
    if rules.is_empty() || scope_failed {
        return CompiledRules::default();
    }
    let set = RuleSet {
        name: "virtual-patches".to_owned(),
        version: String::new(),
        rules,
    };
    let remap = |mut d: Diagnostic| {
        if let Some(ptr) = d.pointer.take() {
            let mut parts = ptr.splitn(4, '/');
            let _ = parts.next();
            let head = parts.next();
            let idx = parts.next().and_then(|n| n.parse::<usize>().ok());
            let rest = parts.next();
            d.pointer = Some(match (head, idx.and_then(|k| origin.get(k))) {
                (Some("rules"), Some(i)) => match rest {
                    Some(r) => format!("/virtualPatches/{i}/rule/{r}"),
                    None => format!("/virtualPatches/{i}/rule"),
                },
                _ => format!("/virtualPatches{ptr}"),
            });
        }
        d.source = Some("policy".to_owned());
        d
    };
    match RulesSet::compile(&set, detectors, &rule_limits) {
        Ok(out) => {
            let rejected: Vec<Diagnostic> = out.diagnostics.into_iter().map(remap).collect();
            let failed = rejected.iter().any(Diagnostic::is_error);
            diags.extend(rejected);
            if failed {
                return CompiledRules::default();
            }
            let selection = out.rule_set.select(&RuleFilter::paranoia(u8::MAX, u8::MAX));
            CompiledRules {
                set: Some(out.rule_set),
                selection: Some(selection),
                patches,
                scopes,
            }
        }
        Err(e) => {
            diags.extend(e.diagnostics.into_iter().map(remap));
            CompiledRules::default()
        }
    }
}

/// The compiled plugins of `extensions`.
#[derive(Default)]
struct Extensions {
    detectors: Vec<Box<dyn CompiledDetector>>,
    response: Vec<Box<dyn CompiledResponseProcessor>>,
    guards: Vec<Box<dyn CompiledGuard>>,
    callers: Vec<Box<dyn CompiledCallerVerifier>>,
    limit_keyers: Vec<Box<dyn CompiledLimitKeyer>>,
    message_inspectors: Vec<Box<dyn CompiledMessageInspector>>,
}

fn compile_extensions(
    ir: &PolicyIr,
    objects: &ObjectStore,
    registry: &PluginRegistry,
    diags: &mut Vec<Diagnostic>,
) -> Extensions {
    let mut out = Extensions::default();
    if ir.extensions.is_empty() {
        return out;
    }
    let known: Vec<String> = registry.plugin_ids().into_iter().map(|p| p.id).collect();
    let mut present: Vec<PluginObject<'_>> = Vec::with_capacity(ir.extensions.len());
    for (i, ext) in ir.extensions.iter().enumerate() {
        let ptr = format!("/extensions/{i}");
        if !known.contains(&ext.plugin) {
            diags.push(
                Diagnostic::error(
                    codes::DATAPLANE_MISSING_PLUGIN,
                    format!("plugin {} is not registered in this data plane", ext.plugin),
                )
                .with_source("policy")
                .with_pointer(ptr),
            );
            continue;
        }
        match objects.extension(&ext.digest) {
            Some(obj) => present.push(PluginObject {
                plugin: &ext.plugin,
                digest: &ext.digest,
                config: &obj.config,
            }),
            None if !is_exporter(registry, &ext.plugin) => diags.push(
                Diagnostic::error(
                    codes::POLICY_MISSING_OBJECT,
                    format!("EXTENSION {} is not in the snapshot", ext.digest),
                )
                .with_source("policy")
                .with_pointer(ptr),
            ),
            None => {}
        }
    }
    fn keep<T: ?Sized>(
        r: Result<Box<T>, CompileError>,
        plugin: &str,
        into: &mut Vec<Box<T>>,
        diags: &mut Vec<Diagnostic>,
    ) {
        match r {
            Ok(c) => into.push(c),
            Err(e) => diags.extend(e.diagnostics.into_iter().map(|d| {
                let d = d.with_source("policy");
                if d.pointer.is_some() {
                    d
                } else {
                    d.with_pointer(format!("/extensions/{plugin}"))
                }
            })),
        }
    }
    let scope = scope_of(ir);
    for object in &present {
        let id = object.plugin;
        let cx = PluginContext {
            object: *object,
            objects: &present,
            scope: &scope,
            usage: registry.usage.as_ref(),
            secrets: registry.secrets.as_ref(),
        };
        if let Some(d) = registry.detector(id) {
            keep(d.compile(object.config), id, &mut out.detectors, diags);
        }
        for p in registry.response_processors.iter().filter(|p| p.id() == id) {
            keep(p.compile(&cx), id, &mut out.response, diags);
        }
        for p in registry.guards.iter().filter(|p| p.id() == id) {
            keep(p.compile(&cx), id, &mut out.guards, diags);
        }
        for p in registry.callers.iter().filter(|p| p.id() == id) {
            keep(p.compile(&cx), id, &mut out.callers, diags);
        }
        for p in registry.limit_keyers.iter().filter(|p| p.id() == id) {
            keep(p.compile(&cx), id, &mut out.limit_keyers, diags);
        }
        for p in registry.message_inspectors.iter().filter(|p| p.id() == id) {
            keep(p.compile(&cx), id, &mut out.message_inspectors, diags);
        }
    }
    out
}

/// The most specific policy: what counters of equal names belong to.
fn scope_of(ir: &PolicyIr) -> String {
    ir.origins
        .first()
        .map_or_else(|| "-".to_owned(), |o| o.key.to_string())
}

fn is_exporter(registry: &PluginRegistry, id: &str) -> bool {
    registry.exporters.iter().any(|p| p.id() == id)
        || registry.limiter_backends.iter().any(|p| p.id() == id)
}

/// Compiles `rateLimits` with the backend `rateLimitOptions` names, else with the registry's
/// `local` backend, or the built-in [`LocalLimiterBackend`] when the registry has none.
fn compile_limiters(
    ir: &PolicyIr,
    registry: &PluginRegistry,
    limits: &CompileLimits,
    diags: &mut Vec<Diagnostic>,
) -> Vec<Box<dyn CompiledLimiter>> {
    if ir.rate_limits.is_empty() {
        return Vec::new();
    }
    let builtin: Arc<dyn LimiterBackend> =
        Arc::new(LocalLimiterBackend::new(limits.rate_limit_max_keys));
    let backend = registry
        .limiter_backend(LocalLimiterBackend::ID)
        .cloned()
        .unwrap_or(builtin);
    let scope = scope_of(ir);
    let mut out = Vec::with_capacity(ir.rate_limits.len());
    for (i, rule) in ir.rate_limits.iter().enumerate() {
        let chosen = match ir.rate_limit_options.get(&rule.name) {
            None => &backend,
            Some(o) => match registry.limiter_backend(&o.backend) {
                Some(b) => b,
                None => {
                    diags.push(
                        Diagnostic::error(
                            codes::DATAPLANE_MISSING_PLUGIN,
                            format!(
                                "rate limiter {} is not registered in this data plane",
                                o.backend
                            ),
                        )
                        .with_source("policy")
                        .with_pointer(format!("/rateLimitOptions/{}", rule.name)),
                    );
                    continue;
                }
            },
        };
        match chosen.compile_scoped(&scope, rule) {
            Ok(l) => out.push(l),
            Err(e) => diags.extend(e.diagnostics.into_iter().map(|d| {
                d.with_source("policy")
                    .with_pointer(format!("/rateLimits/{i}"))
            })),
        }
    }
    out
}

/// Resolves `x-fastwaf-rate-limit` names to `ir.rate_limits` entries. A name the policy does
/// not define is a warning (`policy.rateLimitUnknown`) and leaves the operation without a limit.
fn operation_limits(
    ir: &PolicyIr,
    api: Option<&CompiledApi>,
    diags: &mut Vec<Diagnostic>,
) -> (Vec<bool>, Vec<Option<usize>>) {
    let mut scoped = vec![false; ir.rate_limits.len()];
    let Some(api) = api else {
        return (scoped, Vec::new());
    };
    let mut reported: Vec<&str> = Vec::new();
    let per_op = api
        .operations
        .iter()
        .map(|op| {
            let name = op.rate_limit.as_deref()?;
            match ir.rate_limits.iter().position(|r| r.name == name) {
                Some(i) => {
                    scoped[i] = true;
                    Some(i)
                }
                None => {
                    if !reported.contains(&name) {
                        reported.push(name);
                        diags.push(
                            Diagnostic::warning(
                                codes::POLICY_RATE_LIMIT_UNKNOWN,
                                format!(
                                    "x-fastwaf-rate-limit of {} names rate limit {name}, which is not in rateLimits; the operation has no limit of its own",
                                    op.id
                                ),
                            )
                            .with_source("policy")
                            .with_pointer("/rateLimits"),
                        );
                    }
                    None
                }
            }
        })
        .collect();
    (scoped, per_op)
}

/// Compiles an effective policy. Errors fail the compile and return every diagnostic;
/// warnings are kept in [`CompiledPolicy::warnings`].
pub fn compile_policy(
    ir: &PolicyIr,
    objects: &ObjectStore,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<CompiledPolicy, Vec<Diagnostic>> {
    let mut diags = ir.validate();
    let digest = match ir.digest() {
        Ok(d) => d,
        Err(e) => {
            diags.push(Diagnostic::error(codes::IR_INVALID, e.to_string()).with_source("policy"));
            return Err(diags);
        }
    };
    let mut shared_warnings: (Arc<[Diagnostic]>, Arc<[Diagnostic]>) = Default::default();
    let api = match &ir.api {
        None => None,
        Some(d) => match objects.compiled_api(d, limits) {
            Some((api, api_diags)) => {
                diags.extend_from_slice(&api_diags);
                shared_warnings.1 = api_diags;
                Some(api)
            }
            None => {
                diags.push(
                    Diagnostic::error(
                        codes::POLICY_MISSING_OBJECT,
                        format!("API_MODEL {d} is not in the snapshot"),
                    )
                    .with_source("policy")
                    .with_pointer("/api"),
                );
                None
            }
        },
    };
    let detectors = rule_detectors(registry);
    let signatures = match objects.compiled_rule_set(&ir.signatures.rule_set, &detectors, limits) {
        None => {
            diags.push(
                Diagnostic::error(
                    codes::POLICY_MISSING_OBJECT,
                    format!("RULESET {} is not in the snapshot", ir.signatures.rule_set),
                )
                .with_source("policy")
                .with_pointer("/signatures/ruleSet"),
            );
            CompiledRuleSet::default()
        }
        Some(Err(mut errs)) => {
            diags.append(&mut errs);
            CompiledRuleSet::default()
        }
        Some(Ok((set, rule_diags))) => {
            diags.extend_from_slice(&rule_diags);
            shared_warnings.0 = rule_diags;
            let view = CompiledRuleSet::new(set, &RuleFilter::from_signature_ir(&ir.signatures));
            for id in view
                .selection()
                .map_or(&[][..], RuleSelection::unknown_disabled)
            {
                diags.push(
                    Diagnostic::warning(
                        codes::POLICY_INVALID,
                        format!("disabled rule {id} is not in the rule set"),
                    )
                    .with_source("policy")
                    .with_pointer("/signatures/disabledRules"),
                );
            }
            view
        }
    };
    let statics = StaticMatcher::compile(&ir.static_rules, limits.pattern_limits(), &mut diags);
    let allowed_content_types =
        compile_allowed_content_types(&ir.body.allowed_content_types, &mut diags);
    let patches = compile_patches(
        ir,
        &detectors,
        limits,
        DateTime::<Utc>::from(std::time::SystemTime::now()),
        &mut diags,
    );
    let known = |id: &str| {
        signatures.rule_set().is_some_and(|s| s.rule(id).is_some()) || patches.patch(id).is_some()
    };
    let exclusions = ExclusionIndex::compile(&ir.exclusions, &known, &mut diags);
    let plugins = compile_extensions(ir, objects, registry, &mut diags);
    let reads_response = plugins.response.iter().any(|p| p.needs().body);
    if reads_response && ir.response.is_none() {
        diags.push(
            Diagnostic::error(
                codes::POLICY_INVALID,
                "a response processor reads bodies, but the policy does not say whether response bodies are buffered or streamed",
            )
            .with_source("policy")
            .with_pointer("/response"),
        );
    }
    let response_body = ir.response.as_ref().map(|r| {
        (
            r.clone(),
            compile_media_ranges(
                &r.content_types,
                &DEFAULT_RESPONSE_CONTENT_TYPES,
                "/response/contentTypes",
                &mut diags,
            ),
        )
    });
    let keep_head = !plugins.response.is_empty()
        || !plugins.message_inspectors.is_empty()
        || plugins.detectors.iter().any(|d| d.decodes_bodies());
    let needs = PhaseNeeds {
        request_body: true,
        response_headers: !plugins.response.is_empty()
            || plugins
                .guards
                .iter()
                .any(|g| g.wants_outcome() || g.visits()),
        response_body: reads_response,
    };
    let limiters = compile_limiters(ir, registry, limits, &mut diags);
    let (op_scoped, op_limits) = operation_limits(ir, api.as_deref(), &mut diags);
    if diags.iter().any(|d| d.severity == Severity::Error) {
        return Err(diags);
    }
    Ok(CompiledPolicy {
        digest,
        ir: Arc::new(ir.clone()),
        statics,
        allowed_content_types,
        patches: Arc::new(patches),
        api,
        signatures: Arc::new(signatures),
        exclusions,
        detectors: plugins.detectors,
        limiters,
        op_scoped,
        op_limits,
        keep_head,
        guards: plugins.guards,
        caller: plugins.callers.into_iter().next(),
        limit_keyers: plugins.limit_keyers,
        message_inspectors: plugins.message_inspectors,
        response: plugins.response,
        response_body,
        needs,
        limits: limits.clone(),
        warnings: diags,
        shared_warnings,
    })
}

/// Response bodies inspected when `response.contentTypes` is empty.
const DEFAULT_RESPONSE_CONTENT_TYPES: [&str; 9] = [
    "text/*",
    "application/json",
    "application/*+json",
    "application/xml",
    "application/*+xml",
    "application/javascript",
    "application/x-ndjson",
    "application/x-www-form-urlencoded",
    "application/graphql-response+json",
];

/// Parses `body.allowedContentTypes` (the built-in list when empty). A value that is not a media
/// range is an error diagnostic.
fn compile_allowed_content_types(
    values: &[String],
    diags: &mut Vec<Diagnostic>,
) -> Vec<MediaRange> {
    compile_media_ranges(
        values,
        &crate::normalize::DEFAULT_ALLOWED_CONTENT_TYPES,
        "/body/allowedContentTypes",
        diags,
    )
}

fn compile_media_ranges(
    values: &[String],
    default: &[&str],
    pointer: &str,
    diags: &mut Vec<Diagnostic>,
) -> Vec<MediaRange> {
    if values.is_empty() {
        return default
            .iter()
            .filter_map(|v| MediaRange::parse(v).ok())
            .collect();
    }
    let mut out = Vec::with_capacity(values.len());
    for (i, v) in values.iter().enumerate() {
        match MediaRange::parse(&v.to_ascii_lowercase()) {
            Ok(r) => out.push(r),
            Err(_) => diags.push(
                Diagnostic::error(codes::POLICY_INVALID, format!("{v:?} is not a media range"))
                    .with_source("policy")
                    .with_pointer(format!("{pointer}/{i}")),
            ),
        }
    }
    out
}
