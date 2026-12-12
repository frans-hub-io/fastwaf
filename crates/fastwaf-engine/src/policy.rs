//! `CompiledPolicy` and `compile_policy` (contract §4.3).
//!
//! Night 1 compiles the parts that exist: limits, normalization, body settings, the positive
//! model ([`CompiledApi`]). Static rules, virtual patches, signatures, exclusions, detectors,
//! limiters and response processors are typed placeholders that night 2 fills without
//! changing this surface.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompiledDetector, CompiledLimiter, CompiledResponseProcessor, Diagnostic, Digest,
    PluginRegistry, Severity,
};
use fastwaf_ir::{ApiModel, CanonicalJson, PolicyIr, RuleSet};

use crate::api::CompiledApi;
use crate::schema::PatternLimits;

/// Compile limits (contract §4.4 defaults, plus the engine's validator budgets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    /// Per pattern `regex` `size_limit` (1 MiB).
    pub pattern_size_limit: usize,
    /// Per pattern `regex` `dfa_size_limit` (2 MiB).
    pub pattern_dfa_size_limit: usize,
    /// Whole rule set compiled size (64 MiB; night 2).
    pub rule_set_size_limit: usize,
    /// `fancy-regex` backtrack limit (10 000; night 2).
    pub backtrack_limit: usize,
    /// Live schema instances per validation pass.
    pub max_schema_instances: u32,
    /// Bytes of one JSON number in a request body.
    pub max_number_bytes: u32,
    /// Bytes captured for `uniqueItems` per request body.
    pub unique_items_bytes: usize,
    /// Violations recorded with a pointer per request (all are counted).
    pub max_violations: u32,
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
}

type ApiEntry = (Arc<CompiledApi>, Vec<Diagnostic>);

/// The snapshot objects a policy refers to, by digest. The `CompiledApi` cache shares one
/// compiled positive model between policies that reference the same `ApiModel`.
#[derive(Default)]
pub struct ObjectStore {
    api_models: HashMap<Digest, Arc<ApiModel>>,
    rule_sets: HashMap<Digest, Arc<RuleSet>>,
    compiled_apis: Mutex<HashMap<Digest, ApiEntry>>,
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

    /// The `RULESET` with this digest.
    pub fn rule_set(&self, digest: &Digest) -> Option<&Arc<RuleSet>> {
        self.rule_sets.get(digest)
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
            let entry = (Arc::new(api), diags);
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
            diags,
        ))
    }
}

/// Static rule matcher (step 1). Night 2.
#[derive(Clone, Debug, Default)]
pub struct StaticMatcher {
    _night2: (),
}

impl StaticMatcher {
    /// True when there is nothing to match.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Compiled native rules: virtual patches (step 2). Night 2.
#[derive(Clone, Debug, Default)]
pub struct CompiledRules {
    _night2: (),
}

impl CompiledRules {
    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        0
    }

    /// True when there are no rules.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Compiled signature rule set, shared by digest (steps 5 and 7). Night 2.
#[derive(Clone, Debug, Default)]
pub struct CompiledRuleSet {
    _night2: (),
}

impl CompiledRuleSet {
    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        0
    }

    /// True when there are no rules.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Exclusion index (step 8). Night 2.
#[derive(Clone, Debug, Default)]
pub struct ExclusionIndex {
    _night2: (),
}

impl ExclusionIndex {
    /// True when there are no exclusions.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Which gateway phases the policy needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseNeeds {
    /// Request body (always true: limits, well-formedness and free text need it).
    pub request_body: bool,
    /// Response headers (Enterprise, 0.2).
    pub response_headers: bool,
    /// Response body (Enterprise, 0.2).
    pub response_body: bool,
}

/// A policy compiled for the data plane.
pub struct CompiledPolicy {
    /// Digest of the `PolicyIr` (canonical JSON).
    pub digest: Digest,
    /// The IR (audit: origins, mode).
    pub ir: Arc<PolicyIr>,
    /// Static rules (night 2).
    pub statics: StaticMatcher,
    /// Virtual patches (night 2).
    pub patches: Arc<CompiledRules>,
    /// Positive model, shared by `ApiModel` digest.
    pub api: Option<Arc<CompiledApi>>,
    /// Signatures (night 2).
    pub signatures: Arc<CompiledRuleSet>,
    /// Exclusions (night 2).
    pub exclusions: ExclusionIndex,
    /// Detector plugins (night 2).
    pub detectors: Vec<Box<dyn CompiledDetector>>,
    /// Limiters (night 2).
    pub limiters: Vec<Box<dyn CompiledLimiter>>,
    /// Response processors (Enterprise 0.2).
    pub response: Vec<Box<dyn CompiledResponseProcessor>>,
    /// Phase needs.
    pub needs: PhaseNeeds,
    /// Compile limits in force (validator budgets used at request time).
    pub limits: CompileLimits,
    /// Warnings from compiling (route conflicts, dropped patterns).
    pub warnings: Vec<Diagnostic>,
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

/// Compiles an effective policy. Errors fail the compile and return every diagnostic;
/// warnings are kept in [`CompiledPolicy::warnings`].
pub fn compile_policy(
    ir: &PolicyIr,
    objects: &ObjectStore,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<CompiledPolicy, Vec<Diagnostic>> {
    let _ = registry;
    let mut diags = ir.validate();
    let digest = match ir.digest() {
        Ok(d) => d,
        Err(e) => {
            diags.push(Diagnostic::error(codes::IR_INVALID, e.to_string()).with_source("policy"));
            return Err(diags);
        }
    };
    let api = match &ir.api {
        None => None,
        Some(d) => match objects.compiled_api(d, limits) {
            Some((api, mut api_diags)) => {
                diags.append(&mut api_diags);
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
    if diags.iter().any(|d| d.severity == Severity::Error) {
        return Err(diags);
    }
    Ok(CompiledPolicy {
        digest,
        ir: Arc::new(ir.clone()),
        statics: StaticMatcher::default(),
        patches: Arc::new(CompiledRules::default()),
        api,
        signatures: Arc::new(CompiledRuleSet::default()),
        exclusions: ExclusionIndex::default(),
        detectors: Vec::new(),
        limiters: Vec::new(),
        response: Vec::new(),
        needs: PhaseNeeds {
            request_body: true,
            response_headers: false,
            response_body: false,
        },
        limits: limits.clone(),
        warnings: diags,
    })
}
