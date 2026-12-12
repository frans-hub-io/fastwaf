//! Source resolution, OpenAPI import, effective policies and snapshot objects (contract §4,
//! §5.1, §6.4, ADR-04, ADR-29).
//!
//! [`Resolver`] keeps caches across reconciles: fetched documents (ConfigMaps by
//! `resourceVersion`, inline by content, other kinds by their refresh interval), imports,
//! user rule sets, combined rule sets, compile-check results and the last good resolution of
//! every policy (FW-R71: an invalid generation keeps the previous one serving).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, PluginRegistry, PolicyKey};
use fastwaf_engine::{CompileLimits, ObjectStore, compile_policy};
use fastwaf_glue::GlueSettings;
use fastwaf_ir::{
    ApiModel, ApiSpec, Level, PolicyIr, PolicyOrigin, RuleIr, RuleSet, SpecVersion,
    to_canonical_vec,
};
use fastwaf_openapi::{ImportLimits, ImportOptions, Imported, import};
use fastwaf_rules::{LoadLimits, load_rule_set_yaml};
use fastwaf_snapshot::ObjectKind;

use crate::crd::{
    ConfigMapKeyRef, FastWafPolicySpec, ModeSpec, OpenApiSourceSpec, OpenApiStatus, PolicySettings,
};
use crate::entitlements::{EnterpriseField, EntitlementState, enterprise_fields, strip_enterprise};
use crate::lower::{LowerInput, glue_settings, lower};
use crate::merge::{Layer, merge_chain};
use crate::model::{NsName, PolicyView};
use crate::plugin::{
    ControllerPlugins, FetchedDocument, ReferenceGrantIndex, SourceCtx, SourceError, SourceKind,
    SourceLimits, SourceSpec,
};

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
    /// Community subset (or the full spec when entitled), ConfigMap namespaces filled in.
    pub spec: FastWafPolicySpec,
    /// Import and lowering warnings.
    pub warnings: Vec<Diagnostic>,
    /// `status.openapi`.
    pub openapi: Vec<OpenApiStatus>,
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
    /// Enterprise fields used without entitlement (stripped).
    pub license_required: Vec<EnterpriseField>,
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
}

#[derive(Clone)]
struct CachedDoc {
    doc: FetchedDocument,
    at: Instant,
    refresh: Option<Duration>,
}

type ImportKey = (Digest, String, Option<String>, bool, bool);
type ImportResult = Result<Arc<Imported>, Vec<Diagnostic>>;
type RulesResult = Result<Arc<Vec<RuleIr>>, Vec<Diagnostic>>;
type CombinedResult = Result<(Digest, Arc<[u8]>), Vec<Diagnostic>>;

struct CompileState {
    store: ObjectStore,
    inserted: HashSet<Digest>,
    results: HashMap<Digest, Result<(), Vec<Diagnostic>>>,
}

/// Caches and builders across reconciles.
pub struct Resolver {
    plugins: ControllerPlugins,
    limits: SourceLimits,
    import_limits: ImportLimits,
    builtin: BuiltinRules,
    docs: HashMap<String, CachedDoc>,
    imports: HashMap<ImportKey, ImportResult>,
    rule_docs: HashMap<Digest, RulesResult>,
    combined: HashMap<Vec<Digest>, CombinedResult>,
    compile: Arc<Mutex<CompileState>>,
    compile_limits: CompileLimits,
    last_good: HashMap<String, ResolvedPolicy>,
    /// Objects built in the current pass.
    objects: Objects,
}

/// Inputs shared by every fetch of one reconcile.
#[derive(Clone)]
pub struct FetchEnv {
    /// API client (`None` in pure unit tests: ConfigMap sources then fail).
    pub client: Option<kube::Client>,
    /// ReferenceGrants.
    pub grants: Arc<ReferenceGrantIndex>,
    /// Current ConfigMap `resourceVersion`s (from the metadata watch).
    pub config_maps: Arc<HashMap<NsName, String>>,
}

fn doc_key(spec: &SourceSpec) -> String {
    let s = &spec.source;
    match spec.kind {
        SourceKind::ConfigMap => {
            let r = s.config_map_ref.clone().unwrap_or_default();
            format!(
                "cm:{}/{}#{}",
                r.namespace.unwrap_or_default(),
                r.name,
                r.key
            )
        }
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

fn spec_version_label(v: SpecVersion) -> &'static str {
    match v {
        SpecVersion::Swagger20 => "2.0",
        SpecVersion::Oas30 => "3.0",
        SpecVersion::Oas31 => "3.1",
    }
}

/// Fills in the policy namespace on every ConfigMap reference (so merged settings carry
/// self-contained references).
pub fn normalize(spec: &mut FastWafPolicySpec, ns: &str) {
    let fill = |r: &mut ConfigMapKeyRef| {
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
                if let Some(r) = &mut src.config_map_ref {
                    fill(r);
                }
            }
        }
        if let Some(sig) = &mut s.signatures {
            for r in sig.rule_set_refs.iter_mut().flatten() {
                fill(&mut r.config_map_ref);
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
        Resolver {
            plugins,
            limits,
            import_limits,
            builtin,
            docs: HashMap::new(),
            imports: HashMap::new(),
            rule_docs: HashMap::new(),
            combined: HashMap::new(),
            compile: Arc::new(Mutex::new(CompileState {
                store: ObjectStore::new(),
                inserted: HashSet::new(),
                results: HashMap::new(),
            })),
            compile_limits: CompileLimits::default(),
            last_good: HashMap::new(),
            objects: Objects::new(),
        }
    }

    /// The built-in rule set.
    pub fn builtin(&self) -> &BuiltinRules {
        &self.builtin
    }

    /// Starts a pass: clears the per-pass object map and drops last-good entries of deleted
    /// policies.
    pub fn begin(&mut self, live_uids: &HashSet<String>) {
        self.objects.clear();
        self.last_good.retain(|uid, _| live_uids.contains(uid));
        self.objects.insert(
            self.builtin.digest,
            (ObjectKind::Ruleset, Arc::clone(&self.builtin.bytes)),
        );
    }

    /// Objects built in this pass.
    pub fn take_objects(&mut self) -> Objects {
        std::mem::take(&mut self.objects)
    }

    async fn fetch(
        &mut self,
        spec: &SourceSpec,
        policy: &PolicyKey,
        env: &FetchEnv,
    ) -> Result<FetchedDocument, SourceError> {
        let key = doc_key(spec);
        if let Some(c) = self.docs.get(&key) {
            let fresh = match spec.kind {
                SourceKind::Inline => true,
                SourceKind::ConfigMap => {
                    let r = spec.source.config_map_ref.as_ref();
                    let k = r.map(|r| (r.namespace.clone().unwrap_or_default(), r.name.clone()));
                    k.and_then(|k| env.config_maps.get(&k))
                        .is_some_and(|v| Some(v) == c.doc.version.as_ref())
                }
                _ => c.refresh.is_some_and(|r| c.at.elapsed() < r),
            };
            if fresh {
                return Ok(c.doc.clone());
            }
        }
        let source = self
            .plugins
            .source(spec.kind)
            .cloned()
            .ok_or(SourceError::Unsupported(spec.kind.as_str()))?;
        let client = match &env.client {
            Some(c) => c.clone(),
            None if spec.kind == SourceKind::ConfigMap => {
                return Err(SourceError::Fetch("no API client".into()));
            }
            None => kube::Client::try_from(kube::Config::new(
                "http://127.0.0.1:1"
                    .parse()
                    .map_err(|_| SourceError::Fetch("client".into()))?,
            ))
            .map_err(|e| SourceError::Fetch(e.to_string()))?,
        };
        let ctx = SourceCtx {
            policy: policy.clone(),
            client,
            limits: self.limits.clone(),
            grants: Arc::clone(&env.grants),
        };
        let doc = source.fetch(spec, &ctx).await?;
        if let Some(pin) = &spec.source.sha256
            && doc.digest.to_hex() != *pin
        {
            return Err(SourceError::Invalid(format!(
                "{}: sha256 does not match the pinned digest",
                doc.origin
            )));
        }
        self.docs.insert(
            key,
            CachedDoc {
                doc: doc.clone(),
                at: Instant::now(),
                refresh: source.refresh_interval(spec),
            },
        );
        Ok(doc)
    }

    fn import_doc(
        &mut self,
        doc: &FetchedDocument,
        src: &OpenApiSourceSpec,
        strict: bool,
    ) -> Result<Arc<Imported>, Vec<Diagnostic>> {
        let key: ImportKey = (
            doc.digest,
            src.name.clone(),
            src.base_path.clone(),
            src.match_hosts.unwrap_or(false),
            strict,
        );
        if let Some(r) = self.imports.get(&key) {
            return r.clone();
        }
        let mut opts = ImportOptions::new(src.name.clone());
        opts.limits = self.import_limits.clone();
        opts.strict = strict;
        opts.base_path = src.base_path.clone();
        opts.match_hosts = src.match_hosts.unwrap_or(false);
        let r = import(&doc.bytes, &opts)
            .map(Arc::new)
            .map_err(|e| e.diagnostics);
        if self.imports.len() > 512 {
            self.imports.clear();
        }
        self.imports.insert(key, r.clone());
        r
    }

    fn load_rules(&mut self, doc: &FetchedDocument) -> Result<Arc<Vec<RuleIr>>, Vec<Diagnostic>> {
        if let Some(r) = self.rule_docs.get(&doc.digest) {
            return r.clone();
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
        self.rule_docs.insert(doc.digest, r.clone());
        r
    }

    /// The `RULESET` for a list of user rule documents (empty = the built-in set).
    fn rule_set_for(
        &mut self,
        user: &[(Digest, Arc<Vec<RuleIr>>)],
    ) -> Result<Digest, Vec<Diagnostic>> {
        if user.is_empty() {
            return Ok(self.builtin.digest);
        }
        let key: Vec<Digest> = user.iter().map(|(d, _)| *d).collect();
        let r = match self.combined.get(&key) {
            Some(r) => r.clone(),
            None => {
                let mut rules = self.builtin.rule_set.rules.clone();
                for (_, u) in user {
                    rules.extend(u.iter().cloned());
                }
                let set = RuleSet {
                    name: "crs+user".to_owned(),
                    version: format!(
                        "{}+{}",
                        self.builtin.rule_set.version,
                        key.iter()
                            .map(|d| d.to_hex()[..12].to_owned())
                            .collect::<Vec<_>>()
                            .join(".")
                    ),
                    rules,
                };
                let errors: Vec<Diagnostic> = set
                    .validate()
                    .into_iter()
                    .filter(Diagnostic::is_error)
                    .collect();
                let r = if errors.is_empty() {
                    to_canonical_vec(&set)
                        .map(|b| (Digest::sha256(&b), Arc::<[u8]>::from(b)))
                        .map_err(|e| vec![Diagnostic::error(codes::IR_INVALID, e.to_string())])
                } else {
                    Err(errors)
                };
                self.combined.insert(key, r.clone());
                r
            }
        };
        let (digest, bytes) = r?;
        self.objects.insert(digest, (ObjectKind::Ruleset, bytes));
        Ok(digest)
    }

    async fn api_and_rules(
        &mut self,
        settings: &PolicySettings,
        policy: &PolicyKey,
        env: &FetchEnv,
        strict: bool,
        openapi_status: Option<&mut Vec<OpenApiStatus>>,
        warnings: &mut Vec<Diagnostic>,
    ) -> Result<(Option<Digest>, Digest), Resolution> {
        let mut specs: Vec<ApiSpec> = Vec::new();
        let mut statuses = Vec::new();
        for src in settings
            .openapi
            .as_ref()
            .and_then(|o| o.sources.as_ref())
            .into_iter()
            .flatten()
        {
            let Some(spec) = SourceSpec::from_openapi(src) else {
                continue;
            };
            let doc = self
                .fetch(&spec, policy, env)
                .await
                .map_err(|e| Resolution::RefsFailed {
                    reason: e.reason(),
                    message: format!("openapi source {}: {e}", src.name),
                })?;
            let imported =
                self.import_doc(&doc, src, strict)
                    .map_err(|d| Resolution::RefsFailed {
                        reason: "SpecInvalid",
                        message: summarize(&format!("openapi source {}", src.name), &d),
                    })?;
            warnings.extend(
                imported
                    .diagnostics
                    .iter()
                    .filter(|d| !d.is_error())
                    .cloned(),
            );
            statuses.push(OpenApiStatus {
                name: src.name.clone(),
                digest: doc.digest.to_string(),
                version: spec_version_label(imported.spec.version).to_owned(),
                operations: i64::try_from(imported.spec.operations.len()).unwrap_or(i64::MAX),
                warnings: i64::try_from(imported.diagnostics.len()).unwrap_or(i64::MAX),
            });
            specs.push(imported.spec.clone());
        }
        let api = if specs.is_empty() {
            None
        } else {
            let model = ApiModel { specs };
            let bytes = to_canonical_vec(&model).map_err(|e| Resolution::Invalid {
                diagnostics: vec![Diagnostic::error(codes::IR_INVALID, e.to_string())],
            })?;
            let d = Digest::sha256(&bytes);
            self.objects.insert(d, (ObjectKind::ApiModel, bytes.into()));
            Some(d)
        };
        let mut user = Vec::new();
        for r in settings
            .signatures
            .as_ref()
            .and_then(|s| s.rule_set_refs.as_ref())
            .into_iter()
            .flatten()
        {
            let spec = SourceSpec::config_map(
                &format!("rules:{}", r.config_map_ref.name),
                &r.config_map_ref,
            );
            let doc = self
                .fetch(&spec, policy, env)
                .await
                .map_err(|e| Resolution::RefsFailed {
                    reason: e.reason(),
                    message: format!("ruleSetRef {}: {e}", r.config_map_ref.name),
                })?;
            let rules = self.load_rules(&doc).map_err(|d| Resolution::RefsFailed {
                reason: "SpecInvalid",
                message: summarize(&format!("ruleSetRef {}", r.config_map_ref.name), &d),
            })?;
            user.push((doc.digest, rules));
        }
        let rule_set = self
            .rule_set_for(&user)
            .map_err(|d| Resolution::Invalid { diagnostics: d })?;
        if let Some(out) = openapi_status {
            *out = statuses;
        }
        Ok((api, rule_set))
    }

    /// Resolves one policy generation: Enterprise fields, references, imports, and a compile
    /// check of the policy's own settings over the built-in defaults.
    pub async fn resolve_policy(
        &mut self,
        p: &PolicyView,
        ent: &EntitlementState,
        env: &FetchEnv,
        now: DateTime<Utc>,
    ) -> PolicyResolution {
        let used = enterprise_fields(&p.spec);
        let license_required: Vec<EnterpriseField> = used
            .iter()
            .filter(|f| !ent.grants(f.feature))
            .cloned()
            .collect();
        let mut spec = if license_required.is_empty() {
            p.spec.clone()
        } else {
            strip_enterprise(&p.spec)
        };
        normalize(&mut spec, &p.key.namespace);
        let current = self.resolve_spec(p, spec, env, now).await;
        if let Resolution::Ok(rp) = &current {
            self.last_good.insert(p.uid.clone(), (**rp).clone());
        }
        let serving = match &current {
            Resolution::Ok(rp) => Some((**rp).clone()),
            _ => self.last_good.get(&p.uid).cloned(),
        };
        PolicyResolution {
            current,
            serving,
            license_required,
        }
    }

    async fn resolve_spec(
        &mut self,
        p: &PolicyView,
        spec: FastWafPolicySpec,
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
            })
            .collect();
        let merged = merge_chain(&layers);
        let strict = merged.mode == Some(ModeSpec::Strict);
        let (api, rule_set) = match self
            .api_and_rules(
                &merged,
                &p.key,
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
        let lowered = match lower(&LowerInput {
            settings: &merged,
            origins: Vec::new(),
            rule_set,
            api,
            now,
        }) {
            Ok(l) => l,
            Err(diagnostics) => return Resolution::Invalid { diagnostics },
        };
        warnings.extend(lowered.warnings);
        let bytes = match to_canonical_vec(&lowered.ir) {
            Ok(b) => b,
            Err(e) => {
                return Resolution::Invalid {
                    diagnostics: vec![Diagnostic::error(codes::IR_INVALID, e.to_string())],
                };
            }
        };
        let digest = Digest::sha256(&bytes);
        if let Err(diagnostics) = self
            .compile_checks(vec![(digest, lowered.ir)])
            .await
            .remove(&digest)
            .unwrap_or(Ok(()))
        {
            return Resolution::Invalid { diagnostics };
        }
        Resolution::Ok(Box::new(ResolvedPolicy {
            key: p.key.clone(),
            uid: p.uid.clone(),
            generation: p.generation,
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
        let mut layers: Vec<Layer<'_>> = Vec::new();
        for (level, rp) in chain {
            if let Some(d) = &rp.spec.defaults {
                layers.push(Layer {
                    level: *level,
                    settings: d,
                });
            }
        }
        for (level, rp) in chain.iter().rev() {
            if let Some(o) = &rp.spec.overrides {
                layers.push(Layer {
                    level: *level,
                    settings: o,
                });
            }
        }
        let merged = merge_chain(&layers);
        let strict = merged.mode == Some(ModeSpec::Strict);
        let blame = chain
            .last()
            .map(|(_, rp)| rp.key.clone())
            .unwrap_or_else(|| PolicyKey::new("", ""));
        let mut warnings = Vec::new();
        let (api, rule_set) = match self
            .api_and_rules(&merged, &blame, env, strict, None, &mut warnings)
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
        let lowered = lower(&LowerInput {
            settings: &merged,
            origins,
            rule_set,
            api,
            now,
        })?;
        warnings.extend(lowered.warnings);
        let bytes = to_canonical_vec(&lowered.ir)
            .map_err(|e| vec![Diagnostic::error(codes::IR_INVALID, e.to_string())])?;
        let digest = Digest::sha256(&bytes);
        self.objects
            .insert(digest, (ObjectKind::Policy, bytes.into()));
        let glue = glue_settings(&lowered.ir);
        Ok((
            Effective {
                digest,
                glue,
                chain: chain.iter().map(|(l, rp)| (*l, rp.key.clone())).collect(),
            },
            lowered.ir,
            warnings,
        ))
    }

    /// Adds the baseline policy object and returns its digest.
    pub fn baseline(&mut self) -> Digest {
        let ir = crate::lower::baseline_policy(self.builtin.digest);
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

    /// Compile-checks policies with `fastwaf_engine::compile_policy` on a blocking thread.
    /// Results are cached by digest.
    pub async fn compile_checks(
        &mut self,
        policies: Vec<(Digest, PolicyIr)>,
    ) -> HashMap<Digest, Result<(), Vec<Diagnostic>>> {
        let objects: Vec<(Digest, ObjectKind, Arc<[u8]>)> = self
            .objects
            .iter()
            .filter(|(_, (k, _))| matches!(k, ObjectKind::Ruleset | ObjectKind::ApiModel))
            .map(|(d, (k, b))| (*d, *k, Arc::clone(b)))
            .collect();
        let state = Arc::clone(&self.compile);
        let limits = self.compile_limits.clone();
        let run = move || {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.inserted.len() > 256 {
                st.store = ObjectStore::new();
                st.inserted.clear();
            }
            for (d, kind, bytes) in objects {
                if st.inserted.contains(&d) {
                    continue;
                }
                match kind {
                    ObjectKind::Ruleset => {
                        if let Ok(rs) = serde_json::from_slice::<RuleSet>(&bytes) {
                            st.store.insert_rule_set(d, rs);
                        }
                    }
                    _ => {
                        if let Ok(m) = serde_json::from_slice::<ApiModel>(&bytes) {
                            st.store.insert_api_model(d, m);
                        }
                    }
                }
                st.inserted.insert(d);
            }
            let registry = PluginRegistry::new();
            let mut out = HashMap::new();
            for (d, ir) in policies {
                if let Some(r) = st.results.get(&d) {
                    out.insert(d, r.clone());
                    continue;
                }
                let r = compile_policy(&ir, &st.store, &registry, &limits)
                    .map(|_| ())
                    .map_err(|ds| {
                        ds.into_iter()
                            .filter(Diagnostic::is_error)
                            .collect::<Vec<_>>()
                    });
                let r = match r {
                    Err(ds) if ds.is_empty() => Ok(()),
                    other => other,
                };
                if st.results.len() > 4096 {
                    st.results.clear();
                }
                st.results.insert(d, r.clone());
                out.insert(d, r);
            }
            out
        };
        tokio::task::spawn_blocking(run).await.unwrap_or_default()
    }
}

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
            config_maps: Arc::default(),
        }
    }

    const SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;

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
        let res = r.resolve_policy(&p, &ent, &env(), crate::now()).await;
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
        let res2 = r.resolve_policy(&p2, &ent, &env(), crate::now()).await;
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

    #[tokio::test(flavor = "multi_thread")]
    async fn broken_spec_is_refs_failed_and_missing_config_map_client() {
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
            .resolve_policy(&p, &EntitlementState::community(), &env(), crate::now())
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
}
