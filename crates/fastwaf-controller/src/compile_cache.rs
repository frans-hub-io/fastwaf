//! Compile checks of policies, with a bound on what stays in memory between them.
//!
//! A compiled rule set takes many times the size of its document, and tenants decide how many there
//! are. A check therefore reads only the objects that its policy names, and afterwards the compiled
//! ones are kept for the next policy only up to [`MAX_BYTES`], shared between the namespaces, and
//! only for [`KEEP`]. The built-in rule set stays.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use fastwaf_core::{Diagnostic, Digest, PluginRegistry};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, compile_policy};
use fastwaf_ir::{PolicyIr, RuleSet};
use fastwaf_snapshot::ObjectKind;

use crate::bounded::Bounded;
use crate::build::Objects;
use crate::lower::baseline_policy;

/// Memory of the compiled rule sets and API models that are kept.
const MAX_BYTES: usize = 128 * 1024 * 1024;
/// How long a compiled object is kept after its last use.
const KEEP: Duration = Duration::from_secs(600);
/// About how much memory the compiled form takes for each byte of the JSON form, besides what a
/// rule set counts itself.
const COMPILED_FACTOR: usize = 3;
/// Results kept by policy digest.
const MAX_RESULTS: usize = 4096;

pub(crate) type CheckResult = Result<Vec<Diagnostic>, Vec<Diagnostic>>;

pub(crate) struct CompileCache {
    /// Policies that hold one compiled rule set or API model each, by the digest of that object.
    compiled: Bounded<Digest, Arc<CompiledPolicy>>,
    builtin_rules: Digest,
    builtin: Option<Arc<CompiledPolicy>>,
    results: HashMap<Digest, CheckResult>,
}

impl CompileCache {
    /// `builtin_rules` is the rule set that is never dropped.
    pub(crate) fn new(builtin_rules: Digest) -> Self {
        CompileCache {
            compiled: Bounded::new(MAX_BYTES),
            builtin_rules,
            builtin: None,
            results: HashMap::new(),
        }
    }

    /// The result of an earlier check of this policy.
    pub(crate) fn result(&self, policy: &Digest) -> Option<CheckResult> {
        self.results.get(policy).cloned()
    }

    pub(crate) fn remember(&mut self, policy: Digest, result: CheckResult) {
        if self.results.len() > MAX_RESULTS {
            self.results.clear();
        }
        self.results.insert(policy, result);
    }

    /// Drops what no check used for [`KEEP`].
    pub(crate) fn expire(&mut self) {
        self.compiled.drop_unused(KEEP);
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.compiled.bytes()
    }

    /// Compiles `ir`, which `namespace` needs, with the objects it names. The objects of a policy
    /// that does not compile are not kept.
    pub(crate) fn compile(
        &mut self,
        namespace: &str,
        ir: &PolicyIr,
        objects: &Objects,
        registry: &PluginRegistry,
        limits: &CompileLimits,
    ) -> Result<CompiledPolicy, Vec<Diagnostic>> {
        let mut store = ObjectStore::new();
        self.add_builtin(&mut store, objects, registry, limits);
        let shared = [Some(ir.signatures.rule_set), ir.api];
        let mut fresh = Vec::new();
        for digest in shared.into_iter().flatten() {
            if let Some(p) = self.compiled.get(&digest) {
                store.reuse(&p, limits, |d| *d == digest);
            }
            if !store.is_compiled(&digest)
                && let Some((kind, bytes)) = objects.get(&digest)
            {
                add(&mut store, digest, *kind, bytes);
                fresh.push((digest, *kind, bytes.len()));
            }
        }
        for e in &ir.extensions {
            if let Some((kind, bytes)) = objects.get(&e.digest) {
                add(&mut store, e.digest, *kind, bytes);
            }
        }
        let compiled = compile_policy(ir, &store, registry, limits)?;
        for (digest, kind, len) in fresh {
            let holder = match kind {
                ObjectKind::Ruleset => baseline_policy(digest),
                _ => PolicyIr {
                    api: Some(digest),
                    ..baseline_policy(self.builtin_rules)
                },
            };
            if let Ok(p) = compile_policy(&holder, &store, registry, limits) {
                let own = match kind {
                    ObjectKind::Ruleset => rule_set_memory(&p),
                    _ => 0,
                };
                let bytes = own + len.saturating_mul(COMPILED_FACTOR);
                self.compiled.insert(namespace, digest, Arc::new(p), bytes);
            }
        }
        Ok(compiled)
    }

    /// Puts the built-in rule set into `store`, compiled once.
    fn add_builtin(
        &mut self,
        store: &mut ObjectStore,
        objects: &Objects,
        registry: &PluginRegistry,
        limits: &CompileLimits,
    ) {
        if self.builtin.is_none()
            && let Some((kind, bytes)) = objects.get(&self.builtin_rules)
        {
            let mut alone = ObjectStore::new();
            add(&mut alone, self.builtin_rules, *kind, bytes);
            let holder = baseline_policy(self.builtin_rules);
            let compiled = compile_policy(&holder, &alone, registry, limits);
            self.builtin = compiled.ok().map(Arc::new);
        }
        if let Some(p) = &self.builtin {
            store.reuse(p, limits, |_| true);
        }
    }

    /// Memory of the compiled built-in rule set.
    pub(crate) fn builtin_memory(
        &mut self,
        objects: &Objects,
        registry: &PluginRegistry,
        limits: &CompileLimits,
    ) -> usize {
        self.add_builtin(&mut ObjectStore::new(), objects, registry, limits);
        self.builtin.as_deref().map_or(0, rule_set_memory)
    }
}

/// Compiles a policy with `objects` and keeps nothing.
pub(crate) fn compile_once(
    ir: &PolicyIr,
    objects: &Objects,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<CompiledPolicy, Vec<Diagnostic>> {
    let mut store = ObjectStore::new();
    for (digest, (kind, bytes)) in objects {
        add(&mut store, *digest, *kind, bytes);
    }
    compile_policy(ir, &store, registry, limits)
}

/// Memory of the compiled rule set of a policy.
pub(crate) fn rule_set_memory(p: &CompiledPolicy) -> usize {
    p.signatures.rule_set().map_or(0, |r| r.memory_usage())
}

fn add(store: &mut ObjectStore, digest: Digest, kind: ObjectKind, bytes: &[u8]) {
    match kind {
        ObjectKind::Ruleset => {
            if let Ok(rs) = serde_json::from_slice::<RuleSet>(bytes) {
                store.insert_rule_set(digest, rs);
            }
        }
        ObjectKind::Extension => {
            if let Ok(e) = serde_json::from_slice(bytes) {
                store.insert_extension(digest, e);
            }
        }
        ObjectKind::ApiModel => {
            if let Ok(m) = serde_json::from_slice(bytes) {
                store.insert_api_model(digest, m);
            }
        }
        _ => {}
    }
}
