//! Building an [`EngineSnapshot`] from a verified manifest and its object bytes (contract §5.3
//! steps 3–4). Runs on a blocking thread; never panics on object content.
//!
//! Compiled policies of the current snapshot are reused by `POLICY` digest. For the policies
//! that need compiling, only the `RULESET`, `API_MODEL` and `EXTENSION` objects they reference
//! are decoded. The unmapped (baseline) policy is `BINDINGS.unmapped.policy` (authoritative,
//! §14), falling back to `SETTINGS.baselinePolicy`; it must be a `POLICY` of the manifest.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, PluginRegistry, SnapshotError};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, compile_policy};
use fastwaf_ir::{ApiModel, BindingTableIr, ExtensionIr, PolicyIr, RuleSet, SettingsIr};
use serde::de::DeserializeOwned;

use crate::engine::EngineSnapshot;
use crate::manifest::{Manifest, ObjectKind, ObjectRef};
use crate::proto::ApplyError;

/// Most errors reported in one `Applied`.
pub const MAX_APPLY_ERRORS: usize = 32;
const MAX_ERROR_MESSAGE: usize = 1024;

/// Object bytes by digest (verified, uncompressed).
pub type ObjectBytes = HashMap<Digest, Arc<[u8]>>;

struct Index<'a> {
    refs: HashMap<Digest, &'a ObjectRef>,
    objects: &'a ObjectBytes,
}

impl Index<'_> {
    fn decode<T: DeserializeOwned>(
        &self,
        digest: &Digest,
        kind: ObjectKind,
    ) -> Result<T, SnapshotError> {
        match self.refs.get(digest) {
            Some(r) if r.kind == kind => {}
            Some(r) => {
                return Err(SnapshotError::Format {
                    message: format!("object {digest} is {:?}, expected {kind:?}", r.kind),
                });
            }
            None => {
                return Err(SnapshotError::Format {
                    message: format!("{kind:?} object {digest} is not in the manifest"),
                });
            }
        }
        let bytes = self
            .objects
            .get(digest)
            .ok_or_else(|| SnapshotError::Decode {
                object: digest.to_string(),
                message: "object bytes missing".into(),
            })?;
        serde_json::from_slice(bytes).map_err(|e| SnapshotError::Decode {
            object: digest.to_string(),
            message: e.to_string(),
        })
    }

    fn has(&self, digest: &Digest, kind: ObjectKind) -> bool {
        self.refs.get(digest).is_some_and(|r| r.kind == kind)
    }
}

/// Builds the snapshot. On failure returns every error found (at least one), in object order.
pub fn build_snapshot(
    manifest: &Manifest,
    objects: &ObjectBytes,
    current: Option<&EngineSnapshot>,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<EngineSnapshot, Vec<SnapshotError>> {
    let index = Index {
        refs: manifest.objects.iter().map(|o| (o.digest, o)).collect(),
        objects,
    };
    let mut errors = Vec::new();
    if let Err(e) = manifest.check_plugins(registry) {
        errors.push(e);
    }
    let settings: Option<SettingsIr> = index
        .decode(&manifest.settings, ObjectKind::Settings)
        .map_err(|e| errors.push(e))
        .ok();
    let bindings: Option<BindingTableIr> = index
        .decode(&manifest.bindings, ObjectKind::Bindings)
        .map_err(|e| errors.push(e))
        .ok();

    let mut policies: HashMap<Digest, Arc<CompiledPolicy>> = HashMap::new();
    let mut to_compile: Vec<(Digest, PolicyIr)> = Vec::new();
    for object in manifest
        .objects
        .iter()
        .filter(|o| o.kind == ObjectKind::Policy)
    {
        if let Some(existing) = current.and_then(|c| c.policy(&object.digest)) {
            policies.insert(object.digest, Arc::clone(existing));
            continue;
        }
        match index.decode::<PolicyIr>(&object.digest, ObjectKind::Policy) {
            Ok(ir) => to_compile.push((object.digest, ir)),
            Err(e) => errors.push(e),
        }
    }

    let mut store = ObjectStore::new();
    if !to_compile.is_empty()
        && let Some(current) = current
    {
        for policy in current.policies.values().chain([&current.unmapped]) {
            store.reuse(policy, limits, |d| index.refs.contains_key(d));
        }
    }
    let mut loaded: HashSet<Digest> = HashSet::new();
    for (_, ir) in &to_compile {
        let mut refs: Vec<(Digest, ObjectKind)> =
            vec![(ir.signatures.rule_set, ObjectKind::Ruleset)];
        refs.extend(ir.api.map(|d| (d, ObjectKind::ApiModel)));
        refs.extend(
            ir.extensions
                .iter()
                .map(|e| (e.digest, ObjectKind::Extension)),
        );
        for (digest, kind) in refs {
            if loaded.contains(&digest)
                || !index.has(&digest, kind)
                || (kind != ObjectKind::Extension && store.is_compiled(&digest))
            {
                continue;
            }
            loaded.insert(digest);
            let result = match kind {
                ObjectKind::Ruleset => index
                    .decode::<RuleSet>(&digest, kind)
                    .map(|v| store.insert_rule_set(digest, v)),
                ObjectKind::ApiModel => index
                    .decode::<ApiModel>(&digest, kind)
                    .map(|v| store.insert_api_model(digest, v)),
                _ => index
                    .decode::<ExtensionIr>(&digest, kind)
                    .map(|v| store.insert_extension(digest, v)),
            };
            if let Err(e) = result {
                errors.push(e);
            }
        }
    }
    for (digest, ir) in &to_compile {
        match compile_policy(ir, &store, registry, limits) {
            Ok(p) => {
                policies.insert(*digest, Arc::new(p));
            }
            Err(diagnostics) => errors.push(SnapshotError::Compile {
                object: digest.to_string(),
                diagnostics,
            }),
        }
    }

    let (Some(settings), Some(bindings)) = (settings, bindings) else {
        return Err(errors);
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let unmapped_digest = bindings.unmapped.policy.unwrap_or(settings.baseline_policy);
    let Some(unmapped) = policies.get(&unmapped_digest).cloned() else {
        return Err(vec![SnapshotError::Compile {
            object: manifest.bindings.to_string(),
            diagnostics: vec![Diagnostic::error(
                codes::SNAPSHOT_UNBOUND_POLICY,
                format!("baseline policy {unmapped_digest} is not a POLICY of the manifest"),
            )],
        }]);
    };
    EngineSnapshot::new(
        manifest.clone(),
        bindings,
        policies,
        unmapped,
        Arc::new(settings),
    )
    .map_err(|e| vec![e])
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_ERROR_MESSAGE {
        let mut end = MAX_ERROR_MESSAGE;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// The `ApplyError` for a snapshot error.
pub fn apply_error(e: &SnapshotError) -> ApplyError {
    let object = match e {
        SnapshotError::Digest { object }
        | SnapshotError::Decode { object, .. }
        | SnapshotError::Compile { object, .. } => object.clone(),
        _ => "manifest".to_owned(),
    };
    ApplyError {
        object,
        code: e.code().to_owned(),
        message: truncate(e.to_string()),
    }
}

/// An `ApplyError` with a code outside [`SnapshotError`] (`stale`, `protocol`, `superseded`).
pub fn apply_error_code(
    object: impl Into<String>,
    code: &str,
    message: impl Into<String>,
) -> ApplyError {
    ApplyError {
        object: object.into(),
        code: code.to_owned(),
        message: truncate(message.into()),
    }
}
