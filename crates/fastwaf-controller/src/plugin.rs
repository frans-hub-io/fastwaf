//! Controller-side plugin traits (contract §2.3). Glue generators come from `fastwaf-glue`
//! (§14); spec sources and policy extensions are defined here.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use fastwaf_core::{BoxFut, Diagnostic, Digest, Feature, PolicyKey};
use fastwaf_glue::GlueGenerator;
use fastwaf_ir::{ApiModel, ExtensionIr};
use kube::core::DynamicObject;

use crate::crd::{ConfigMapKeyRef, OpenApiSourceSpec};

/// Kind of a spec source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SourceKind {
    /// `configMapRef` (Community).
    ConfigMap,
    /// `inline` (Community).
    Inline,
    /// `file` under the controller's spec root (Community).
    File,
    /// `url` (Enterprise).
    Url,
    /// `git` (Enterprise).
    Git,
    /// `oci` (Enterprise).
    Oci,
}

impl SourceKind {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::ConfigMap => "configMap",
            SourceKind::Inline => "inline",
            SourceKind::File => "file",
            SourceKind::Url => "url",
            SourceKind::Git => "git",
            SourceKind::Oci => "oci",
        }
    }
}

/// One source to fetch: an `openapi.sources[]` entry or a rule-set ConfigMap reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSpec {
    /// Kind (exactly one of the source fields is set).
    pub kind: SourceKind,
    /// The CRD entry (for rule sets: a synthesized entry with `configMapRef`).
    pub source: OpenApiSourceSpec,
}

impl SourceSpec {
    /// The spec for an `openapi.sources[]` entry; `None` when no source field is set.
    pub fn from_openapi(source: &OpenApiSourceSpec) -> Option<Self> {
        let kind = if source.config_map_ref.is_some() {
            SourceKind::ConfigMap
        } else if source.inline.is_some() {
            SourceKind::Inline
        } else if source.file.is_some() {
            SourceKind::File
        } else if source.url.is_some() {
            SourceKind::Url
        } else if source.git.is_some() {
            SourceKind::Git
        } else if source.oci.is_some() {
            SourceKind::Oci
        } else {
            return None;
        };
        Some(SourceSpec {
            kind,
            source: source.clone(),
        })
    }

    /// The spec for a rule-set ConfigMap.
    pub fn config_map(name: &str, r: &ConfigMapKeyRef) -> Self {
        SourceSpec {
            kind: SourceKind::ConfigMap,
            source: OpenApiSourceSpec {
                name: name.to_owned(),
                config_map_ref: Some(r.clone()),
                ..OpenApiSourceSpec::default()
            },
        }
    }
}

/// Fetch limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceLimits {
    /// Largest document after decompression.
    pub max_document_bytes: u64,
    /// Largest ConfigMap value (1 MiB).
    pub max_config_map_bytes: u64,
    /// Largest inline document (256 KiB).
    pub max_inline_bytes: u64,
}

impl Default for SourceLimits {
    fn default() -> Self {
        SourceLimits {
            max_document_bytes: 8 * 1024 * 1024,
            max_config_map_bytes: 1024 * 1024,
            max_inline_bytes: 256 * 1024,
        }
    }
}

/// One `ReferenceGrant` rule (`from` × `to`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantRule {
    /// Namespace of the ReferenceGrant (the referenced objects' namespace).
    pub namespace: String,
    /// `from[].group`.
    pub from_group: String,
    /// `from[].kind`.
    pub from_kind: String,
    /// `from[].namespace`.
    pub from_namespace: String,
    /// `to[].group`.
    pub to_group: String,
    /// `to[].kind`.
    pub to_kind: String,
    /// `to[].name` (`None` = any).
    pub to_name: Option<String>,
}

/// Every ReferenceGrant rule in the cluster (FW-R64).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReferenceGrantIndex {
    rules: BTreeSet<GrantRule>,
}

impl ReferenceGrantIndex {
    /// An index over the given rules.
    pub fn new(rules: impl IntoIterator<Item = GrantRule>) -> Self {
        ReferenceGrantIndex {
            rules: rules.into_iter().collect(),
        }
    }

    /// Builds the index from ReferenceGrant objects.
    pub fn from_objects<'a>(objects: impl IntoIterator<Item = &'a DynamicObject>) -> Self {
        let mut rules = BTreeSet::new();
        for o in objects {
            let Some(ns) = o.metadata.namespace.clone() else {
                continue;
            };
            let spec = &o.data["spec"];
            let froms = spec["from"].as_array().cloned().unwrap_or_default();
            let tos = spec["to"].as_array().cloned().unwrap_or_default();
            for f in &froms {
                for t in &tos {
                    rules.insert(GrantRule {
                        namespace: ns.clone(),
                        from_group: f["group"].as_str().unwrap_or_default().to_owned(),
                        from_kind: f["kind"].as_str().unwrap_or_default().to_owned(),
                        from_namespace: f["namespace"].as_str().unwrap_or_default().to_owned(),
                        to_group: t["group"].as_str().unwrap_or_default().to_owned(),
                        to_kind: t["kind"].as_str().unwrap_or_default().to_owned(),
                        to_name: t["name"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                    });
                }
            }
        }
        ReferenceGrantIndex { rules }
    }

    /// True when an object of `from_group/from_kind` in `from_ns` may reference
    /// `to_group/to_kind` `to_name` in `to_ns` (same namespace is always allowed).
    #[allow(clippy::too_many_arguments)]
    pub fn allows(
        &self,
        from_group: &str,
        from_kind: &str,
        from_ns: &str,
        to_group: &str,
        to_kind: &str,
        to_ns: &str,
        to_name: &str,
    ) -> bool {
        from_ns == to_ns
            || self.rules.iter().any(|r| {
                r.namespace == to_ns
                    && r.from_group == from_group
                    && r.from_kind == from_kind
                    && r.from_namespace == from_ns
                    && r.to_group == to_group
                    && r.to_kind == to_kind
                    && r.to_name.as_deref().is_none_or(|n| n == to_name)
            })
    }

    /// True when a FastWafPolicy in `policy_ns` may read ConfigMap `name` in `ns`.
    pub fn allows_config_map(&self, policy_ns: &str, ns: &str, name: &str) -> bool {
        self.allows(
            crate::crd::GROUP,
            crate::crd::KIND,
            policy_ns,
            "",
            "ConfigMap",
            ns,
            name,
        )
    }
}

/// Context of one fetch.
#[derive(Clone)]
pub struct SourceCtx {
    /// The policy that references the source.
    pub policy: PolicyKey,
    /// API client (ConfigMap reads).
    pub client: kube::Client,
    /// Limits.
    pub limits: SourceLimits,
    /// ReferenceGrants.
    pub grants: Arc<ReferenceGrantIndex>,
    /// The last good document of this source, for sources that keep it
    /// ([`PolicySource::keeps_last_good`]): a fetch may revalidate it (`If-None-Match` with
    /// its `version`) and return it with a new `fetched_at` when the origin did not change.
    pub previous: Option<FetchedDocument>,
}

/// A fetched document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedDocument {
    /// Bytes as fetched (gzip allowed; the importer decompresses).
    pub bytes: Bytes,
    /// Media type when known.
    pub media_type: Option<String>,
    /// sha256 of `bytes`.
    pub digest: Digest,
    /// Where it came from (`configmap:shop/orders-openapi#openapi.yaml`), no secrets.
    pub origin: String,
    /// When.
    pub fetched_at: DateTime<Utc>,
    /// Version of the origin when known (ConfigMap `resourceVersion`, file mtime, commit,
    /// manifest digest, `ETag`).
    pub version: Option<String>,
    /// The key that verified the document's signature, when the source checks one
    /// (`ecdsa-p256 sha256:<key digest>`).
    pub verified_by: Option<String>,
}

/// Why a fetch failed; maps to a `ResolvedRefs=False` reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    /// The referenced object or key does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// Cross-namespace reference without a ReferenceGrant.
    #[error("not permitted: {0}")]
    NotPermitted(String),
    /// Transport or API failure.
    #[error("fetch failed: {0}")]
    Fetch(String),
    /// Over a size limit, bad encoding, wrong digest.
    #[error("invalid: {0}")]
    Invalid(String),
    /// No source plugin for this kind (Enterprise sources in Community).
    #[error("unsupported source kind {0}")]
    Unsupported(&'static str),
}

impl SourceError {
    /// `fastwaf.franshub.io/ResolvedRefs` reason.
    pub fn reason(&self) -> &'static str {
        match self {
            SourceError::NotFound(_) => "RefNotFound",
            SourceError::NotPermitted(_) => "RefNotPermitted",
            SourceError::Fetch(_) | SourceError::Unsupported(_) => "SourceFetchFailed",
            SourceError::Invalid(_) => "SpecInvalid",
        }
    }
}

/// Fetches spec documents of one source kind.
pub trait PolicySource: Send + Sync + 'static {
    /// The kind it handles.
    fn kind(&self) -> SourceKind;
    /// `None` = Community.
    fn feature(&self) -> Option<Feature>;
    /// Fetches the document.
    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>>;
    /// `None` = event driven (the controller watches the origin); otherwise re-fetch interval.
    fn refresh_interval(&self, spec: &SourceSpec) -> Option<Duration>;
    /// Whether `policy` may read the document `spec` names. The resolver calls it on every
    /// fetch, before its document cache, so a refusal also applies to cached documents.
    /// Default: permitted.
    fn permits(&self, _spec: &SourceSpec, _policy: &PolicyKey) -> Result<(), SourceError> {
        Ok(())
    }
    /// Remote sources: when a fetch fails (other than [`SourceError::NotPermitted`]), the
    /// resolver keeps serving the last good document, reports the error in
    /// `status.openapi[].lastError` and retries with backoff; fetches are scheduled by
    /// [`PolicySource::refresh_interval`] with jitter (at most 24 hours), run in the
    /// background with bounded concurrency, and the document cache is per policy namespace.
    /// Default: false.
    fn keeps_last_good(&self) -> bool {
        false
    }
    /// Sources that keep their last good document: re-checks that `ctx.policy` may still read
    /// it (credential Secret annotations, ReferenceGrants of referenced ConfigMaps) before the
    /// resolver serves the cached copy, on every use. [`SourceError::NotPermitted`] drops the
    /// cached copy; other errors keep it serving. Default: permitted.
    fn authorize<'a>(
        &'a self,
        _spec: &'a SourceSpec,
        _ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<(), SourceError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Plugin config object produced by a [`PolicyExtension`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionObject {
    /// The `EXTENSION` payload.
    pub ir: ExtensionIr,
}

/// Compile-time extension of a policy by an Enterprise plugin.
pub trait PolicyExtension: Send + Sync + 'static {
    /// Matches the data-plane plugin id it feeds.
    fn id(&self) -> &'static str;
    /// The feature that must be granted.
    fn feature(&self) -> Feature;
    /// JSON pointers in the merged settings it owns.
    fn fields(&self) -> &[&'static str];
    /// Compiles its config.
    fn compile(
        &self,
        settings: &serde_json::Value,
        api: Option<&ApiModel>,
    ) -> Result<ExtensionObject, Vec<Diagnostic>>;
}

/// Everything the binary registers.
#[derive(Clone, Default)]
pub struct ControllerPlugins {
    /// Spec sources.
    pub sources: Vec<Arc<dyn PolicySource>>,
    /// Glue generators.
    pub glue: Vec<Arc<dyn GlueGenerator>>,
    /// Policy extensions.
    pub extensions: Vec<Arc<dyn PolicyExtension>>,
}

impl ControllerPlugins {
    /// Community: ConfigMap, inline and file sources; the built-in glue generators. `file`
    /// sources read `<file_root>/<policy namespace>/...` only (no shared directories).
    pub fn community(file_root: impl Into<std::path::PathBuf>) -> Self {
        Self::community_with_files(crate::sources::FileSource::new(file_root, Vec::new()))
    }

    /// [`ControllerPlugins::community`] with `file` sources from `sources.fileRoot` and
    /// `sources.fileSourcesSharedDirs`.
    pub fn community_for(sources: &crate::config::SourceSettings) -> Self {
        Self::community_with_files(crate::sources::FileSource::new(
            sources.file_root.clone(),
            sources.file_sources_shared_dirs.clone(),
        ))
    }

    /// [`ControllerPlugins::community`] with an explicit `file` source.
    pub fn community_with_files(file: crate::sources::FileSource) -> Self {
        ControllerPlugins {
            sources: crate::sources::community_sources_with(file),
            glue: fastwaf_glue::community_generators(),
            extensions: Vec::new(),
        }
    }

    /// The source for a kind.
    pub fn source(&self, kind: SourceKind) -> Option<&Arc<dyn PolicySource>> {
        self.sources.iter().find(|s| s.kind() == kind)
    }
}

impl std::fmt::Debug for ControllerPlugins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerPlugins")
            .field(
                "sources",
                &self.sources.iter().map(|s| s.kind()).collect::<Vec<_>>(),
            )
            .field(
                "glue",
                &self
                    .glue
                    .iter()
                    .map(|g| g.gateway_kind())
                    .collect::<Vec<_>>(),
            )
            .field(
                "extensions",
                &self.extensions.iter().map(|e| e.id()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants() {
        let idx = ReferenceGrantIndex::new([GrantRule {
            namespace: "infra".into(),
            from_group: crate::crd::GROUP.into(),
            from_kind: crate::crd::KIND.into(),
            from_namespace: "shop".into(),
            to_group: String::new(),
            to_kind: "ConfigMap".into(),
            to_name: Some("specs".into()),
        }]);
        assert!(idx.allows_config_map("shop", "shop", "anything"));
        assert!(idx.allows_config_map("shop", "infra", "specs"));
        assert!(!idx.allows_config_map("shop", "infra", "other"));
        assert!(!idx.allows_config_map("other", "infra", "specs"));
    }
}
