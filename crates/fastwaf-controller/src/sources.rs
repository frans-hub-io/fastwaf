//! Community spec sources (ADR-29): `configMapRef`, `inline`, `file`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use fastwaf_core::{BoxFut, Digest, Feature, PolicyKey};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::Api;

use crate::plugin::{
    FetchedDocument, PolicySource, SourceCtx, SourceError, SourceKind, SourceSpec,
};

/// How often `file` sources are re-read (files have no watch).
pub const FILE_REFRESH: Duration = Duration::from_secs(30);

/// The Community sources; `file` reads `<file_root>/<policy namespace>/...` only.
pub fn community_sources(file_root: impl Into<PathBuf>) -> Vec<Arc<dyn PolicySource>> {
    community_sources_with(FileSource::new(file_root, Vec::new()))
}

/// The Community sources with an explicit `file` source.
pub fn community_sources_with(file: FileSource) -> Vec<Arc<dyn PolicySource>> {
    vec![
        Arc::new(ConfigMapSource),
        Arc::new(InlineSource),
        Arc::new(file),
    ]
}

pub(crate) fn media_type_of(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let lower = lower.strip_suffix(".gz").unwrap_or(&lower);
    if lower.ends_with(".json") {
        Some("application/json".into())
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        Some("application/yaml".into())
    } else {
        None
    }
}

/// `configMapRef`: a key of `data` or `binaryData` (gzip allowed), ≤ 1 MiB; cross-namespace
/// only with a ReferenceGrant.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfigMapSource;

impl PolicySource for ConfigMapSource {
    fn kind(&self) -> SourceKind {
        SourceKind::ConfigMap
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
            let r = spec
                .source
                .config_map_ref
                .as_ref()
                .ok_or_else(|| SourceError::Invalid("configMapRef missing".into()))?;
            let ns = r
                .namespace
                .clone()
                .unwrap_or_else(|| ctx.policy.namespace.clone());
            let shown = format!("configmap:{ns}/{}#{}", r.name, r.key);
            if !ctx
                .grants
                .allows_config_map(&ctx.policy.namespace, &ns, &r.name)
            {
                return Err(SourceError::NotPermitted(format!(
                    "{shown}: no ReferenceGrant"
                )));
            }
            let api: Api<ConfigMap> = Api::namespaced(ctx.client.clone(), &ns);
            let cm = api
                .get_opt(&r.name)
                .await
                .map_err(|e| SourceError::Fetch(format!("{shown}: {}", short_error(&e))))?
                .ok_or_else(|| SourceError::NotFound(shown.clone()))?;
            config_map_document(shown, &cm, &r.key, &ctx.limits)
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        None
    }
}

/// The document under `key` of a ConfigMap (`data` before `binaryData`), within the ConfigMap
/// value limit. `shown` names the reference in errors and becomes the document's origin.
pub fn config_map_document(
    shown: String,
    cm: &ConfigMap,
    key: &str,
    limits: &crate::plugin::SourceLimits,
) -> Result<FetchedDocument, SourceError> {
    let bytes: Vec<u8> = if let Some(v) = cm.data.as_ref().and_then(|d| d.get(key)) {
        v.as_bytes().to_vec()
    } else if let Some(v) = cm.binary_data.as_ref().and_then(|d| d.get(key)) {
        v.0.clone()
    } else {
        return Err(SourceError::NotFound(format!("{shown}: key not found")));
    };
    if bytes.len() as u64 > limits.max_config_map_bytes {
        return Err(SourceError::Invalid(format!(
            "{shown}: larger than {} bytes",
            limits.max_config_map_bytes
        )));
    }
    Ok(FetchedDocument {
        digest: Digest::sha256(&bytes),
        bytes: Bytes::from(bytes),
        media_type: media_type_of(key),
        origin: shown,
        fetched_at: crate::now(),
        version: cm.metadata.resource_version.clone(),
        verified_by: None,
    })
}

/// A short description of an API error for policy status: the HTTP code and reason only (the
/// full error goes to the controller log).
fn short_error(e: &kube::Error) -> String {
    tracing::debug!(error = %e, "ConfigMap read failed");
    match e {
        kube::Error::Api(s) => format!("read failed: {} {}", s.code, s.reason),
        _ => "read failed".to_owned(),
    }
}

/// `inline` (≤ 256 KiB).
#[derive(Debug, Clone, Copy, Default)]
pub struct InlineSource;

impl PolicySource for InlineSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Inline
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
            let text = spec
                .source
                .inline
                .as_ref()
                .ok_or_else(|| SourceError::Invalid("inline missing".into()))?;
            if text.len() as u64 > ctx.limits.max_inline_bytes {
                return Err(SourceError::Invalid(format!(
                    "inline document larger than {} bytes",
                    ctx.limits.max_inline_bytes
                )));
            }
            let bytes = Bytes::copy_from_slice(text.as_bytes());
            Ok(FetchedDocument {
                digest: Digest::sha256(&bytes),
                bytes,
                media_type: None,
                origin: format!("inline:{}", spec.source.name),
                fetched_at: crate::now(),
                version: None,
                verified_by: None,
            })
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        None
    }
}

/// `file`: a relative path under the configured root (mounted spec volumes). The first path
/// segment must be the policy's namespace or one of the shared directories
/// ([`file_path_permitted`]). Paths with `..`, absolute paths and symlinks leaving the root are
/// refused.
#[derive(Debug, Clone)]
pub struct FileSource {
    /// Root directory.
    pub root: PathBuf,
    /// Subdirectories of the root that policies of every namespace may read.
    pub shared_dirs: Vec<String>,
}

impl FileSource {
    /// A file source over `root` with `shared_dirs` readable by every namespace.
    pub fn new(root: impl Into<PathBuf>, shared_dirs: Vec<String>) -> Self {
        FileSource {
            root: root.into(),
            shared_dirs,
        }
    }
}

/// Checks that a policy in `namespace` may read `path`: its first segment is `namespace` or
/// one of `shared_dirs`, and something follows it (`<namespace>/<file>`).
pub fn file_path_permitted(
    path: &str,
    namespace: &str,
    shared_dirs: &[String],
) -> Result<(), SourceError> {
    let mut parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
    let first = parts.next().unwrap_or_default();
    let rest = parts.next().is_some();
    if rest && (first == namespace || shared_dirs.iter().any(|d| d == first)) {
        return Ok(());
    }
    let shared = if shared_dirs.is_empty() {
        String::new()
    } else {
        format!(" or a shared directory ({})", shared_dirs.join(", "))
    };
    Err(SourceError::NotPermitted(format!(
        "file:{path} is outside the policy's directory: the path must start with {namespace}/{shared}"
    )))
}

/// Resolves `path` under `root`, refusing escapes.
pub fn resolve_under(root: &Path, path: &str) -> Result<PathBuf, SourceError> {
    let rel = Path::new(path);
    if path.is_empty()
        || rel.is_absolute()
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(SourceError::Invalid(format!(
            "file path {path:?} must be relative without '..'"
        )));
    }
    let root = root
        .canonicalize()
        .map_err(|e| SourceError::Fetch(format!("spec root: {e}")))?;
    let full = root.join(rel);
    let real = full.canonicalize().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => SourceError::NotFound(format!("file:{path}")),
        _ => SourceError::Fetch(format!("file:{path}: {e}")),
    })?;
    if !real.starts_with(&root) {
        return Err(SourceError::NotPermitted(format!(
            "file:{path} leaves the spec root"
        )));
    }
    Ok(real)
}

impl PolicySource for FileSource {
    fn kind(&self) -> SourceKind {
        SourceKind::File
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn permits(&self, spec: &SourceSpec, policy: &PolicyKey) -> Result<(), SourceError> {
        let f = spec
            .source
            .file
            .as_ref()
            .ok_or_else(|| SourceError::Invalid("file missing".into()))?;
        file_path_permitted(&f.path, &policy.namespace, &self.shared_dirs)
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
            self.permits(spec, &ctx.policy)?;
            let f = spec
                .source
                .file
                .as_ref()
                .ok_or_else(|| SourceError::Invalid("file missing".into()))?;
            let path = resolve_under(&self.root, &f.path)?;
            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|e| SourceError::Fetch(format!("file:{}: {e}", f.path)))?;
            if !meta.is_file() {
                return Err(SourceError::NotFound(format!(
                    "file:{} is not a file",
                    f.path
                )));
            }
            if meta.len() > ctx.limits.max_document_bytes {
                return Err(SourceError::Invalid(format!(
                    "file:{} larger than {} bytes",
                    f.path, ctx.limits.max_document_bytes
                )));
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| SourceError::Fetch(format!("file:{}: {e}", f.path)))?;
            let version = meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| format!("{}.{}:{}", d.as_secs(), d.subsec_nanos(), meta.len()));
            Ok(FetchedDocument {
                digest: Digest::sha256(&bytes),
                bytes: Bytes::from(bytes),
                media_type: media_type_of(&f.path),
                origin: format!("file:{}", f.path),
                fetched_at: crate::now(),
                version,
                verified_by: None,
            })
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        Some(FILE_REFRESH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_paths_stay_under_the_root() {
        let dir = std::env::temp_dir().join(format!("fastwaf-src-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.json"), b"{}").unwrap();
        assert!(resolve_under(&dir, "sub/a.json").is_ok());
        assert!(matches!(
            resolve_under(&dir, "../etc/passwd"),
            Err(SourceError::Invalid(_))
        ));
        assert!(matches!(
            resolve_under(&dir, "/etc/passwd"),
            Err(SourceError::Invalid(_))
        ));
        assert!(matches!(
            resolve_under(&dir, "sub/missing.json"),
            Err(SourceError::NotFound(_))
        ));
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(dir.join("escape"));
            std::os::unix::fs::symlink("/etc", dir.join("escape")).unwrap();
            assert!(matches!(
                resolve_under(&dir, "escape/hostname"),
                Err(SourceError::NotPermitted(_)) | Err(SourceError::NotFound(_))
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_paths_start_with_the_policy_namespace_or_a_shared_directory() {
        let shared = vec!["shared".to_owned()];
        assert!(file_path_permitted("shop/orders.yaml", "shop", &[]).is_ok());
        assert!(file_path_permitted("shop/v1/orders.yaml", "shop", &[]).is_ok());
        assert!(file_path_permitted("./shop/orders.yaml", "shop", &[]).is_ok());
        assert!(file_path_permitted("shared/common.yaml", "shop", &shared).is_ok());
        for (path, ns) in [
            ("infra/edge.yaml", "shop"),
            ("orders.yaml", "shop"),
            ("shop", "shop"),
            ("shop/", "shop"),
            ("shared/common.yaml", "shop"),
            ("shopping/orders.yaml", "shop"),
        ] {
            assert!(
                matches!(
                    file_path_permitted(path, ns, &[]),
                    Err(SourceError::NotPermitted(_))
                ),
                "{path}"
            );
        }
        let e = file_path_permitted("infra/edge.yaml", "shop", &shared).unwrap_err();
        assert!(e.to_string().contains("shop/"), "{e}");
        assert!(e.to_string().contains("shared"), "{e}");
    }

    #[tokio::test]
    async fn file_source_refuses_another_namespace_before_reading() {
        let dir = std::env::temp_dir().join(format!("fastwaf-src-ns-{}", std::process::id()));
        for d in ["shop", "infra", "shared"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
            std::fs::write(dir.join(d).join("a.json"), b"{}").unwrap();
        }
        let src = FileSource::new(&dir, vec!["shared".into()]);
        let spec = |path: &str| SourceSpec {
            kind: SourceKind::File,
            source: crate::crd::OpenApiSourceSpec {
                name: "orders".into(),
                file: Some(crate::crd::FileSourceSpec { path: path.into() }),
                ..Default::default()
            },
        };
        let ctx = SourceCtx {
            policy: PolicyKey::new("shop", "orders-api"),
            client: kube::Client::try_from(kube::Config::new(
                "http://127.0.0.1:1".parse().unwrap(),
            ))
            .unwrap(),
            limits: crate::plugin::SourceLimits::default(),
            grants: Arc::default(),
            previous: None,
        };
        assert!(src.fetch(&spec("shop/a.json"), &ctx).await.is_ok());
        assert!(src.fetch(&spec("shared/a.json"), &ctx).await.is_ok());
        assert!(matches!(
            src.fetch(&spec("infra/a.json"), &ctx).await,
            Err(SourceError::NotPermitted(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_types() {
        assert_eq!(
            media_type_of("openapi.yaml").as_deref(),
            Some("application/yaml")
        );
        assert_eq!(
            media_type_of("spec.json.gz").as_deref(),
            Some("application/json")
        );
        assert_eq!(media_type_of("x"), None);
    }
}
