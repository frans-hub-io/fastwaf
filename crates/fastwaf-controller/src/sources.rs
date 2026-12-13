//! Community spec sources (ADR-29): `configMapRef`, `inline`, `file`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use fastwaf_core::{BoxFut, Digest, Feature};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::Api;

use crate::plugin::{
    FetchedDocument, PolicySource, SourceCtx, SourceError, SourceKind, SourceSpec,
};

/// How often `file` sources are re-read (files have no watch).
pub const FILE_REFRESH: Duration = Duration::from_secs(30);

/// The Community sources.
pub fn community_sources(file_root: impl Into<PathBuf>) -> Vec<Arc<dyn PolicySource>> {
    vec![
        Arc::new(ConfigMapSource),
        Arc::new(InlineSource),
        Arc::new(FileSource {
            root: file_root.into(),
        }),
    ]
}

fn media_type_of(name: &str) -> Option<String> {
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
            let bytes: Vec<u8> = if let Some(v) = cm.data.as_ref().and_then(|d| d.get(&r.key)) {
                v.as_bytes().to_vec()
            } else if let Some(v) = cm.binary_data.as_ref().and_then(|d| d.get(&r.key)) {
                v.0.clone()
            } else {
                return Err(SourceError::NotFound(format!("{shown}: key not found")));
            };
            if bytes.len() as u64 > ctx.limits.max_config_map_bytes {
                return Err(SourceError::Invalid(format!(
                    "{shown}: larger than {} bytes",
                    ctx.limits.max_config_map_bytes
                )));
            }
            Ok(FetchedDocument {
                digest: Digest::sha256(&bytes),
                bytes: Bytes::from(bytes),
                media_type: media_type_of(&r.key),
                origin: shown,
                fetched_at: crate::now(),
                version: cm.metadata.resource_version.clone(),
            })
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        None
    }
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
            })
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        None
    }
}

/// `file`: a relative path under the configured root (mounted spec volumes). Paths with `..`,
/// absolute paths and symlinks leaving the root are refused.
#[derive(Debug, Clone)]
pub struct FileSource {
    /// Root directory.
    pub root: PathBuf,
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

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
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
