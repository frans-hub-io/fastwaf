//! Snapshot manifest and object kinds (contract §5.1).

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, PluginRegistry, SnapshotError};
use fastwaf_ir::canonical::{CanonicalError, value_to_canonical_vec};
use serde::{Deserialize, Serialize};

/// Manifest format written by this version.
pub const MANIFEST_FORMAT: u32 = 1;
/// Manifest formats this data plane reads (N and N−1).
pub const SUPPORTED_MANIFEST_FORMATS: &[u32] = &[1];
/// Object formats this data plane reads (N and N−1).
pub const SUPPORTED_OBJECT_FORMATS: &[u32] = &[1];
/// Objects per manifest.
pub const MAX_OBJECTS: usize = 10_000;
/// Uncompressed object size.
pub const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Snapshot object kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObjectKind {
    /// Installation settings (`SettingsIr`), one.
    Settings,
    /// Binding table (`BindingTableIr`), one.
    Bindings,
    /// `PolicyIr` of one effective policy.
    Policy,
    /// `RuleSet`, by digest.
    Ruleset,
    /// `ApiModel`, by digest.
    ApiModel,
    /// Enterprise plugin config (`ExtensionIr`), by digest.
    Extension,
}

/// One object listed in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRef {
    /// sha256 of the uncompressed canonical bytes.
    pub digest: Digest,
    /// Kind.
    pub kind: ObjectKind,
    /// Object format.
    pub format: u32,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// Plugin id (`EXTENSION` only).
    pub plugin: Option<String>,
}

/// A snapshot manifest. Its digest is over its canonical JSON without the `digest` field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    /// Manifest format.
    pub format: u32,
    /// Leader Lease `leaseTransitions` when the leader acquired it.
    pub epoch: u64,
    /// Increases per manifest within an epoch.
    pub sequence: u64,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Controller version.
    pub controller: String,
    /// `SETTINGS` object.
    pub settings: Digest,
    /// `BINDINGS` object.
    pub bindings: Digest,
    /// Every object of the snapshot.
    pub objects: Vec<ObjectRef>,
    /// Digest over the manifest without this field.
    pub digest: Digest,
}

fn invalid(message: impl Into<String>) -> SnapshotError {
    SnapshotError::Format {
        message: message.into(),
    }
}

impl Manifest {
    /// `(epoch, sequence)`.
    pub fn position(&self) -> (u64, u64) {
        (self.epoch, self.sequence)
    }

    /// Computes the digest over the canonical JSON without `digest`.
    pub fn compute_digest(&self) -> Result<Digest, CanonicalError> {
        let mut value = serde_json::to_value(self)?;
        if let Some(map) = value.as_object_mut() {
            map.remove("digest");
        }
        Ok(Digest::sha256(&value_to_canonical_vec(&value)?))
    }

    /// Sets `digest` from the content.
    pub fn seal(mut self) -> Result<Self, CanonicalError> {
        self.digest = self.compute_digest()?;
        Ok(self)
    }

    /// Canonical JSON bytes (the `Offer.manifest_json` payload).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        fastwaf_ir::to_canonical_vec(self)
    }

    /// Decodes and [verifies](Manifest::verify) a manifest.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotError> {
        let manifest: Manifest =
            serde_json::from_slice(bytes).map_err(|e| SnapshotError::Decode {
                object: "manifest".into(),
                message: e.to_string(),
            })?;
        manifest.verify()?;
        Ok(manifest)
    }

    /// §5.3 step 1 and the §5.1 limits: digest, formats, object count and size, unique
    /// digests, `settings`/`bindings` listed with their kinds, `plugin` set exactly on
    /// `EXTENSION` objects.
    pub fn verify(&self) -> Result<(), SnapshotError> {
        let computed = self.compute_digest().map_err(|e| SnapshotError::Decode {
            object: "manifest".into(),
            message: e.to_string(),
        })?;
        if computed != self.digest {
            return Err(SnapshotError::Digest {
                object: "manifest".into(),
            });
        }
        if !SUPPORTED_MANIFEST_FORMATS.contains(&self.format) {
            return Err(invalid(format!("manifest format {}", self.format)));
        }
        if self.objects.len() > MAX_OBJECTS {
            return Err(SnapshotError::Budget {
                message: format!("{} objects, limit {MAX_OBJECTS}", self.objects.len()),
            });
        }
        let mut seen = HashSet::new();
        for object in &self.objects {
            if !seen.insert(object.digest) {
                return Err(invalid(format!("duplicate object {}", object.digest)));
            }
            if !SUPPORTED_OBJECT_FORMATS.contains(&object.format) {
                return Err(invalid(format!(
                    "object {} format {}",
                    object.digest, object.format
                )));
            }
            if object.size > MAX_OBJECT_BYTES {
                return Err(SnapshotError::Budget {
                    message: format!("object {} is {} bytes", object.digest, object.size),
                });
            }
            if (object.kind == ObjectKind::Extension) != object.plugin.is_some() {
                return Err(invalid(format!("object {} plugin field", object.digest)));
            }
        }
        for (digest, kind) in [
            (self.settings, ObjectKind::Settings),
            (self.bindings, ObjectKind::Bindings),
        ] {
            if self.object(&digest).map(|o| o.kind) != Some(kind) {
                return Err(invalid(format!("{kind:?} object {digest} not listed")));
            }
        }
        Ok(())
    }

    /// The listed object with this digest.
    pub fn object(&self, digest: &Digest) -> Option<&ObjectRef> {
        self.objects.iter().find(|o| &o.digest == digest)
    }

    /// §5.3 step 4 (extensions): every `EXTENSION` object names a registered plugin.
    pub fn check_plugins(&self, registry: &PluginRegistry) -> Result<(), SnapshotError> {
        let ids: HashSet<String> = registry.plugin_ids().into_iter().map(|p| p.id).collect();
        for object in &self.objects {
            if let Some(plugin) = &object.plugin
                && !ids.contains(plugin)
            {
                return Err(SnapshotError::Compile {
                    object: object.digest.to_string(),
                    diagnostics: vec![Diagnostic::error(
                        codes::DATAPLANE_MISSING_PLUGIN,
                        format!("plugin {plugin} is not registered"),
                    )],
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(epoch: u64, sequence: u64) -> Manifest {
        let settings = Digest::sha256(b"settings");
        let bindings = Digest::sha256(b"bindings");
        let object = |digest, kind| ObjectRef {
            digest,
            kind,
            format: 1,
            size: 10,
            plugin: None,
        };
        Manifest {
            format: 1,
            epoch,
            sequence,
            created_at: "2026-12-12T10:00:00Z".parse().unwrap(),
            controller: "0.1.0".into(),
            settings,
            bindings,
            objects: vec![
                object(settings, ObjectKind::Settings),
                object(bindings, ObjectKind::Bindings),
                object(Digest::sha256(b"policy"), ObjectKind::Policy),
            ],
            digest: Digest::from_bytes([0; 32]),
        }
        .seal()
        .unwrap()
    }

    #[test]
    fn seal_verify_and_tamper() {
        let m = sample(7, 1532);
        m.verify().unwrap();
        let bytes = m.to_canonical_bytes().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with(r#"{"bindings":"sha256:"#));
        assert!(text.contains(r#""createdAt":"2026-12-12T10:00:00Z""#));
        assert!(text.contains(r#""kind":"POLICY""#));
        assert!(text.contains(r#""plugin":null"#));
        assert_eq!(Manifest::from_bytes(&bytes).unwrap(), m);

        let tampered = text.replace("\"sequence\":1532", "\"sequence\":1533");
        assert!(matches!(
            Manifest::from_bytes(tampered.as_bytes()),
            Err(SnapshotError::Digest { .. })
        ));
    }

    #[test]
    fn rejects_unknown_kinds_formats_and_limits() {
        let m = sample(1, 1);
        let text = String::from_utf8(m.to_canonical_bytes().unwrap()).unwrap();
        let unknown = text.replace("\"POLICY\"", "\"FIRMWARE\"");
        assert!(matches!(
            Manifest::from_bytes(unknown.as_bytes()),
            Err(SnapshotError::Decode { .. })
        ));

        let mut f = sample(1, 1);
        f.format = 2;
        let f = f.seal().unwrap();
        assert!(matches!(f.verify(), Err(SnapshotError::Format { .. })));

        let mut big = sample(1, 1);
        big.objects[2].size = MAX_OBJECT_BYTES + 1;
        assert!(matches!(
            big.seal().unwrap().verify(),
            Err(SnapshotError::Budget { .. })
        ));

        let mut missing = sample(1, 1);
        missing.objects.remove(0);
        assert!(matches!(
            missing.seal().unwrap().verify(),
            Err(SnapshotError::Format { .. })
        ));

        let mut ext = sample(1, 1);
        ext.objects[2].kind = ObjectKind::Extension;
        assert!(ext.clone().seal().unwrap().verify().is_err());
        ext.objects[2].plugin = Some("response-validation".into());
        let ext = ext.seal().unwrap();
        ext.verify().unwrap();
        assert!(matches!(
            ext.check_plugins(&PluginRegistry::new()),
            Err(SnapshotError::Compile { .. })
        ));
    }
}
