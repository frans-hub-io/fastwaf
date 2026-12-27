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
/// Manifest format of gateway snapshots (L4 gateway contract §4.3). WAF data planes do not
/// read it, so a pusher that writes only this format never reaches a WAF pod.
pub const GATEWAY_MANIFEST_FORMAT: u32 = 2;
/// Gateway manifest formats the gateway data plane reads.
pub const SUPPORTED_GATEWAY_MANIFEST_FORMATS: &[u32] = &[2];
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
    /// Gateway settings (`GwSettingsIr`), one; the `settings` of a gateway manifest.
    GwSettings,
    /// Gateway listeners and routes (`GwTopologyIr`), one; the `bindings` of a gateway manifest.
    GwTopology,
    /// Addresses of one backend Service (`EndpointsIr`).
    GwEndpoints,
    /// One attached protocol policy (`MqttPolicyIr`).
    GwPolicy,
    /// One client CA bundle (`ClientCaIr`).
    GwClientCa,
    /// One listener certificate with its private key (`TlsCertIr`). Secret: never cached,
    /// listed or served back.
    GwTlsCert,
    /// Client secret and cookie keys of one OpenID Connect login (`OidcCredentialsIr`). Secret,
    /// as `GwTlsCert`.
    GwOidcCredentials,
    /// The users of one rule with basic authentication (`BasicUsersIr`). Secret, as
    /// `GwTlsCert`.
    GwBasicUsers,
}

impl ObjectKind {
    /// True for the gateway's own kinds, only in gateway manifests (format 2). The other kinds
    /// make up a WAF snapshot, or the WAF part of a gateway manifest.
    pub fn is_gateway(self) -> bool {
        matches!(
            self,
            ObjectKind::GwSettings
                | ObjectKind::GwTopology
                | ObjectKind::GwEndpoints
                | ObjectKind::GwPolicy
                | ObjectKind::GwClientCa
                | ObjectKind::GwTlsCert
                | ObjectKind::GwOidcCredentials
                | ObjectKind::GwBasicUsers
        )
    }

    /// True for kinds that carry private keys or other secrets (`GW_TLS_CERT`,
    /// `GW_OIDC_CREDENTIALS` and `GW_BASIC_USERS`).
    pub fn is_secret(self) -> bool {
        matches!(
            self,
            ObjectKind::GwTlsCert | ObjectKind::GwOidcCredentials | ObjectKind::GwBasicUsers
        )
    }
}

/// Which manifest family a verification is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Waf,
    Gateway,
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
        let manifest = Self::decode(bytes)?;
        manifest.verify()?;
        Ok(manifest)
    }

    /// Decodes and [verifies](Manifest::verify_gateway) a gateway manifest.
    pub fn from_gateway_bytes(bytes: &[u8]) -> Result<Self, SnapshotError> {
        let manifest = Self::decode(bytes)?;
        manifest.verify_gateway()?;
        Ok(manifest)
    }

    fn decode(bytes: &[u8]) -> Result<Self, SnapshotError> {
        serde_json::from_slice(bytes).map_err(|e| SnapshotError::Decode {
            object: "manifest".into(),
            message: e.to_string(),
        })
    }

    /// §5.3 step 1 and the §5.1 limits: digest, formats, object count and size, unique
    /// digests, `settings`/`bindings` listed with their kinds, `plugin` set exactly on
    /// `EXTENSION` objects. Gateway formats and gateway kinds are refused.
    pub fn verify(&self) -> Result<(), SnapshotError> {
        self.verify_family(SUPPORTED_MANIFEST_FORMATS, Family::Waf)
    }

    /// The gateway counterpart of [`Manifest::verify`]: the format must be a gateway format,
    /// `settings` must name a `GW_SETTINGS` object and `bindings` a `GW_TOPOLOGY` object,
    /// and no gateway object has a `plugin`.
    ///
    /// A gateway manifest may also list the objects of one WAF snapshot (its WAF part): then
    /// exactly one `SETTINGS` and one `BINDINGS`, with any number of the other WAF kinds. Which
    /// digests they are is said by the `GW_SETTINGS` object, not here.
    pub fn verify_gateway(&self) -> Result<(), SnapshotError> {
        self.verify_family(SUPPORTED_GATEWAY_MANIFEST_FORMATS, Family::Gateway)
    }

    /// [`Manifest::verify_gateway`] for gateway formats, [`Manifest::verify`] otherwise.
    pub fn verify_any(&self) -> Result<(), SnapshotError> {
        if SUPPORTED_GATEWAY_MANIFEST_FORMATS.contains(&self.format) {
            self.verify_gateway()
        } else {
            self.verify()
        }
    }

    fn verify_family(&self, formats: &[u32], family: Family) -> Result<(), SnapshotError> {
        let computed = self.compute_digest().map_err(|e| SnapshotError::Decode {
            object: "manifest".into(),
            message: e.to_string(),
        })?;
        if computed != self.digest {
            return Err(SnapshotError::Digest {
                object: "manifest".into(),
            });
        }
        if !formats.contains(&self.format) {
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
            if object.kind.is_gateway() && family == Family::Waf {
                return Err(invalid(format!(
                    "object {} of kind {:?} in a WAF manifest",
                    object.digest, object.kind
                )));
            }
            if (object.kind == ObjectKind::Extension) != object.plugin.is_some() {
                return Err(invalid(format!("object {} plugin field", object.digest)));
            }
        }
        let (settings, bindings) = match family {
            Family::Waf => (ObjectKind::Settings, ObjectKind::Bindings),
            Family::Gateway => (ObjectKind::GwSettings, ObjectKind::GwTopology),
        };
        if family == Family::Gateway && self.objects.iter().any(|o| !o.kind.is_gateway()) {
            for kind in [ObjectKind::Settings, ObjectKind::Bindings] {
                let n = self.objects.iter().filter(|o| o.kind == kind).count();
                if n != 1 {
                    return Err(invalid(format!("{n} {kind:?} objects in the WAF part")));
                }
            }
        }
        for (digest, kind) in [(self.settings, settings), (self.bindings, bindings)] {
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

    pub(crate) fn gateway_sample(epoch: u64, sequence: u64) -> Manifest {
        let settings = Digest::sha256(b"gw-settings");
        let topology = Digest::sha256(b"gw-topology");
        let object = |digest, kind| ObjectRef {
            digest,
            kind,
            format: 1,
            size: 10,
            plugin: None,
        };
        Manifest {
            format: GATEWAY_MANIFEST_FORMAT,
            epoch,
            sequence,
            created_at: "2026-12-19T10:00:00Z".parse().unwrap(),
            controller: "0.1.4".into(),
            settings,
            bindings: topology,
            objects: vec![
                object(settings, ObjectKind::GwSettings),
                object(topology, ObjectKind::GwTopology),
                object(Digest::sha256(b"gw-endpoints"), ObjectKind::GwEndpoints),
                object(Digest::sha256(b"gw-policy"), ObjectKind::GwPolicy),
                object(Digest::sha256(b"gw-client-ca"), ObjectKind::GwClientCa),
                object(Digest::sha256(b"gw-tls-cert"), ObjectKind::GwTlsCert),
                object(Digest::sha256(b"gw-oidc"), ObjectKind::GwOidcCredentials),
                object(Digest::sha256(b"gw-basic"), ObjectKind::GwBasicUsers),
            ],
            digest: Digest::from_bytes([0; 32]),
        }
        .seal()
        .unwrap()
    }

    /// Canonical bytes of `sample(7, 1532)`: a change here changes what every WAF pod
    /// verifies.
    const GOLDEN_FORMAT_1: &str = concat!(
        r#"{"bindings":"sha256:1f7378b5c19e6bafe2eaeb0c3404de571bac942248db6119b20dfe74d0581b4c","#,
        r#""controller":"0.1.0","createdAt":"2026-12-12T10:00:00Z","#,
        r#""digest":"sha256:a5c5cd63f61f254d0213abfac2dceed7b76c697ce0e14a13ec506bc8f67e6a94","#,
        r#""epoch":7,"format":1,"objects":["#,
        r#"{"digest":"sha256:cde0fb0dec1400c54a0f7e7eafa73624c53e4da258bbd34b3380a0defeba95c1","#,
        r#""format":1,"kind":"SETTINGS","plugin":null,"size":10},"#,
        r#"{"digest":"sha256:1f7378b5c19e6bafe2eaeb0c3404de571bac942248db6119b20dfe74d0581b4c","#,
        r#""format":1,"kind":"BINDINGS","plugin":null,"size":10},"#,
        r#"{"digest":"sha256:823412d1eacb67956220e532959f0104603057c88704863ca38e7cd188fda812","#,
        r#""format":1,"kind":"POLICY","plugin":null,"size":10}],"#,
        r#""sequence":1532,"#,
        r#""settings":"sha256:cde0fb0dec1400c54a0f7e7eafa73624c53e4da258bbd34b3380a0defeba95c1"}"#
    );
    const GOLDEN_FORMAT_1_DIGEST: &str =
        "sha256:a5c5cd63f61f254d0213abfac2dceed7b76c697ce0e14a13ec506bc8f67e6a94";

    #[test]
    fn golden_format_1_manifest() {
        let m = sample(7, 1532);
        let bytes = m.to_canonical_bytes().unwrap();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), GOLDEN_FORMAT_1);
        assert_eq!(m.digest.to_string(), GOLDEN_FORMAT_1_DIGEST);
        assert_eq!(
            m.compute_digest().unwrap().to_string(),
            GOLDEN_FORMAT_1_DIGEST
        );
        assert_eq!(Manifest::from_bytes(GOLDEN_FORMAT_1.as_bytes()).unwrap(), m);
    }

    #[test]
    fn kind_names_and_classes() {
        let names: Vec<String> = [
            ObjectKind::Settings,
            ObjectKind::Bindings,
            ObjectKind::Policy,
            ObjectKind::Ruleset,
            ObjectKind::ApiModel,
            ObjectKind::Extension,
            ObjectKind::GwSettings,
            ObjectKind::GwTopology,
            ObjectKind::GwEndpoints,
            ObjectKind::GwPolicy,
            ObjectKind::GwClientCa,
            ObjectKind::GwTlsCert,
            ObjectKind::GwOidcCredentials,
            ObjectKind::GwBasicUsers,
        ]
        .iter()
        .map(|k| serde_json::to_string(k).unwrap())
        .collect();
        assert_eq!(
            names,
            [
                "\"SETTINGS\"",
                "\"BINDINGS\"",
                "\"POLICY\"",
                "\"RULESET\"",
                "\"API_MODEL\"",
                "\"EXTENSION\"",
                "\"GW_SETTINGS\"",
                "\"GW_TOPOLOGY\"",
                "\"GW_ENDPOINTS\"",
                "\"GW_POLICY\"",
                "\"GW_CLIENT_CA\"",
                "\"GW_TLS_CERT\"",
                "\"GW_OIDC_CREDENTIALS\"",
                "\"GW_BASIC_USERS\"",
            ]
        );
        let gateway: Vec<ObjectKind> = gateway_sample(1, 1)
            .objects
            .iter()
            .map(|o| o.kind)
            .collect();
        assert!(gateway.iter().all(|k| k.is_gateway()));
        assert_eq!(
            gateway.iter().filter(|k| k.is_secret()).collect::<Vec<_>>(),
            [
                &ObjectKind::GwTlsCert,
                &ObjectKind::GwOidcCredentials,
                &ObjectKind::GwBasicUsers
            ]
        );
        for k in sample(1, 1).objects.iter().map(|o| o.kind) {
            assert!(!k.is_gateway() && !k.is_secret());
        }
        assert!(!ObjectKind::Extension.is_gateway());
    }

    #[test]
    fn verify_refuses_gateway_format_and_kinds() {
        let g = gateway_sample(3, 9);
        assert!(matches!(g.verify(), Err(SnapshotError::Format { .. })));
        let bytes = g.to_canonical_bytes().unwrap();
        assert!(matches!(
            Manifest::from_bytes(&bytes),
            Err(SnapshotError::Format { .. })
        ));

        let mut as_one = g.clone();
        as_one.format = MANIFEST_FORMAT;
        assert!(matches!(
            as_one.seal().unwrap().verify(),
            Err(SnapshotError::Format { .. })
        ));

        for kind in [
            ObjectKind::GwSettings,
            ObjectKind::GwTopology,
            ObjectKind::GwEndpoints,
            ObjectKind::GwPolicy,
            ObjectKind::GwClientCa,
            ObjectKind::GwTlsCert,
            ObjectKind::GwOidcCredentials,
            ObjectKind::GwBasicUsers,
        ] {
            let mut m = sample(1, 1);
            m.objects.push(ObjectRef {
                digest: Digest::sha256(b"smuggled"),
                kind,
                format: 1,
                size: 10,
                plugin: None,
            });
            let m = m.seal().unwrap();
            assert!(
                matches!(m.verify(), Err(SnapshotError::Format { .. })),
                "{kind:?} accepted in a WAF manifest"
            );
            assert!(matches!(m.verify_any(), Err(SnapshotError::Format { .. })));
        }
    }

    #[test]
    fn verify_gateway_takes_a_whole_waf_part_and_refuses_format_1() {
        let g = gateway_sample(3, 9);
        g.verify_gateway().unwrap();
        g.verify_any().unwrap();
        let bytes = g.to_canonical_bytes().unwrap();
        assert_eq!(Manifest::from_gateway_bytes(&bytes).unwrap(), g);
        assert!(
            std::str::from_utf8(&bytes)
                .unwrap()
                .contains(r#""kind":"GW_TLS_CERT""#)
        );

        let waf = sample(1, 1);
        assert!(matches!(
            waf.verify_gateway(),
            Err(SnapshotError::Format { .. })
        ));
        assert!(matches!(
            Manifest::from_gateway_bytes(&waf.to_canonical_bytes().unwrap()),
            Err(SnapshotError::Format { .. })
        ));
        waf.verify_any().unwrap();

        let mut as_two = waf.clone();
        as_two.format = GATEWAY_MANIFEST_FORMAT;
        assert!(matches!(
            as_two.seal().unwrap().verify_gateway(),
            Err(SnapshotError::Format { .. })
        ));

        let with = |kinds: &[(ObjectKind, Option<&str>)]| {
            let mut m = gateway_sample(1, 1);
            for (i, (kind, plugin)) in kinds.iter().enumerate() {
                m.objects.push(ObjectRef {
                    digest: Digest::sha256(format!("waf-{i}").as_bytes()),
                    kind: *kind,
                    format: 1,
                    size: 10,
                    plugin: plugin.map(str::to_owned),
                });
            }
            m.seal().unwrap()
        };
        let (settings, bindings) = ((ObjectKind::Settings, None), (ObjectKind::Bindings, None));
        let policy = (ObjectKind::Policy, None);
        let whole = with(&[
            settings,
            bindings,
            policy,
            (ObjectKind::Ruleset, None),
            (ObjectKind::ApiModel, None),
            (ObjectKind::Extension, Some("response-validation")),
        ]);
        whole.verify_gateway().unwrap();
        assert!(whole.verify().is_err(), "still not a WAF manifest");
        for (why, m) in [
            ("no settings", with(&[bindings, policy])),
            ("no bindings", with(&[settings, policy])),
            ("two bindings", with(&[settings, bindings, bindings])),
            (
                "extension without plugin",
                with(&[settings, bindings, (ObjectKind::Extension, None)]),
            ),
            (
                "policy with plugin",
                with(&[settings, bindings, (ObjectKind::Policy, Some("x"))]),
            ),
        ] {
            assert!(
                matches!(m.verify_gateway(), Err(SnapshotError::Format { .. })),
                "{why}"
            );
        }

        let mut plugin = gateway_sample(1, 1);
        plugin.objects[3].plugin = Some("mqtt".into());
        assert!(matches!(
            plugin.seal().unwrap().verify_gateway(),
            Err(SnapshotError::Format { .. })
        ));

        let mut swapped = gateway_sample(1, 1);
        std::mem::swap(&mut swapped.settings, &mut swapped.bindings);
        assert!(matches!(
            swapped.seal().unwrap().verify_gateway(),
            Err(SnapshotError::Format { .. })
        ));

        let mut unlisted = gateway_sample(1, 1);
        unlisted.objects.remove(1);
        assert!(matches!(
            unlisted.seal().unwrap().verify_gateway(),
            Err(SnapshotError::Format { .. })
        ));

        let mut tampered = gateway_sample(1, 1);
        tampered.sequence += 1;
        assert!(matches!(
            tampered.verify_gateway(),
            Err(SnapshotError::Digest { .. })
        ));
        assert!(matches!(
            tampered.verify_any(),
            Err(SnapshotError::Digest { .. })
        ));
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
