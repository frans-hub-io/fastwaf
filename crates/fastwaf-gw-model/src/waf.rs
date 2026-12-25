//! The WAF part of a gateway snapshot.
//!
//! A gateway manifest may list the objects of a WAF snapshot next to its own, named by
//! `GwSettingsIr.waf`. [`waf_manifest`] gives them a manifest of their own, which
//! `fastwaf_snapshot::build_snapshot` turns into the `EngineSnapshot` the proxy serves HTTP
//! routes with. Both come from one verified gateway manifest, so a policy can never be newer
//! or older than the routes it is bound to.

use fastwaf_core::{Digest, SnapshotError};
use fastwaf_snapshot::{MANIFEST_FORMAT, Manifest};

use crate::ir::GwSettingsIr;

/// The WAF manifest inside `gateway`, `None` when it has no WAF part. `gateway` must have
/// passed `Manifest::verify_gateway`, and `settings` must be its `GW_SETTINGS` object.
///
/// The result has format 1, the position, time and controller of `gateway`, and exactly its
/// WAF objects; it is sealed and has passed `Manifest::verify`.
pub fn waf_manifest(
    gateway: &Manifest,
    settings: &GwSettingsIr,
) -> Result<Option<Manifest>, SnapshotError> {
    let Some(waf) = &settings.waf else {
        return Ok(None);
    };
    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        epoch: gateway.epoch,
        sequence: gateway.sequence,
        created_at: gateway.created_at,
        controller: gateway.controller.clone(),
        settings: waf.settings,
        bindings: waf.bindings,
        objects: gateway
            .objects
            .iter()
            .filter(|o| !o.kind.is_gateway())
            .cloned()
            .collect(),
        digest: Digest::from_bytes([0; 32]),
    }
    .seal()
    .map_err(|e| SnapshotError::Decode {
        object: "WAF manifest".into(),
        message: e.to_string(),
    })?;
    manifest.verify()?;
    Ok(Some(manifest))
}

#[cfg(test)]
mod tests {
    use fastwaf_snapshot::ObjectKind;

    use super::*;
    use crate::http::tests::{Parts, built};

    #[test]
    fn the_waf_part_builds_an_engine_snapshot() {
        let Parts {
            manifest,
            objects,
            settings,
            ..
        } = built(|_, _| {});
        let waf = waf_manifest(&manifest, &settings).unwrap().unwrap();
        assert_eq!(waf.format, MANIFEST_FORMAT);
        assert_eq!(waf.position(), manifest.position());
        assert!(waf.objects.iter().all(|o| !o.kind.is_gateway()));
        let engine = fastwaf_snapshot::apply::build_snapshot(
            &waf,
            &objects,
            None,
            &fastwaf_core::PluginRegistry::new(),
            &fastwaf_engine::CompileLimits::default(),
        )
        .unwrap();
        assert_eq!(engine.bindings.routes[0].name, "orders");
        assert_eq!(engine.bindings.routes[0].rule, Some(1));
    }

    #[test]
    fn no_waf_part_and_a_wrong_one() {
        let Parts {
            manifest,
            mut settings,
            ..
        } = built(|_, _| {});
        let topology = manifest.bindings;
        settings.waf.as_mut().unwrap().settings = topology;
        assert!(waf_manifest(&manifest, &settings).is_err());
        settings.waf = None;
        assert_eq!(waf_manifest(&manifest, &settings).unwrap(), None);
        assert!(
            manifest
                .objects
                .iter()
                .any(|o| o.kind == ObjectKind::Policy)
        );
    }
}
