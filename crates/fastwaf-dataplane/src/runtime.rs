//! Data-plane settings of the `FastWafInstallation`, delivered in the `SETTINGS` object of a
//! snapshot ([`RuntimeSettingsIr`]) and applied without a restart.
//!
//! Each setting that is present replaces the value of the configuration file; the others keep
//! it, so a snapshot without runtime settings restores the file's values. Settings that do not
//! validate are refused as a whole and the ones in force stay.

use std::sync::{Arc, Mutex};

use fastwaf_core::ConfigError;
use fastwaf_ir::RuntimeSettingsIr;

use crate::config::DataPlaneConfig;
use crate::state::Shared;

/// The configuration with the runtime settings applied over it.
pub fn overlay(
    base: &DataPlaneConfig,
    runtime: Option<&RuntimeSettingsIr>,
) -> Result<DataPlaneConfig, ConfigError> {
    let mut cfg = base.clone();
    let Some(r) = runtime else {
        return Ok(cfg);
    };
    if let Some(rule) = &r.client_ip_default {
        cfg.client_ip.default = rule.clone();
    }
    for (kind, rule) in &r.client_ip_gateways {
        cfg.client_ip.gateways.insert(*kind, rule.clone());
    }
    if !r.client_ip_istio_gateways.is_empty() {
        cfg.client_ip.istio_gateways = r.client_ip_istio_gateways.clone();
    }
    if let Some(v) = r.queue_timeout_millis {
        cfg.evaluation.queue_timeout_millis = v;
    }
    if let Some(v) = r.wall_ceiling_millis {
        cfg.evaluation.wall_ceiling_millis = v;
    }
    if let Some(v) = r.audit_stdout {
        cfg.audit.stdout = v;
    }
    if let Some(v) = r.audit_payload_envelopes {
        cfg.audit.payload_envelopes = v;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Applies the runtime settings of the snapshot in force to the shared state.
pub struct RuntimeApplier {
    shared: Arc<Shared>,
    /// What applies now (`None`: the configuration file).
    current: Mutex<Option<RuntimeSettingsIr>>,
}

impl RuntimeApplier {
    /// An applier for `shared`, whose parts were built from its configuration file.
    pub fn new(shared: Arc<Shared>) -> Self {
        RuntimeApplier {
            shared,
            current: Mutex::new(None),
        }
    }

    /// Reads the store's snapshot and applies its settings when they differ from those in
    /// force. Calls are serialised and each reads the latest snapshot, so the last one wins.
    pub fn sync(&self) {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let Some(snapshot) = self.shared.store.load() else {
            return;
        };
        let wanted = &snapshot.settings.runtime;
        if *current == *wanted {
            return;
        }
        match overlay(&self.shared.cfg, wanted.as_ref()) {
            Ok(cfg) => {
                self.shared.client_ip.replace(&cfg.client_ip);
                self.shared.limiter.set_times(
                    cfg.evaluation.queue_timeout_millis,
                    cfg.evaluation.wall_ceiling_millis,
                );
                self.shared
                    .audit
                    .set_output(cfg.audit.stdout, cfg.audit.payload_envelopes);
                current.clone_from(wanted);
                tracing::info!(
                    installation = wanted.is_some(),
                    "runtime settings applied from the snapshot"
                );
            }
            Err(e) => {
                tracing::error!(path = %e.path, error = %e.message, "runtime settings refused; the settings in force stay");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use fastwaf_ir::ClientIpRuleIr;

    use super::*;

    #[test]
    fn present_settings_replace_the_file_and_the_others_keep_it() {
        let mut base = DataPlaneConfig::default();
        base.evaluation.queue_timeout_millis = 70;
        assert_eq!(overlay(&base, None).unwrap(), base);
        let r = RuntimeSettingsIr {
            client_ip_default: Some(ClientIpRuleIr {
                trusted_hops: 1,
                ..Default::default()
            }),
            wall_ceiling_millis: Some(500),
            audit_stdout: Some(false),
            ..Default::default()
        };
        let cfg = overlay(&base, Some(&r)).unwrap();
        assert_eq!(cfg.client_ip.default.trusted_hops, 1);
        assert_eq!(cfg.evaluation.queue_timeout_millis, 70);
        assert_eq!(cfg.evaluation.wall_ceiling_millis, 500);
        assert!(!cfg.audit.stdout);
        let bad = RuntimeSettingsIr {
            queue_timeout_millis: Some(0),
            ..r
        };
        assert!(overlay(&base, Some(&bad)).is_err());
    }
}
