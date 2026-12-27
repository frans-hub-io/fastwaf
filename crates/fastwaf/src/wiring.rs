//! What a binary built on the FastWAF crates wires in (contract §2.2: both editions expose the
//! same subcommands and configuration; only the plugins, licensing and edition name differ).
//!
//! The Community `fastwaf` binary runs [`crate::cli::main_with`] with [`Wiring::community`].
//! Another edition builds its own binary on this library: it starts from
//! [`Wiring::community`], adds its plugins to the registry and the controller plugins, supplies
//! its `Entitlements` (and, when it evaluates real licenses, a `LicenseStateStore`), sets its
//! edition name and calls [`crate::cli::main_with`]. Subcommands of its own go into
//! [`Wiring::commands`] (and their `check-config` roles into [`Wiring::check_config_roles`]);
//! they join the same parser, help and error handling as the Community subcommands. This crate
//! never names such an edition.

use std::sync::Arc;

use fastwaf_controller::{
    CommunityEntitlements, ControllerConfig, ControllerPlugins, Entitlements, LicenseStateStore,
};
use fastwaf_core::{Feature, PluginRegistry};

use crate::check_config::CheckConfigRole;
use crate::cli::ExtraCommand;

/// Builds the data-plane plugin registry.
pub type RegistryFn = Arc<dyn Fn() -> PluginRegistry + Send + Sync>;
/// Adds the plugins that need the data-plane configuration: may register exporters into the
/// registry and returns the services for the internal listener (contract §15.10).
pub type DataPlanePluginsFn = Arc<
    dyn Fn(
            &fastwaf_dataplane::DataPlaneConfig,
            &mut PluginRegistry,
        ) -> anyhow::Result<Vec<Arc<dyn fastwaf_dataplane::PeerService>>>
        + Send
        + Sync,
>;
/// Builds the controller plugins for a configuration.
pub type ControllerPluginsFn = Arc<dyn Fn(&ControllerConfig) -> ControllerPlugins + Send + Sync>;
/// Builds the controller's licensing for a configuration.
pub type LicensingFn = Arc<dyn Fn(&ControllerConfig) -> Licensing + Send + Sync>;

/// The controller's licensing: the entitlements and, for an evaluator of real licenses, its
/// persisted state (the controller then watches the license Secret).
#[derive(Clone)]
pub struct Licensing {
    /// Passed to `run_controller`.
    pub entitlements: Arc<dyn Entitlements>,
    /// Persisted license state (`ControllerOptions::license_state`).
    pub state: Option<Arc<dyn LicenseStateStore>>,
}

/// The wiring of one binary.
#[derive(Clone)]
pub struct Wiring {
    /// Edition name: printed by `fastwaf version`, used as the metrics `edition` label.
    pub edition: &'static str,
    /// Data-plane plugins that need no configuration. The controller compiles policies with
    /// them, and the data plane, the proxies of FastWAF's own gateway and the offline
    /// subcommands run them.
    pub registry: RegistryFn,
    /// Enterprise features the offline subcommands (`compile`, `test`, `glue`, `conformance`)
    /// treat as licensed; they read no license (Community: none).
    pub offline_features: Vec<Feature>,
    /// Data-plane plugins configured from `plugins.<id>`, with their internal-listener services
    /// (Community: none).
    pub dataplane_plugins: DataPlanePluginsFn,
    /// Controller plugins.
    pub controller_plugins: ControllerPluginsFn,
    /// Controller licensing.
    pub licensing: LicensingFn,
    /// Extra lines `fastwaf version` prints after the edition.
    pub version_notes: Vec<String>,
    /// Subcommands added to the Community ones (none in Community).
    pub commands: Vec<ExtraCommand>,
    /// `fastwaf check-config --role` values added to `controller` and `dataplane` (none in
    /// Community).
    pub check_config_roles: Vec<CheckConfigRole>,
}

impl Wiring {
    /// Community: built-in plugins, [`CommunityEntitlements`], no license state.
    pub fn community() -> Self {
        Wiring {
            edition: crate::EDITION,
            registry: Arc::new(crate::community_registry),
            offline_features: Vec::new(),
            dataplane_plugins: Arc::new(|_, _| Ok(Vec::new())),
            controller_plugins: Arc::new(|cfg: &ControllerConfig| {
                let mut plugins = ControllerPlugins::community_for(&cfg.sources);
                let keys = crate::key_sets::KeySetSource::new(&cfg.sources.remote);
                plugins.sources.push(Arc::new(keys));
                plugins
            }),
            licensing: Arc::new(|_: &ControllerConfig| Licensing {
                entitlements: Arc::new(CommunityEntitlements::new()),
                state: None,
            }),
            version_notes: Vec::new(),
            commands: Vec::new(),
            check_config_roles: Vec::new(),
        }
    }
}

impl std::fmt::Debug for Wiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wiring")
            .field("edition", &self.edition)
            .field("commands", &self.commands)
            .field("check_config_roles", &self.check_config_roles)
            .finish_non_exhaustive()
    }
}
