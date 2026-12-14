//! FastWAF controller (contract §2.3, §5, §6, §7, §8.4, §10).

pub mod crd;
pub mod entitlements;
pub mod freeze;
pub mod lower;
pub mod merge;
pub mod packs;
pub mod payload;

/// Current time (chrono without its `clock` feature).
pub fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
}
pub mod analyze;
pub mod build;
pub mod clientip;
pub mod config;
pub mod controller;
pub mod failopen;
pub mod leader;
pub mod metrics;
pub mod model;
pub mod offline;
pub mod plan;
pub mod plugin;
pub mod rbac;
pub mod sources;
pub mod status;
pub mod summary;

pub use config::ControllerConfig;
pub use controller::{
    ControllerOptions, run_controller, run_controller_with, run_controller_with_options,
};
pub use crd::{FastWafPolicy, FastWafPolicySpec, FastWafPolicyStatus, crd_yaml};
pub use entitlements::{
    ClusterBinding, CommunityEntitlements, Edition, EntitlementState, Entitlements, LicenseDetails,
    LicenseStateStore, LicenseStatus, ProductionClusters,
};
pub use plugin::{ControllerPlugins, ExtensionObject, PolicyExtension, PolicySource, SourceKind};
