//! FastWAF controller (contract §2.3, §5, §6, §7, §8.4, §10).

pub mod crd;
pub mod entitlements;
pub mod lower;
pub mod merge;

/// Current time (chrono without its `clock` feature).
pub fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
}
pub mod analyze;
pub mod build;
pub mod config;
pub mod controller;
pub mod leader;
pub mod metrics;
pub mod model;
pub mod plan;
pub mod plugin;
pub mod sources;
pub mod status;

pub use config::ControllerConfig;
pub use controller::{ControllerOptions, run_controller, run_controller_with};
pub use crd::{FastWafPolicy, FastWafPolicySpec, FastWafPolicyStatus, crd_yaml};
pub use entitlements::{
    CommunityEntitlements, Edition, EntitlementState, Entitlements, LicenseStatus,
};
pub use plugin::{ControllerPlugins, PolicyExtension, PolicySource, SourceKind};
