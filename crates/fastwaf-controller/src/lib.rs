//! FastWAF controller (contract §2.3, §5, §6, §7, §8.4, §10).

pub mod apispec;
pub mod crd;
pub mod entitlements;
pub mod feed;
pub mod freeze;
pub mod inspection;
pub mod installation;
pub mod last_good;
pub mod lower;
pub mod merge;
pub mod packs;
pub mod payload;
pub mod reputation;
pub mod ruleset;

/// Current time (chrono without its `clock` feature).
pub fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
}
pub mod analyze;
mod bounded;
pub mod build;
pub mod clientip;
mod compile_cache;
pub mod config;
pub mod controller;
pub mod failopen;
pub mod gateway_waf;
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
pub mod unconverted;
pub mod waiting;

pub use config::ControllerConfig;
pub use controller::{
    ControllerOptions, run_controller, run_controller_with, run_controller_with_options,
};
pub use crd::{FastWafPolicy, FastWafPolicySpec, FastWafPolicyStatus, crd_yaml, crds};
pub use entitlements::{
    ClusterBinding, CommunityEntitlements, Edition, EntitlementState, Entitlements, LicenseDetails,
    LicenseStateStore, LicenseStatus, ProductionClusters,
};
pub use gateway_waf::{
    GATEWAY_CONTROLLER_NAME, GatewayDelivery, GatewayPart, GatewayRequest, GatewayRoute, GatewayWaf,
};
pub use plugin::{ControllerPlugins, ExtensionObject, PolicyExtension, PolicySource, SourceKind};
