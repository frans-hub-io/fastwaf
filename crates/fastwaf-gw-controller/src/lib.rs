//! FastWAF Gateway controller: the Gateway API implementation for `TLSRoute`, `TCPRoute` and
//! `UDPRoute` (L4 gateway contract §3.1, §3.2, §4.4, §5).
//!
//! Watches, the pure reconcile function ([`plan::plan_gateway`]), status writes,
//! provisioning of one data plane per Gateway, NetworkPolicy, one `SnapshotPusher` per
//! Gateway (manifest format 2) and the RBAC generator. It reads Gateway API objects as
//! `DynamicObject`s with its own serde views, so the CRD versions are not tied to the
//! `gateway-api` crate.
//!
//! Track C owns this crate; track 0 froze its entry point and [`plan::GatewayPlan`].

use std::net::SocketAddr;

use fastwaf_gw_model::ir::{BudgetIr, DrainIr};
use fastwaf_snapshot::TlsFiles;
use k8s_openapi::api::core::v1::ResourceRequirements;
use tokio_util::sync::CancellationToken;

pub mod plan;

/// The data plane the controller provisions for each accepted Gateway.
#[derive(Clone, Debug, Default)]
pub struct DataPlaneTemplate {
    /// Image of `fastwaf gateway proxy`.
    pub image: String,
    /// Replicas per Gateway (2; 1 allowed for tests).
    pub replicas: i32,
    /// Container resources.
    pub resources: Option<ResourceRequirements>,
    /// Service type: `LoadBalancer` or `ClusterIP`.
    pub service_type: String,
    /// Staged drain timing; also renders `terminationGracePeriodSeconds`.
    pub drain: DrainIr,
    /// Memory budget.
    pub budget: BudgetIr,
}

/// Configuration of `fastwaf gateway controller`.
#[derive(Clone, Debug)]
pub struct GatewayControllerConfig {
    /// Release namespace: data-plane objects live here.
    pub namespace: String,
    /// Namespaces with Roles for Secret and ConfigMap reads; required, non-empty.
    pub gateway_namespaces: Vec<String>,
    /// GatewayClass name (`fastwaf`).
    pub class_name: String,
    /// Data plane template: image, replicas, resources, serviceType, drain, budget.
    pub dataplane: DataPlaneTemplate,
    /// Client certificate for the data planes' :9444 (controller SAN).
    pub snapshot_tls: TlsFiles,
    /// Admin listen address.
    pub admin: SocketAddr,
}

/// Runs the controller until `shutdown` is cancelled.
pub async fn run(cfg: GatewayControllerConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    let _ = (cfg, shutdown);
    todo!("track C: gateway controller")
}
