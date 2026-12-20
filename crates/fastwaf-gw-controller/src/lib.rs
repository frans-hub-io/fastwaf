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

use std::collections::BTreeMap;
use std::net::SocketAddr;

use fastwaf_gw_model::ir::{BudgetIr, DrainIr, ListenerLimitsIr, UdpDefaultsIr};
use fastwaf_snapshot::TlsFiles;
use k8s_openapi::api::core::v1::ResourceRequirements;
use tokio_util::sync::CancellationToken;

pub mod certs;
pub mod metrics;
pub mod model;
pub mod plan;
pub mod provision;
pub mod rbac;
mod runtime;
pub mod status;

pub use plan::CONTROLLER_NAME;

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
    /// `imagePullPolicy` (default `IfNotPresent`).
    pub image_pull_policy: String,
    /// `imagePullSecrets` names.
    pub image_pull_secrets: Vec<String>,
    /// Secret with the proxies' snapshot server certificate (`tls.crt`, `tls.key`, `ca.crt`),
    /// in the controller namespace.
    pub tls_secret: String,
    /// SAN the controller's client certificate carries; the proxies require it.
    pub controller_san: String,
    /// DNS name the proxies' server certificate carries; the controller verifies it.
    pub proxy_san: String,
    /// Labels of the controller pods (NetworkPolicy ingress to 9444).
    pub controller_pod_labels: BTreeMap<String, String>,
    /// NetworkPolicy peers allowed to scrape 9090 (`networkPolicy.monitoringSelectors`).
    pub monitoring_selectors: Vec<serde_json::Value>,
    /// L4 limits written on every listener (`gateway.proxy.limits`, amendment A12).
    pub listener_limits: ListenerLimitsIr,
    /// UDP session settings of every Gateway (`gateway.proxy.limits`, amendment A12).
    pub udp: UdpDefaultsIr,
    /// ServiceAccount of the proxy pods; empty leaves `serviceAccountName` unset.
    pub service_account: String,
    /// `nodeSelector`, `affinity` and `tolerations` of the proxy pods, copied as given.
    pub scheduling: serde_json::Map<String, serde_json::Value>,
}

impl DataPlaneTemplate {
    /// Problems with the configured listener and UDP limits; the controller refuses to start
    /// with any.
    pub fn limit_problems(&self) -> Vec<String> {
        let mut out = self.listener_limits.problems();
        out.extend(self.udp.problems());
        out
    }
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
///
/// Settings that `fastwaf gateway controller` has no flag for yet are read from the
/// environment when the template leaves them empty (the chart sets them):
/// `FASTWAF_GATEWAY_PROXY_TLS_SECRET`, `FASTWAF_CONTROLLER_SAN`, `FASTWAF_GATEWAY_PROXY_SAN`,
/// `FASTWAF_GATEWAY_CONTROLLER_LABELS` (JSON object), `FASTWAF_GATEWAY_MONITORING_SELECTORS`
/// (JSON array), `FASTWAF_GATEWAY_IMAGE_PULL_POLICY`, `FASTWAF_GATEWAY_IMAGE_PULL_SECRETS`
/// (comma-separated), `FASTWAF_GATEWAY_PROXY_RESOURCES` (JSON),
/// `FASTWAF_GATEWAY_PROXY_SERVICE_ACCOUNT`, `FASTWAF_GATEWAY_PROXY_SCHEDULING` (JSON object with
/// `nodeSelector`, `affinity`, `tolerations`) and `POD_NAME`.
pub async fn run(cfg: GatewayControllerConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let client = kube::Client::try_default().await?;
    runtime::run(runtime::with_env_defaults(cfg), client, shutdown).await
}

/// [`run`] with a given API client (tests run the controller against a local API server).
pub async fn run_with_client(
    cfg: GatewayControllerConfig,
    client: kube::Client,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    runtime::run(runtime::with_env_defaults(cfg), client, shutdown).await
}
