//! FastWAF Gateway controller: the Gateway API implementation for `HTTPRoute`, `GRPCRoute`,
//! `TLSRoute`, `TCPRoute` and `UDPRoute` (L4 gateway contract §3.1, §3.2, §4.4, §5).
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
use std::sync::Arc;

use fastwaf_gw_model::ir::{BudgetIr, DrainIr, ListenerLimitsIr, UdpDefaultsIr};
use fastwaf_snapshot::TlsFiles;
use k8s_openapi::api::core::v1::ResourceRequirements;
use tokio_util::sync::CancellationToken;

pub mod certs;
mod duration;
mod endpoints;
mod http;
pub mod identity;
mod kinds;
mod listener_http;
pub mod metrics;
pub mod model;
pub mod params;
pub mod plan;
pub mod provision;
pub mod rbac;
pub mod refs;
mod route_policy;
pub use route_policy::MAX_INLINE_JWKS;
mod runtime;
pub mod status;
pub mod tenancy;
pub mod waf;

pub use fastwaf_gw_model::ir::{
    DEFAULT_MAX_SILENT_PER_SOURCE, DEFAULT_MEMORY_PERCENT_PER_SOURCE, DEFAULT_SOCKET_BUFFER_BYTES,
};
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
    /// SAN the controller's client certificate carries; the proxies require it.
    pub controller_san: String,
    /// Base of the DNS name each Gateway's proxy certificate carries
    /// (`<gateway uid>.gateway.<proxy_san>`); the controller verifies it per Gateway.
    pub proxy_san: String,
    /// The CA that signs each Gateway's proxy certificate.
    pub issuer: identity::IssuerFiles,
    /// Who may own Gateways and what one Gateway may hold.
    pub tenancy: tenancy::TenancyConfig,
    /// Maxima of the limits and HTTP settings a `FastWafListenerPolicy` may set.
    pub limit_maxima: tenancy::LimitMaxima,
    /// Labels of the controller pods (NetworkPolicy ingress to 9444).
    pub controller_pod_labels: BTreeMap<String, String>,
    /// NetworkPolicy peers allowed to scrape 9090 (`networkPolicy.monitoringSelectors`).
    pub monitoring_selectors: Vec<serde_json::Value>,
    /// L4 limits written on every listener (`gateway.proxy.limits`, amendment A12).
    pub listener_limits: ListenerLimitsIr,
    /// UDP session settings of every Gateway (`gateway.proxy.limits`, amendment A12).
    pub udp: UdpDefaultsIr,
    /// NetworkPolicy peer that answers the proxies' DNS queries; null is `kube-dns` in
    /// `kube-system`. Only proxies that ask identity providers need it.
    pub dns_selector: serde_json::Value,
    /// ServiceAccount of the proxy pods; empty leaves `serviceAccountName` unset.
    pub service_account: String,
    /// `nodeSelector`, `affinity` and `tolerations` of the proxy pods, copied as given.
    pub scheduling: serde_json::Map<String, serde_json::Value>,
    /// The WAF configuration of the proxies and what it needs.
    pub waf: ProxyWaf,
    /// Which address databases the proxies have.
    pub geo: fastwaf_controller::config::GeoDatabases,
}

/// The WAF configuration of the proxy pods and what its plugins need, copied as given into every
/// Deployment and NetworkPolicy.
#[derive(Clone, Debug, Default, PartialEq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ProxyWaf {
    /// `FASTWAF_CONFIG`: a data-plane configuration file on one of `volume_mounts`.
    pub config_file: String,
    /// More environment variables of the container.
    pub env: Vec<serde_json::Value>,
    /// Volumes of the pod.
    pub volumes: Vec<serde_json::Value>,
    /// Mounts of the container.
    pub volume_mounts: Vec<serde_json::Value>,
    /// Annotations of the pod; a changed one replaces the pods.
    pub pod_annotations: BTreeMap<String, String>,
    /// NetworkPolicy peers that may call the plugin services on 9444.
    pub callers: Vec<serde_json::Value>,
    /// NetworkPolicy egress rules.
    pub egress: Vec<serde_json::Value>,
}

impl DataPlaneTemplate {
    /// Problems with the configured listener and UDP limits; the controller refuses to start
    /// with any.
    pub fn limit_problems(&self) -> Vec<String> {
        let mut out = self.listener_limits.problems();
        out.extend(self.udp.problems());
        let buffer = self.budget.socket_buffer();
        if !(fastwaf_gw_model::ir::MIN_SOCKET_BUFFER_BYTES
            ..=fastwaf_gw_model::ir::MAX_SOCKET_BUFFER_BYTES)
            .contains(&buffer)
        {
            out.push(format!(
                "socketBufferBytes must be {}..={}",
                fastwaf_gw_model::ir::MIN_SOCKET_BUFFER_BYTES,
                fastwaf_gw_model::ir::MAX_SOCKET_BUFFER_BYTES
            ));
        }
        if buffer > self.limit_maxima.socket_buffer_bytes {
            out.push(format!(
                "chart default socketBufferBytes {buffer} is above the platform maximum {}",
                self.limit_maxima.socket_buffer_bytes
            ));
        }
        out.extend(
            self.limit_maxima
                .exceeded(&self.listener_limits, &self.udp)
                .into_iter()
                .map(|e| format!("chart default {e}")),
        );
        out.extend(
            listener_http::defaults(&self.limit_maxima)
                .problems()
                .into_iter()
                .map(|e| format!("platform maximum too low: {e}")),
        );
        out.extend(self.tenancy.problems());
        out
    }
}

/// Configuration of `fastwaf gateway controller`.
#[derive(Clone, Debug)]
pub struct GatewayControllerConfig {
    /// Release namespace: data-plane objects live here.
    pub namespace: String,
    /// Namespaces with Roles for reading listener certificate Secrets by name; required,
    /// non-empty.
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
/// environment when the template leaves them at their defaults (the chart sets them):
/// `FASTWAF_CONTROLLER_SAN`, `FASTWAF_GATEWAY_PROXY_SAN`,
/// `FASTWAF_GATEWAY_CONTROLLER_LABELS` (JSON object), `FASTWAF_GATEWAY_MONITORING_SELECTORS`
/// (JSON array), `FASTWAF_GATEWAY_IMAGE_PULL_POLICY`, `FASTWAF_GATEWAY_IMAGE_PULL_SECRETS`
/// (comma-separated), `FASTWAF_GATEWAY_PROXY_RESOURCES` (JSON),
/// `FASTWAF_GATEWAY_PROXY_SERVICE_ACCOUNT`, `FASTWAF_GATEWAY_DNS_SELECTOR` (JSON object), `FASTWAF_GATEWAY_PROXY_SCHEDULING` (JSON object with
/// `nodeSelector`, `affinity`, `tolerations`), `FASTWAF_GATEWAY_TENANCY` and
/// `FASTWAF_GATEWAY_LIMIT_MAXIMA` (JSON objects, [`tenancy::TenancyConfig`] and
/// [`tenancy::LimitMaxima`]), `FASTWAF_GATEWAY_PROXY_WAF` (JSON object, [`ProxyWaf`]), `FASTWAF_GATEWAY_CA_CERT`, `FASTWAF_GATEWAY_CA_KEY`,
/// `FASTWAF_GATEWAY_PROXY_CERT_DAYS`, `FASTWAF_GATEWAY_PROXY_CERT_RENEW_DAYS` and `POD_NAME`. A
/// tenancy, maxima or WAF variable that does not parse stops the controller.
///
/// This controller has no [`waf::WafSource`]: a Gateway with an HTTP or HTTPS listener is not
/// published. [`run_with_waf`] takes one.
pub async fn run(cfg: GatewayControllerConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let client = kube::Client::try_default().await?;
    run_with_client(cfg, client, shutdown).await
}

/// [`run`] with a given API client (tests run the controller against a local API server).
pub async fn run_with_client(
    cfg: GatewayControllerConfig,
    client: kube::Client,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    run_with_waf(cfg, client, waf::WafHandle::default().0, shutdown).await
}

/// [`run_with_client`] with the source of the WAF policies of HTTP and gRPC routes.
pub async fn run_with_waf(
    cfg: GatewayControllerConfig,
    client: kube::Client,
    waf: Arc<dyn waf::WafSource>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let cfg = runtime::with_env_defaults(cfg)?;
    runtime::run(cfg, client, waf::WafHandle(waf), shutdown).await
}
