//! Generator inputs and outputs (contract §2.3, controller side).

use std::fmt;
use std::time::Duration;

use fastwaf_core::{BindingKey, Diagnostic, RouteKind};
use fastwaf_ir::BodyMode;
use kube::core::DynamicObject;
use serde::{Deserialize, Serialize};

/// Gateway API group.
pub const GATEWAY_API_GROUP: &str = "gateway.networking.k8s.io";

/// The FastWAF data-plane Service the glue points gateways at (contract §7.3, §10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPlaneEndpoint {
    /// Namespace of the Service (`fastwaf-system`).
    pub namespace: String,
    /// Service name (`fastwaf-dataplane`).
    pub service: String,
    /// ext_proc / ext_authz gRPC port (9002).
    pub grpc_port: u16,
    /// Forward-auth HTTP port (8081).
    pub http_port: u16,
    /// Admin port with `/readyz` (9090), used by active health checks.
    pub admin_port: u16,
    /// Cluster DNS domain (`cluster.local`), used where the gateway needs a fully qualified name.
    pub cluster_domain: String,
    /// TLS from gateways to the data plane (`dataPlane.tls`); `None` = plaintext.
    pub tls: Option<DataPlaneTls>,
}

/// How Istio gateways reach the data plane over TLS (`dataPlane.tls.istioMode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IstioTlsMode {
    /// FastWAF's own TLS: `DestinationRule` `MUTUAL` with the client Secret (`SIMPLE` without a
    /// client certificate).
    #[default]
    Mutual,
    /// Mesh mTLS: `DestinationRule` `ISTIO_MUTUAL`; the data plane is a mesh member and serves
    /// its gRPC listener without FastWAF TLS.
    IstioMutual,
}

/// TLS from gateways to the data-plane listeners (contract §7.3; controller `dataPlane.tls`).
/// Secrets are names in the data-plane namespace unless a generator says otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPlaneTls {
    /// Name the data-plane certificate carries; sent as SNI and verified as SAN
    /// (`<service>.<namespace>.svc` by default).
    pub server_name: String,
    /// Secret with `ca.crt` that verifies the data-plane certificate.
    pub ca_secret: String,
    /// Secret with `tls.crt`, `tls.key` and `ca.crt`: the gateway client certificate and the CA.
    pub client_secret: String,
    /// Gateways present the client certificate.
    pub client_certificate: bool,
    /// Envoy Gateway `Backend` in the data-plane namespace that carries the TLS settings;
    /// `None` = reference the Service (TLS from a user `BackendTLSPolicy`).
    pub envoy_gateway_backend: Option<String>,
    /// Istio mode.
    pub istio_mode: IstioTlsMode,
}

impl Default for DataPlaneEndpoint {
    fn default() -> Self {
        DataPlaneEndpoint {
            namespace: "fastwaf-system".to_owned(),
            service: "fastwaf-dataplane".to_owned(),
            grpc_port: 9002,
            http_port: 8081,
            admin_port: 9090,
            cluster_domain: "cluster.local".to_owned(),
            tls: None,
        }
    }
}

impl DataPlaneEndpoint {
    /// `<service>.<namespace>.svc.<cluster domain>`.
    pub fn fqdn(&self) -> String {
        format!(
            "{}.{}.svc.{}",
            self.service, self.namespace, self.cluster_domain
        )
    }

    /// Istio's outbound cluster name for the gRPC port.
    pub fn istio_grpc_cluster(&self) -> String {
        format!("outbound|{}||{}", self.grpc_port, self.fqdn())
    }

    /// `<service>.<namespace>.svc`: the default TLS server name and the forward-auth host.
    pub fn service_host(&self) -> String {
        format!("{}.{}.svc", self.service, self.namespace)
    }

    /// Forward-auth address for a glue object
    /// (`http[s]://<svc>.<ns>.svc:<port>/v1/check/<ns>/<name>`, `https` with gateway TLS).
    pub fn forward_auth_address(&self, namespace: &str, name: &str) -> String {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        format!(
            "{scheme}://{}:{}/v1/check/{}/{}",
            self.service_host(),
            self.http_port,
            namespace,
            name
        )
    }
}

/// The FastWafPolicy the glue belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRef {
    /// Policy namespace (also the namespace of every local target).
    pub namespace: String,
    /// Policy name.
    pub name: String,
    /// Policy uid (owner references, `fastwaf.franshub.io/policy-uid` label).
    pub uid: String,
}

/// Kind of a FastWafPolicy target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetKind {
    /// `Gateway` (whole Gateway, or one listener with `section_name`).
    Gateway,
    /// `HTTPRoute` (whole route, or one rule with `section_name`).
    HttpRoute,
    /// `GRPCRoute`.
    GrpcRoute,
}

impl TargetKind {
    /// The Gateway API kind.
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Gateway => "Gateway",
            TargetKind::HttpRoute => "HTTPRoute",
            TargetKind::GrpcRoute => "GRPCRoute",
        }
    }

    /// The route kind, for route targets.
    pub fn route_kind(self) -> Option<RouteKind> {
        match self {
            TargetKind::Gateway => None,
            TargetKind::HttpRoute => Some(RouteKind::HttpRoute),
            TargetKind::GrpcRoute => Some(RouteKind::GrpcRoute),
        }
    }
}

/// A route attached to a Gateway (accepted by the gateway controller).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteRef {
    /// Route kind.
    pub kind: RouteKind,
    /// Route namespace.
    pub namespace: String,
    /// Route name.
    pub name: String,
}

/// One resolved `targetRefs[]` entry of a FastWafPolicy (namespace = the policy namespace).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRef {
    /// Target kind.
    pub kind: TargetKind,
    /// Target name.
    pub name: String,
    /// `sectionName`: a listener name (Gateway) or a rule name (route).
    pub section_name: Option<String>,
    /// Index of the named rule within the route (resolved by the controller from `section_name`).
    pub rule_index: Option<u32>,
    /// Port of the named listener (Gateway listener targets; Istio matches listeners by port).
    pub listener_port: Option<u16>,
    /// Gateway targets: the routes attached to the Gateway (or listener), in any order.
    pub attached_routes: Vec<RouteRef>,
}

impl TargetRef {
    /// A whole-route target.
    pub fn route(kind: RouteKind, name: impl Into<String>) -> Self {
        TargetRef {
            kind: match kind {
                RouteKind::HttpRoute => TargetKind::HttpRoute,
                RouteKind::GrpcRoute => TargetKind::GrpcRoute,
            },
            name: name.into(),
            section_name: None,
            rule_index: None,
            listener_port: None,
            attached_routes: Vec::new(),
        }
    }

    /// A whole-Gateway target with its attached routes.
    pub fn gateway(name: impl Into<String>, attached_routes: Vec<RouteRef>) -> Self {
        TargetRef {
            kind: TargetKind::Gateway,
            name: name.into(),
            section_name: None,
            rule_index: None,
            listener_port: None,
            attached_routes,
        }
    }

    /// `Kind/name[/section]`, for messages.
    pub fn display(&self) -> String {
        match &self.section_name {
            Some(s) => format!("{}/{}/{}", self.kind.as_str(), self.name, s),
            None => format!("{}/{}", self.kind.as_str(), self.name),
        }
    }
}

/// What the glue is generated for: one FastWafPolicy and its resolved targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlueTarget {
    /// The policy.
    pub policy: PolicyRef,
    /// Resolved targets (1–16, as the CRD allows).
    pub targets: Vec<TargetRef>,
}

/// Gateway-facing settings of the glue. When one glue object covers targets whose effective
/// policies differ, the controller passes [`GlueSettings::strictest_union`] of them (ADR-19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlueSettings {
    /// `failureMode: failOpen`.
    pub fail_open: bool,
    /// `timeouts.messageTimeout`.
    pub message_timeout: Duration,
    /// `bodyLimits.bodyMode`.
    pub body_mode: BodyMode,
    /// `bodyLimits.maxBodyBytes`.
    pub max_body_bytes: u64,
    /// The effective policy inspects the request body. `false` lets Traefik use a headers-only
    /// Middleware (§7.3); ext_proc gateways keep sending the body mode and the data plane skips
    /// the body with `mode_override`.
    pub request_body: bool,
    /// Response headers go to the data plane (response processing, Enterprise).
    pub response_headers: bool,
    /// Response body goes to the data plane (response processing, Enterprise).
    pub response_body: bool,
    /// `responseInspection.maxBodyBytes` of buffered response inspection; 0 without it. The
    /// gateway holds bodies back in the buffer it also uses for requests.
    pub max_response_body_bytes: u64,
    /// `shadow: true` (only with `mode: monitor`).
    pub shadow: bool,
}

impl GlueSettings {
    /// The largest body, request or response, that the gateway has to buffer.
    pub fn max_buffered_bytes(&self) -> u64 {
        self.max_body_bytes.max(self.max_response_body_bytes)
    }
}

impl Default for GlueSettings {
    fn default() -> Self {
        GlueSettings {
            fail_open: false,
            message_timeout: Duration::from_millis(200),
            body_mode: BodyMode::BufferedPartial,
            max_body_bytes: 1024 * 1024,
            request_body: true,
            response_headers: false,
            response_body: false,
            max_response_body_bytes: 0,
            shadow: false,
        }
    }
}

/// Input of [`crate::GlueGenerator::generate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlueInput {
    /// Policy and targets.
    pub target: GlueTarget,
    /// Settings (strictest union over the covered targets).
    pub settings: GlueSettings,
    /// Data-plane Service.
    pub data_plane: DataPlaneEndpoint,
    /// Name of the generated objects (`fastwaf-<policy>`, see [`crate::glue_name`]).
    pub glue_name: String,
}

impl GlueInput {
    /// An input with the standard glue name for the policy.
    pub fn new(target: GlueTarget, settings: GlueSettings, data_plane: DataPlaneEndpoint) -> Self {
        let glue_name = crate::names::glue_name(&target.policy.name);
        GlueInput {
            target,
            settings,
            data_plane,
            glue_name,
        }
    }
}

/// A user-owned listener-level policy found on the Gateway (EG `ClientTrafficPolicy`, kgateway
/// `ListenerPolicy`). The controller then deletes its own and checks the user's buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserListenerPolicy {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// The user's buffer limit in bytes; `None` = unset (gateway default).
    pub buffer_limit_bytes: Option<u64>,
}

/// Input of [`crate::GlueGenerator::generate_gateway`]: one Gateway that has at least one
/// FastWafPolicy at any level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayGlueInput {
    /// Gateway namespace.
    pub namespace: String,
    /// Gateway name.
    pub name: String,
    /// Largest effective `maxBodyBytes` of any policy on this Gateway.
    pub max_body_bytes: u64,
    /// A user-owned listener policy targeting this Gateway (or one of its listeners).
    pub user_listener_policy: Option<UserListenerPolicy>,
    /// A user-owned EG `BackendTrafficPolicy` targets this Gateway.
    pub user_backend_traffic_policy: bool,
}

/// A namespace and glue kind that references the data-plane Service across namespaces; the
/// controller merges all of them into the `fastwaf-glue` ReferenceGrant ([`crate::reference_grants`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantFrom {
    /// API group of the referencing kind.
    pub group: String,
    /// Referencing kind.
    pub kind: String,
    /// Namespace of the referencing objects.
    pub namespace: String,
}

/// Output of a generator.
#[derive(Clone, Debug, Default)]
pub struct GlueOutput {
    /// Objects to server-side apply (field manager `fastwaf-controller`).
    pub objects: Vec<DynamicObject>,
    /// Keys the data-plane adapters will produce for traffic through this glue; the controller
    /// writes one binding-table entry per key.
    pub binding_keys: Vec<BindingKey>,
    /// Warnings (fallbacks, unsupported settings) for status and events.
    pub warnings: Vec<Diagnostic>,
    /// Cross-namespace references to the data-plane Service that need a ReferenceGrant.
    pub reference_grants: Vec<GrantFrom>,
}

/// A generator failure. [`GlueError::Unsupported`] maps to `Programmed=False, GatewayUnsupported`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlueError {
    /// The gateway cannot express this target or setting (or it is unconfirmed, §12).
    Unsupported {
        /// The target (`Kind/name[/section]`) or `policy`.
        target: String,
        /// Why.
        reason: String,
    },
    /// The input is inconsistent (no targets, invalid name, zero timeout, ...).
    Invalid(String),
}

impl GlueError {
    /// The `fastwaf.franshub.io/Programmed` reason this error maps to.
    pub fn condition_reason(&self) -> &'static str {
        match self {
            GlueError::Unsupported { .. } => "GatewayUnsupported",
            GlueError::Invalid(_) => "ApplyFailed",
        }
    }
}

impl fmt::Display for GlueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GlueError::Unsupported { target, reason } => {
                write!(f, "unsupported on this gateway: {target}: {reason}")
            }
            GlueError::Invalid(m) => write!(f, "invalid glue input: {m}"),
        }
    }
}

impl std::error::Error for GlueError {}

/// A Kubernetes API resource the generator writes (checked against discovery; the generator is
/// disabled with a warning when one is absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ApiResourceRef {
    /// API group.
    pub group: &'static str,
    /// Version.
    pub version: &'static str,
    /// Kind.
    pub kind: &'static str,
    /// Plural resource name.
    pub plural: &'static str,
}

impl ApiResourceRef {
    /// `group/version`.
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.to_owned()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }
}
