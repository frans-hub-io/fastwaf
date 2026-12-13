//! kgateway glue (contract §7.5; kgateway 2.5.2 CRDs).
//!
//! Per policy: a `GatewayExtension` (the ext_proc service, fail mode and processing modes, all
//! written explicitly because kgateway defaults to `failOpen: true` and response-header `SEND`,
//! spike) and a `TrafficPolicy` attaching it to the policy's targets. kgateway merges the
//! TrafficPolicy reference into route metadata, so the binding key is `Glue{ns, TrafficPolicy}`.
//!
//! Per Gateway: a `ListenerPolicy` sizing the per-connection buffer (default 1 MiB) and making
//! the listener generate request ids. Per installation: a `BackendConfigPolicy` with passive
//! outlier detection on the data-plane Service (kgateway's active HTTP health check has no port
//! override, so `/readyz` on the admin port cannot be probed). With gateway TLS
//! (`DataPlaneEndpoint::tls`) the same `BackendConfigPolicy` carries `tls`: the client Secret
//! in the data-plane namespace (`secretRef`; `simpleTLS: true` when gateways present no client
//! certificate, so only its `ca.crt` is used), SNI and the verified SAN = the server name, ALPN
//! `h2`. Not verified on a cluster yet: that kgateway applies `BackendConfigPolicy` TLS to the
//! cluster it builds for a `GatewayExtension`'s `grpcService.backendRef` (it does for route
//! backends).
//!
//! §12: K2 (cross-namespace `backendRef`: `GatewayUnsupported` unless
//! [`KgatewayGlue::cross_namespace_backend`] is enabled, which adds a ReferenceGrant entry), K3
//! (confirmed on kind with kgateway 2.5.2: `TrafficPolicy.targetRefs[].sectionName` selects one
//! HTTPRoute rule, so rule targets keep their `sectionName`), no shadow field (inline monitor with
//! a warning).
//!
//! User-owned objects: [`UserGatewayExtension`] and [`UserTrafficPolicy`] read the kgateway
//! objects the controller did not write, so it can warn about an extension that sends traffic
//! to the data plane fail-open (ADR-10, FW-R14): kgateway's `extProc.failOpen` defaults to
//! `true`, `extAuth.failOpen` to `false`.

use fastwaf_core::{BindingKey, Diagnostic, GatewayKind};
use fastwaf_ir::BodyMode;
use kube::core::DynamicObject;
use serde_json::{Value, json};

use crate::names::{gateway_labels, managed_labels, object, policy_object, truncate_name};
use crate::types::{
    ApiResourceRef, DataPlaneEndpoint, GatewayGlueInput, GlueError, GlueInput, GlueOutput,
    GrantFrom,
};
use crate::units::{KGATEWAY_DEFAULT_BUFFER, buffer_for, k8s_duration};
use crate::{GlueGenerator, codes, target_ref_json, validate, validate_gateway};

/// kgateway API group.
pub const GROUP: &str = "gateway.kgateway.dev";
/// kgateway `apiVersion` of the generated kinds.
pub const API_VERSION: &str = "gateway.kgateway.dev/v1alpha1";
/// ext_proc attributes kgateway sends (§7.1: route metadata names the TrafficPolicy).
pub const ATTRIBUTES: [&str; 2] = ["xds.route_metadata", "source.address"];
/// Name of the installation-level `BackendConfigPolicy`.
pub const BACKEND_CONFIG_NAME: &str = "fastwaf-dataplane";

const CRDS: [ApiResourceRef; 4] = [
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "GatewayExtension",
        plural: "gatewayextensions",
    },
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "TrafficPolicy",
        plural: "trafficpolicies",
    },
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "ListenerPolicy",
        plural: "listenerpolicies",
    },
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "BackendConfigPolicy",
        plural: "backendconfigpolicies",
    },
];

const CONTROLLER_NAMES: [&str; 1] = ["kgateway.dev/kgateway"];

/// kgateway generator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KgatewayGlue {
    /// Allow a `GatewayExtension` outside the data-plane namespace to reference the data-plane
    /// Service (with a ReferenceGrant entry). Off until §12 K2 is confirmed: such policies get
    /// `GatewayUnsupported`.
    pub cross_namespace_backend: bool,
}

fn body_mode_name(mode: BodyMode) -> &'static str {
    match mode {
        BodyMode::BufferedPartial => "BUFFERED_PARTIAL",
        BodyMode::Streamed => "STREAMED",
    }
}

/// Installation-level `BackendConfigPolicy`: passive outlier detection on the data-plane
/// Service, and the upstream TLS settings with gateway TLS.
pub fn backend_config_policy(dp: &DataPlaneEndpoint) -> kube::core::DynamicObject {
    let mut spec = json!({
        "targetRefs": [{"group": "", "kind": "Service", "name": dp.service}],
        "outlierDetection": {
            "splitExternalLocalOriginErrors": true,
            "consecutiveLocalOriginFailure": 5,
            "consecutiveGatewayFailure": 5,
            "interval": "5s",
            "baseEjectionTime": "30s",
            "maxEjectionPercent": 50,
        },
    });
    if let Some(tls) = &dp.tls {
        let mut t = json!({
            "secretRef": {"name": tls.client_secret},
            "sni": tls.server_name,
            "verifySubjectAltNames": [tls.server_name],
            "alpnProtocols": ["h2"],
        });
        if !tls.client_certificate {
            t["simpleTLS"] = json!(true);
        }
        spec["tls"] = t;
    }
    object(
        API_VERSION,
        "BackendConfigPolicy",
        &dp.namespace,
        BACKEND_CONFIG_NAME,
        managed_labels(),
        None,
        json!({ "spec": spec }),
    )
}

impl GlueGenerator for KgatewayGlue {
    fn gateway_kind(&self) -> GatewayKind {
        GatewayKind::Kgateway
    }

    fn controller_names(&self) -> &[&'static str] {
        &CONTROLLER_NAMES
    }

    fn required_crds(&self) -> &[ApiResourceRef] {
        &CRDS
    }

    fn generate(&self, input: &GlueInput) -> Result<GlueOutput, GlueError> {
        validate(input)?;
        let policy = &input.target.policy;
        let ns = &policy.namespace;
        let dp = &input.data_plane;
        let s = &input.settings;
        let cross = *ns != dp.namespace;
        if cross && !self.cross_namespace_backend {
            return Err(GlueError::Unsupported {
                target: "policy".into(),
                reason: format!(
                    "a GatewayExtension in {ns} referencing the data plane in {} is unconfirmed on kgateway (§12 K2)",
                    dp.namespace
                ),
            });
        }
        let mut warnings = Vec::new();
        let mut target_refs = Vec::new();
        for t in &input.target.targets {
            let v = target_ref_json(t, true);
            if !target_refs.contains(&v) {
                target_refs.push(v);
            }
        }
        if s.shadow {
            warnings.push(Diagnostic::warning(
                codes::SHADOW_UNSUPPORTED,
                "shadow: kgateway ext_proc has no shadow mode; the policy runs inline in monitor mode",
            ));
        }
        let ext_proc = json!({
            "grpcService": {
                "backendRef": {"name": dp.service, "namespace": dp.namespace, "port": dp.grpc_port},
            },
            "failOpen": s.fail_open,
            "messageTimeout": k8s_duration(s.message_timeout),
            "processingMode": {
                "requestHeaderMode": "SEND",
                "responseHeaderMode": if s.response_headers || s.response_body { "SEND" } else { "SKIP" },
                "requestBodyMode": body_mode_name(s.body_mode),
                "responseBodyMode": if s.response_body { "BUFFERED_PARTIAL" } else { "NONE" },
                "requestTrailerMode": "SKIP",
                "responseTrailerMode": "SKIP",
            },
            "requestAttributes": ATTRIBUTES,
            "allowProcessingModeOverride": true,
        });
        let ge = policy_object(
            policy,
            API_VERSION,
            "GatewayExtension",
            ns,
            &input.glue_name,
            json!({"spec": {"extProc": ext_proc}}),
        );
        let tp = policy_object(
            policy,
            API_VERSION,
            "TrafficPolicy",
            ns,
            &input.glue_name,
            json!({"spec": {
                "targetRefs": target_refs,
                "extProc": {"extensionRef": {"name": input.glue_name}},
            }}),
        );
        let reference_grants = if cross {
            vec![GrantFrom {
                group: GROUP.into(),
                kind: "GatewayExtension".into(),
                namespace: ns.clone(),
            }]
        } else {
            Vec::new()
        };
        Ok(GlueOutput {
            objects: vec![ge, tp],
            binding_keys: vec![BindingKey::Glue {
                namespace: ns.clone(),
                name: input.glue_name.clone(),
            }],
            warnings,
            reference_grants,
        })
    }

    fn generate_gateway(&self, input: &GatewayGlueInput) -> Result<GlueOutput, GlueError> {
        validate_gateway(input)?;
        let mut out = GlueOutput::default();
        let need = buffer_for(input.max_body_bytes);
        if let Some(user) = &input.user_listener_policy {
            out.warnings.push(Diagnostic::warning(
                codes::USER_POLICY_PRESENT,
                format!(
                    "ListenerPolicy {}/{} targets Gateway {}: FastWAF does not write its own (no buffer sizing, no request id settings)",
                    user.namespace, user.name, input.name
                ),
            ));
            let have = user.buffer_limit_bytes.unwrap_or(KGATEWAY_DEFAULT_BUFFER);
            if have < input.max_body_bytes {
                out.warnings.push(Diagnostic::warning(
                    codes::BUFFER_LIMIT_TOO_SMALL,
                    format!(
                        "ListenerPolicy {}/{} perConnectionBufferLimitBytes {have} is below the largest body limit {} (set at least {need})",
                        user.namespace, user.name, input.max_body_bytes
                    ),
                ));
            }
            return Ok(out);
        }
        let spec: Value = json!({
            "targetRefs": [{"group": crate::GATEWAY_API_GROUP, "kind": "Gateway", "name": input.name}],
            "default": {
                "perConnectionBufferLimitBytes": need,
                "httpSettings": {"generateRequestId": true, "preserveExternalRequestId": false},
            },
        });
        out.objects.push(object(
            API_VERSION,
            "ListenerPolicy",
            &input.namespace,
            &truncate_name(&format!("fastwaf-{}", input.name)),
            gateway_labels(&input.name),
            None,
            json!({ "spec": spec }),
        ));
        Ok(out)
    }

    fn generate_data_plane(&self, data_plane: &DataPlaneEndpoint) -> GlueOutput {
        GlueOutput {
            objects: vec![backend_config_policy(data_plane)],
            warnings: vec![Diagnostic::warning(
                codes::ACTIVE_HEALTH_UNSUPPORTED,
                "kgateway active health checks cannot target the data-plane admin port; passive outlier detection only",
            )],
            ..GlueOutput::default()
        }
    }
}

/// The filter a `GatewayExtension` configures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtensionFilter {
    /// `spec.extProc` (Envoy ext_proc).
    ExtProc,
    /// `spec.extAuth` (Envoy ext_authz).
    ExtAuth,
}

impl ExtensionFilter {
    /// Both filters, in field order.
    pub const ALL: [ExtensionFilter; 2] = [ExtensionFilter::ExtProc, ExtensionFilter::ExtAuth];

    /// The spec field (`extProc`, `extAuth`).
    pub fn field(self) -> &'static str {
        match self {
            ExtensionFilter::ExtProc => "extProc",
            ExtensionFilter::ExtAuth => "extAuth",
        }
    }

    /// Metric label value (`ext_proc`, `ext_authz`).
    pub fn label(self) -> &'static str {
        match self {
            ExtensionFilter::ExtProc => "ext_proc",
            ExtensionFilter::ExtAuth => "ext_authz",
        }
    }

    /// kgateway's `failOpen` when the field is omitted (2.5.2 CRD defaults): `true` for
    /// `extProc`, `false` for `extAuth`.
    pub fn default_fail_open(self) -> bool {
        matches!(self, ExtensionFilter::ExtProc)
    }
}

/// `grpcService.backendRef` of a user `GatewayExtension`, with the defaults applied (group `""`,
/// kind `Service`, namespace of the extension).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionBackend {
    /// API group (`""` for core).
    pub group: String,
    /// Kind (`Service`).
    pub kind: String,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Port, if set.
    pub port: Option<u64>,
}

impl ExtensionBackend {
    /// True when this backend is the data-plane Service's gRPC port (or names the Service
    /// without a port).
    pub fn is_data_plane(&self, dp: &DataPlaneEndpoint) -> bool {
        self.group.is_empty()
            && self.kind == "Service"
            && self.namespace == dp.namespace
            && self.name == dp.service
            && self.port.is_none_or(|p| p == u64::from(dp.grpc_port))
    }
}

/// A `GatewayExtension` the controller did not write, reduced to its gRPC filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserGatewayExtension {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid` (empty offline).
    pub uid: String,
    /// The filter.
    pub filter: ExtensionFilter,
    /// `failOpen` as written; `None` when omitted. The API server applies the CRD default, so
    /// in a cluster an omitted `extProc.failOpen` reads as `Some(true)`.
    pub fail_open: Option<bool>,
    /// The gRPC backend.
    pub backend: ExtensionBackend,
}

impl UserGatewayExtension {
    /// Reads a `GatewayExtension`; `None` when it has no `extProc` or `extAuth` with a gRPC
    /// `backendRef` (rate limit, JWT, OAuth2 and HTTP ext_authz extensions never reach the
    /// data plane's gRPC port).
    pub fn from_object(o: &DynamicObject) -> Option<Self> {
        let namespace = o.metadata.namespace.clone().unwrap_or_default();
        let spec = o.data.get("spec")?;
        let (filter, cfg) = ExtensionFilter::ALL
            .into_iter()
            .find_map(|f| spec.get(f.field()).map(|c| (f, c)))?;
        let br = cfg.pointer("/grpcService/backendRef")?;
        let text = |k: &str| br.get(k).and_then(Value::as_str).map(str::to_owned);
        let backend = ExtensionBackend {
            group: text("group").unwrap_or_default(),
            kind: text("kind").unwrap_or_else(|| "Service".to_owned()),
            namespace: text("namespace").unwrap_or_else(|| namespace.clone()),
            name: text("name")?,
            port: br.get("port").and_then(Value::as_u64),
        };
        Some(UserGatewayExtension {
            namespace,
            name: o.metadata.name.clone().unwrap_or_default(),
            uid: o.metadata.uid.clone().unwrap_or_default(),
            filter,
            fail_open: cfg.get("failOpen").and_then(Value::as_bool),
            backend,
        })
    }

    /// The `failOpen` kgateway applies (the written value, else the CRD default).
    pub fn fails_open(&self) -> bool {
        self.fail_open
            .unwrap_or_else(|| self.filter.default_fail_open())
    }

    /// True when the extension calls the data plane and fails open.
    pub fn fails_open_to(&self, dp: &DataPlaneEndpoint) -> bool {
        self.backend.is_data_plane(dp) && self.fails_open()
    }
}

/// One `targetRefs[]` entry of a user `TrafficPolicy` (in the policy's namespace).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTrafficPolicyTarget {
    /// `Gateway`, `HTTPRoute`, `GRPCRoute`, ...
    pub kind: String,
    /// Name.
    pub name: String,
    /// Listener (Gateway) or rule (route) name.
    pub section_name: Option<String>,
}

/// A `TrafficPolicy` the controller did not write, reduced to the extensions it attaches and
/// its targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTrafficPolicy {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `extProc.extensionRef` and `extAuth.extensionRef` as (namespace, name), the namespace
    /// defaulting to the policy's.
    pub extensions: Vec<(String, String)>,
    /// Gateway API `targetRefs` (other groups are skipped).
    pub targets: Vec<UserTrafficPolicyTarget>,
    /// True when the policy also selects targets by label (`targetSelectors`), which the
    /// controller does not resolve.
    pub selects_by_label: bool,
}

impl UserTrafficPolicy {
    /// Reads a `TrafficPolicy`; `None` when it attaches no extension.
    pub fn from_object(o: &DynamicObject) -> Option<Self> {
        let namespace = o.metadata.namespace.clone().unwrap_or_default();
        let spec = o.data.get("spec")?;
        let extensions: Vec<(String, String)> = ExtensionFilter::ALL
            .into_iter()
            .filter_map(|f| {
                let r = spec.get(f.field())?.get("extensionRef")?;
                let name = r.get("name")?.as_str()?.to_owned();
                let ns = r
                    .get("namespace")
                    .and_then(Value::as_str)
                    .map_or_else(|| namespace.clone(), str::to_owned);
                Some((ns, name))
            })
            .collect();
        if extensions.is_empty() {
            return None;
        }
        let targets = spec
            .get("targetRefs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|t| t.get("group").and_then(Value::as_str) == Some(crate::GATEWAY_API_GROUP))
            .filter_map(|t| {
                Some(UserTrafficPolicyTarget {
                    kind: t.get("kind")?.as_str()?.to_owned(),
                    name: t.get("name")?.as_str()?.to_owned(),
                    section_name: t
                        .get("sectionName")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                })
            })
            .collect();
        Some(UserTrafficPolicy {
            name: o.metadata.name.clone().unwrap_or_default(),
            extensions,
            targets,
            selects_by_label: spec
                .get("targetSelectors")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()),
            namespace,
        })
    }

    /// True when the policy attaches the extension `namespace`/`name`.
    pub fn attaches(&self, namespace: &str, name: &str) -> bool {
        self.extensions
            .iter()
            .any(|(n, x)| n == namespace && x == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> DynamicObject {
        serde_json::from_value(v).unwrap()
    }

    fn ge(spec: Value) -> DynamicObject {
        obj(json!({
            "apiVersion": API_VERSION, "kind": "GatewayExtension",
            "metadata": {"name": "my-waf", "namespace": "shop", "uid": "u1"},
            "spec": spec,
        }))
    }

    fn dp() -> DataPlaneEndpoint {
        DataPlaneEndpoint::default()
    }

    #[test]
    fn ext_proc_without_fail_open_fails_open_to_the_data_plane() {
        let e = UserGatewayExtension::from_object(&ge(json!({"type": "ExtProc", "extProc": {
            "grpcService": {"backendRef": {"name": "fastwaf-dataplane", "namespace": "fastwaf-system", "port": 9002}},
        }})))
        .unwrap();
        assert_eq!(e.filter, ExtensionFilter::ExtProc);
        assert_eq!(e.fail_open, None);
        assert_eq!(e.uid, "u1");
        assert!(e.fails_open() && e.fails_open_to(&dp()));
    }

    #[test]
    fn explicit_fail_open_false_and_ext_auth_default_are_closed() {
        let closed = UserGatewayExtension::from_object(&ge(json!({"extProc": {
            "failOpen": false,
            "grpcService": {"backendRef": {"name": "fastwaf-dataplane", "namespace": "fastwaf-system", "port": 9002}},
        }})))
        .unwrap();
        assert!(!closed.fails_open_to(&dp()));
        let auth = UserGatewayExtension::from_object(&ge(json!({"extAuth": {
            "grpcService": {"backendRef": {"name": "fastwaf-dataplane", "namespace": "fastwaf-system", "port": 9002}},
        }})))
        .unwrap();
        assert_eq!(auth.filter, ExtensionFilter::ExtAuth);
        assert!(!auth.fails_open_to(&dp()));
        let auth_open = UserGatewayExtension::from_object(&ge(json!({"extAuth": {
            "failOpen": true,
            "grpcService": {"backendRef": {"name": "fastwaf-dataplane", "namespace": "fastwaf-system"}},
        }})))
        .unwrap();
        assert!(auth_open.fails_open_to(&dp()));
    }

    #[test]
    fn backend_matching_uses_service_namespace_and_port() {
        let backend = |br: Value| {
            UserGatewayExtension::from_object(&ge(
                json!({"extProc": {"grpcService": {"backendRef": br}}}),
            ))
            .unwrap()
            .backend
        };
        let d = dp();
        assert!(
            backend(json!({"name": "fastwaf-dataplane", "namespace": "fastwaf-system"}))
                .is_data_plane(&d)
        );
        assert!(
            !backend(
                json!({"name": "fastwaf-dataplane", "namespace": "fastwaf-system", "port": 8081})
            )
            .is_data_plane(&d)
        );
        assert!(
            !backend(json!({"name": "fastwaf-dataplane"})).is_data_plane(&d),
            "namespace defaults to the extension's"
        );
        let same_ns = DataPlaneEndpoint {
            namespace: "shop".into(),
            ..dp()
        };
        assert!(
            backend(json!({"name": "fastwaf-dataplane", "port": 9002})).is_data_plane(&same_ns)
        );
        assert!(
            !backend(json!({"name": "other", "namespace": "fastwaf-system", "port": 9002}))
                .is_data_plane(&d)
        );
        assert!(
            !backend(json!({"group": "gateway.kgateway.dev", "kind": "Backend", "name": "fastwaf-dataplane", "namespace": "fastwaf-system"}))
                .is_data_plane(&d)
        );
        assert!(
            UserGatewayExtension::from_object(&ge(
                json!({"rateLimit": {"grpcService": {"backendRef": {"name": "x"}}}})
            ))
            .is_none()
        );
        assert!(
            UserGatewayExtension::from_object(&ge(
                json!({"extAuth": {"httpService": {"backendRef": {"name": "x"}}}})
            ))
            .is_none()
        );
    }

    #[test]
    fn traffic_policy_extensions_and_targets() {
        let tp = UserTrafficPolicy::from_object(&obj(json!({
            "apiVersion": API_VERSION, "kind": "TrafficPolicy",
            "metadata": {"name": "waf", "namespace": "shop"},
            "spec": {
                "targetRefs": [
                    {"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "orders", "sectionName": "api"},
                    {"group": "example.com", "kind": "Thing", "name": "x"},
                ],
                "targetSelectors": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "matchLabels": {"a": "b"}}],
                "extProc": {"extensionRef": {"name": "my-waf"}},
                "extAuth": {"extensionRef": {"name": "auth", "namespace": "infra"}},
            },
        })))
        .unwrap();
        assert!(tp.attaches("shop", "my-waf") && tp.attaches("infra", "auth"));
        assert!(!tp.attaches("infra", "my-waf"));
        assert_eq!(
            tp.targets,
            vec![UserTrafficPolicyTarget {
                kind: "HTTPRoute".into(),
                name: "orders".into(),
                section_name: Some("api".into()),
            }]
        );
        assert!(tp.selects_by_label);
        assert!(
            UserTrafficPolicy::from_object(&obj(json!({
                "apiVersion": API_VERSION, "kind": "TrafficPolicy",
                "metadata": {"name": "t", "namespace": "shop"},
                "spec": {"targetRefs": [], "timeouts": {"request": "1s"}},
            })))
            .is_none()
        );
    }
}
