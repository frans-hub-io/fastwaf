//! Envoy Gateway glue (contract §7.4, §9.3; EG 1.10 CRDs).
//!
//! Per policy: one `EnvoyExtensionPolicy` in the policy namespace targeting the policy's
//! targets (route rules keep `sectionName`: EG resolves it to the HTTPRoute rule name), with one
//! `extProc` entry pointing at the data-plane Service. EG maps requests by `xds.route_name`
//! (§7.1), so the binding keys are routes: `Route{kind, ns, name, rule}`.
//!
//! Per Gateway: a `ClientTrafficPolicy` sizing the connection buffer (EG's 32 KiB default
//! answers 413 before the WAF, spike) and making the request id visible on every response, and a
//! `BackendTrafficPolicy` replacing bodies of gateway-generated 5xx with a generic body carrying
//! the request id (ADR-34).
//!
//! Gateway TLS (`DataPlaneEndpoint::tls`): with a data-plane `Backend` name the `extProc`
//! entry references that `Backend` (`gateway.envoyproxy.io/Backend`, rendered by the chart with
//! the CA, SNI, client certificate and ALPN `h2`; EG needs `extensionApis.enableBackend`), and
//! the controller-managed ReferenceGrant also allows it. Without one the entry keeps the Service
//! reference and warns ([`codes::TLS_SERVICE_BACKEND`]). Either way the active health check on
//! the plaintext admin port is dropped, because Envoy would run it over the cluster's TLS
//! transport socket; passive outlier detection stays ([`codes::TLS_ACTIVE_HEALTH_DROPPED`]).

use std::collections::BTreeSet;

use fastwaf_core::{BindingKey, Diagnostic, GatewayKind};
use fastwaf_ir::BodyMode;
use serde_json::{Value, json};

use crate::names::{gateway_labels, object, policy_object, truncate_name};
use crate::types::{
    ApiResourceRef, DataPlaneEndpoint, GatewayGlueInput, GlueError, GlueInput, GlueOutput,
    GlueSettings, GrantFrom, TargetKind,
};
use crate::units::{EG_DEFAULT_BUFFER, buffer_for, k8s_duration, quantity};
use crate::{GlueGenerator, codes, target_ref_json, validate, validate_gateway};

/// EG API group.
pub const GROUP: &str = "gateway.envoyproxy.io";
/// EG `apiVersion` of the generated kinds.
pub const API_VERSION: &str = "gateway.envoyproxy.io/v1alpha1";
/// ext_proc attributes EG sends (§7.1: route name for mapping, client address).
pub const ATTRIBUTES: [&str; 2] = ["xds.route_name", "source.address"];
/// Gateway-generated statuses whose bodies are replaced (§9.3). The override also sets
/// `x-request-id`: EG's `lateResponseHeaders` do not reach local replies (seen on kind, §12 E5),
/// while `responseOverride` header values accept command operators.
pub const LOCAL_ERROR_STATUSES: [(u16, &str); 4] = [
    (500, "Internal Server Error"),
    (502, "Bad Gateway"),
    (503, "Service Unavailable"),
    (504, "Gateway Timeout"),
];

const CRDS: [ApiResourceRef; 3] = [
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "EnvoyExtensionPolicy",
        plural: "envoyextensionpolicies",
    },
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "ClientTrafficPolicy",
        plural: "clienttrafficpolicies",
    },
    ApiResourceRef {
        group: GROUP,
        version: "v1alpha1",
        kind: "BackendTrafficPolicy",
        plural: "backendtrafficpolicies",
    },
];

const CONTROLLER_NAMES: [&str; 1] = ["gateway.envoyproxy.io/gatewayclass-controller"];

/// Envoy Gateway generator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvoyGatewayGlue {
    /// Write `ClientTrafficPolicy.headers` (`requestID: Generate`, late `x-request-id` response
    /// header). Runtime effect of the command operator is §12 E5.
    pub request_id_headers: bool,
    /// Write the gateway-level `BackendTrafficPolicy.responseOverride` for gateway-local 5xx
    /// (`source: Local`, §12 E5).
    pub local_error_override: bool,
    /// Active (`/readyz` on the admin port) and passive health checks on the data-plane
    /// backend (FW-R1b).
    pub health_checks: bool,
}

impl Default for EnvoyGatewayGlue {
    fn default() -> Self {
        EnvoyGatewayGlue {
            request_id_headers: true,
            local_error_override: true,
            health_checks: true,
        }
    }
}

/// `extProc[].backendSettings.healthCheck` for the data-plane backend. With gateway TLS only
/// the passive part is written (the active check targets the plaintext admin port).
pub fn health_check(dp: &DataPlaneEndpoint) -> Value {
    let mut hc = json!({});
    if dp.tls.is_none() {
        hc["active"] = json!({
            "type": "HTTP",
            "http": {"path": "/readyz", "protocol": "HTTP1", "expectedStatuses": [200]},
            "overrides": {"port": dp.admin_port},
            "interval": "5s",
            "timeout": "1s",
            "healthyThreshold": 1,
            "unhealthyThreshold": 3,
        });
    }
    hc["passive"] = passive_health_check();
    hc
}

fn passive_health_check() -> Value {
    json!({
            "splitExternalLocalOriginErrors": true,
            "consecutiveLocalOriginFailures": 5,
            "consecutiveGatewayErrors": 5,
            "interval": "5s",
            "baseEjectionTime": "30s",
            "maxEjectionPercent": 50,
    })
}

/// The `extProc[].backendRefs` entry: the data-plane `Backend` with gateway TLS and a
/// `Backend` name, otherwise the Service's gRPC port.
pub fn backend_ref(dp: &DataPlaneEndpoint) -> Value {
    match dp
        .tls
        .as_ref()
        .and_then(|t| t.envoy_gateway_backend.as_ref())
    {
        Some(backend) => {
            json!({"group": GROUP, "kind": "Backend", "name": backend, "namespace": dp.namespace})
        }
        None => json!({"name": dp.service, "namespace": dp.namespace, "port": dp.grpc_port}),
    }
}

fn tls_warnings(dp: &DataPlaneEndpoint, health_checks: bool, warnings: &mut Vec<Diagnostic>) {
    let Some(tls) = &dp.tls else {
        return;
    };
    if tls.envoy_gateway_backend.is_none() {
        warnings.push(Diagnostic::warning(
            codes::TLS_SERVICE_BACKEND,
            format!(
                "gateway TLS without an Envoy Gateway Backend: Service {}/{} is referenced; TLS needs a user BackendTLSPolicy and EnvoyProxy backendTLS.clientCertificateRef, else the data plane must accept connections without a client certificate",
                dp.namespace, dp.service
            ),
        ));
    }
    if tls.envoy_gateway_backend.is_some() && tls.client_certificate {
        warnings.push(Diagnostic::warning(
            codes::TLS_EG_CLIENT_CERT_UNDELIVERED,
            "gateway TLS with a client certificate on Envoy Gateway: up to 1.10 Envoy Gateway does not deliver the client certificate Secret to ext_proc clusters (envoyproxy/gateway#9726), so the data plane refuses or never receives the connection and requests fail closed; use clientAuth none until it is fixed",
        ));
    }
    if health_checks {
        warnings.push(Diagnostic::warning(
            codes::TLS_ACTIVE_HEALTH_DROPPED,
            "gateway TLS: no active health check on the plaintext data-plane admin port (Envoy would run it over TLS); passive outlier detection only",
        ));
    }
}

fn body_mode_name(mode: BodyMode) -> &'static str {
    match mode {
        BodyMode::BufferedPartial => "BufferedPartial",
        BodyMode::Streamed => "Streamed",
    }
}

/// The `extProc[]` entry for the settings (pure; shared with tests and the CLI).
pub fn ext_proc_entry(
    s: &GlueSettings,
    dp: &DataPlaneEndpoint,
    health_checks: bool,
    warnings: &mut Vec<Diagnostic>,
) -> Value {
    let mut request_body = s.body_mode;
    if s.shadow && request_body != BodyMode::Streamed {
        warnings.push(Diagnostic::warning(
            codes::SHADOW_STREAMED,
            "shadow: EG shadowMode requires streamed body processing; the request body is streamed to the data plane",
        ));
        request_body = BodyMode::Streamed;
    }
    let mut processing = json!({
        "allowModeOverride": true,
        "request": {"body": body_mode_name(request_body), "attributes": ATTRIBUTES},
    });
    if s.response_headers || s.response_body {
        let mut response = json!({});
        if s.response_body {
            let mode = if s.shadow {
                BodyMode::Streamed
            } else {
                BodyMode::BufferedPartial
            };
            response["body"] = json!(body_mode_name(mode));
        }
        processing["response"] = response;
    }
    tls_warnings(dp, health_checks, warnings);
    let mut entry = json!({
        "backendRefs": [backend_ref(dp)],
        "failOpen": s.fail_open,
        "messageTimeout": k8s_duration(s.message_timeout),
        "processingMode": processing,
    });
    if health_checks {
        entry["backendSettings"] = json!({"healthCheck": health_check(dp)});
    }
    if s.shadow {
        entry["shadowMode"] = json!(true);
    }
    entry
}

/// Generic problem body for a gateway-generated status, with the request id command operator.
pub fn local_error_body(status: u16, title: &str) -> String {
    format!(
        r#"{{"type":"about:blank","title":"{title}","status":{status},"requestId":"%REQ(x-request-id)%"}}"#
    )
}

impl GlueGenerator for EnvoyGatewayGlue {
    fn gateway_kind(&self) -> GatewayKind {
        GatewayKind::EnvoyGateway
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
        let mut keys = BTreeSet::new();
        let mut target_refs = Vec::new();
        for t in &input.target.targets {
            match t.kind {
                TargetKind::HttpRoute | TargetKind::GrpcRoute => {
                    let kind = if t.kind == TargetKind::GrpcRoute {
                        fastwaf_core::RouteKind::GrpcRoute
                    } else {
                        fastwaf_core::RouteKind::HttpRoute
                    };
                    keys.insert(BindingKey::Route {
                        kind,
                        namespace: ns.clone(),
                        name: t.name.clone(),
                        rule: t.rule_index,
                    });
                }
                TargetKind::Gateway => {
                    for r in &t.attached_routes {
                        keys.insert(BindingKey::Route {
                            kind: r.kind,
                            namespace: r.namespace.clone(),
                            name: r.name.clone(),
                            rule: None,
                        });
                    }
                }
            }
            target_refs.push(target_ref_json(t, true));
        }
        let mut warnings = Vec::new();
        let entry = ext_proc_entry(
            &input.settings,
            &input.data_plane,
            self.health_checks,
            &mut warnings,
        );
        let eep = policy_object(
            policy,
            API_VERSION,
            "EnvoyExtensionPolicy",
            ns,
            &input.glue_name,
            json!({"spec": {"targetRefs": target_refs, "extProc": [entry]}}),
        );
        let reference_grants = if *ns != input.data_plane.namespace {
            vec![GrantFrom {
                group: GROUP.into(),
                kind: "EnvoyExtensionPolicy".into(),
                namespace: ns.clone(),
            }]
        } else {
            Vec::new()
        };
        Ok(GlueOutput {
            objects: vec![eep],
            binding_keys: keys.into_iter().collect(),
            warnings,
            reference_grants,
        })
    }

    fn generate_gateway(&self, input: &GatewayGlueInput) -> Result<GlueOutput, GlueError> {
        validate_gateway(input)?;
        let name = truncate_name(&format!("fastwaf-{}", input.name));
        let target =
            json!([{"group": crate::GATEWAY_API_GROUP, "kind": "Gateway", "name": input.name}]);
        let mut out = GlueOutput::default();
        match &input.user_listener_policy {
            Some(user) => {
                out.warnings.push(Diagnostic::warning(
                    codes::USER_POLICY_PRESENT,
                    format!(
                        "ClientTrafficPolicy {}/{} targets Gateway {}: FastWAF does not write its own (no buffer sizing, no late x-request-id header)",
                        user.namespace, user.name, input.name
                    ),
                ));
                let have = user.buffer_limit_bytes.unwrap_or(EG_DEFAULT_BUFFER);
                if have < input.max_body_bytes {
                    out.warnings.push(Diagnostic::warning(
                        codes::BUFFER_LIMIT_TOO_SMALL,
                        format!(
                            "ClientTrafficPolicy {}/{} connection.bufferLimit {} is below the largest body limit {} (set at least {})",
                            user.namespace,
                            user.name,
                            have,
                            input.max_body_bytes,
                            quantity(buffer_for(input.max_body_bytes))
                        ),
                    ));
                }
            }
            None => {
                let mut spec = json!({
                    "targetRefs": target,
                    "connection": {"bufferLimit": quantity(buffer_for(input.max_body_bytes))},
                });
                if self.request_id_headers {
                    spec["headers"] = json!({
                        "requestID": "Generate",
                        "lateResponseHeaders": {
                            "set": [{"name": "x-request-id", "value": "%REQ(x-request-id)%"}],
                        },
                    });
                }
                out.objects.push(object(
                    API_VERSION,
                    "ClientTrafficPolicy",
                    &input.namespace,
                    &name,
                    gateway_labels(&input.name),
                    None,
                    json!({ "spec": spec }),
                ));
            }
        }
        if self.local_error_override {
            if input.user_backend_traffic_policy {
                out.warnings.push(Diagnostic::warning(
                    codes::USER_POLICY_PRESENT,
                    format!(
                        "a BackendTrafficPolicy targets Gateway {}: FastWAF does not write its gateway-local error override",
                        input.name
                    ),
                ));
            } else {
                let overrides: Vec<Value> = LOCAL_ERROR_STATUSES
                    .iter()
                    .map(|(status, title)| {
                        json!({
                            "match": {"statusCodes": [{"type": "Value", "value": status}]},
                            "source": "Local",
                            "response": {
                                "contentType": "application/problem+json",
                                "body": {"type": "Inline", "inline": local_error_body(*status, title)},
                                "header": {"set": [
                                    {"name": "cache-control", "value": "no-store"},
                                    {"name": "x-request-id", "value": "%REQ(x-request-id)%"},
                                ]},
                            },
                        })
                    })
                    .collect();
                out.objects.push(object(
                    API_VERSION,
                    "BackendTrafficPolicy",
                    &input.namespace,
                    &name,
                    gateway_labels(&input.name),
                    None,
                    json!({"spec": {"targetRefs": target, "responseOverride": overrides}}),
                ));
            }
        }
        Ok(out)
    }
}
