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
//! override, so `/readyz` on the admin port cannot be probed).
//!
//! §12 fallbacks: K2 (cross-namespace `backendRef`: `GatewayUnsupported` unless
//! [`KgatewayGlue::cross_namespace_backend`] is enabled, which adds a ReferenceGrant entry), K3
//! (rule `sectionName`: the TrafficPolicy covers the whole route, strictest union), no shadow
//! field (inline monitor with a warning).

use fastwaf_core::{BindingKey, Diagnostic, GatewayKind};
use fastwaf_ir::BodyMode;
use serde_json::{Value, json};

use crate::names::{gateway_labels, managed_labels, object, policy_object, truncate_name};
use crate::types::{
    ApiResourceRef, DataPlaneEndpoint, GatewayGlueInput, GlueError, GlueInput, GlueOutput,
    GrantFrom, TargetKind,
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

/// Installation-level `BackendConfigPolicy`: passive outlier detection on the data-plane Service.
pub fn backend_config_policy(dp: &DataPlaneEndpoint) -> kube::core::DynamicObject {
    object(
        API_VERSION,
        "BackendConfigPolicy",
        &dp.namespace,
        BACKEND_CONFIG_NAME,
        managed_labels(),
        None,
        json!({"spec": {
            "targetRefs": [{"group": "", "kind": "Service", "name": dp.service}],
            "outlierDetection": {
                "splitExternalLocalOriginErrors": true,
                "consecutiveLocalOriginFailure": 5,
                "consecutiveGatewayFailure": 5,
                "interval": "5s",
                "baseEjectionTime": "30s",
                "maxEjectionPercent": 50,
            },
        }}),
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
            let rule_section = t.kind != TargetKind::Gateway && t.section_name.is_some();
            if rule_section {
                warnings.push(
                    Diagnostic::warning(
                        codes::SECTION_NAME_WIDENED,
                        format!(
                            "{}: kgateway rule sectionName is unconfirmed (§12 K3); the TrafficPolicy covers the whole route",
                            t.display()
                        ),
                    )
                    .with_pointer("/spec/targetRefs"),
                );
            }
            let v = target_ref_json(t, !rule_section);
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
