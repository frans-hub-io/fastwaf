//! Istio glue (contract §7.6; Istio 1.32 CRDs).
//!
//! Per policy: one `EnvoyFilter` per targeted Gateway in the Gateway's namespace, selecting the
//! Gateway's proxies by `gateway.networking.k8s.io/gateway-name`, inserting the ext_proc HTTP
//! filter before the router and raising the listener buffer. The filter sets gRPC initial
//! metadata `x-fastwaf-binding: <ns>/<name>` naming the EnvoyFilter, which is the binding key
//! (`Glue{ns, name}`). Listener targets match by port. `envoy_grpc.authority` is the data-plane
//! Service name: without it Envoy sends the cluster name `outbound|9002||…` as `:authority`, which
//! the data plane's HTTP/2 server rejects as a malformed authority (every request then fails
//! closed; seen on kind with Istio 1.32).
//!
//! Istio has no per-route extension point: route-level policies go into the route table of the
//! Gateway's own filter ([`gateway_envoy_filter`]), which the data plane reads with the Envoy
//! route name (`xds.route_name`) and the listener and host in `xds.route_metadata`. A
//! per-policy filter for a route is therefore an error.
//! Per installation: a `DestinationRule` with passive outlier detection on the data-plane host
//! (Istio has no active health checks). With gateway TLS (`DataPlaneEndpoint::tls`) the same
//! `DestinationRule` carries `trafficPolicy.tls` ([`destination_rule_tls`]): `MUTUAL` (or
//! `SIMPLE` without a client certificate) with `credentialName` = the client Secret, which Istio
//! resolves in the namespace of each gateway proxy, so the Secret must exist in every Istio
//! gateway namespace; or `ISTIO_MUTUAL` when the data plane is a mesh member.

use std::collections::BTreeMap;

use fastwaf_core::{BindingKey, Diagnostic, GatewayKind};
use fastwaf_ir::BodyMode;
use serde_json::{Value, json};

use crate::names::{managed_labels, object, policy_object, truncate_name};
use crate::types::{
    ApiResourceRef, DataPlaneEndpoint, DataPlaneTls, GlueError, GlueInput, GlueOutput,
    GlueSettings, IstioTlsMode, TargetKind, TargetRef,
};
use crate::units::{buffer_for, proto_duration};
use crate::{GlueGenerator, codes, validate};

/// `apiVersion` of `EnvoyFilter`.
pub const ENVOY_FILTER_API_VERSION: &str = "networking.istio.io/v1alpha3";
/// `apiVersion` of `DestinationRule`.
pub const DESTINATION_RULE_API_VERSION: &str = "networking.istio.io/v1";
/// gRPC initial metadata key read by the data plane's Istio adapter.
pub const BINDING_METADATA_KEY: &str = "x-fastwaf-binding";
/// Label Istio puts on the proxies of a Gateway API Gateway.
pub const GATEWAY_NAME_LABEL: &str = "gateway.networking.k8s.io/gateway-name";
/// ext_proc attributes the filter requests.
pub const ATTRIBUTES: [&str; 3] = ["xds.route_name", "xds.route_metadata", "source.address"];
/// Name of the installation-level `DestinationRule`.
pub const DESTINATION_RULE_NAME: &str = "fastwaf-dataplane";

const CRDS: [ApiResourceRef; 2] = [
    ApiResourceRef {
        group: "networking.istio.io",
        version: "v1alpha3",
        kind: "EnvoyFilter",
        plural: "envoyfilters",
    },
    ApiResourceRef {
        group: "networking.istio.io",
        version: "v1",
        kind: "DestinationRule",
        plural: "destinationrules",
    },
];

const CONTROLLER_NAMES: [&str; 1] = ["istio.io/gateway-controller"];

/// Istio generator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IstioGlue;

fn body_mode_name(mode: BodyMode) -> &'static str {
    match mode {
        BodyMode::BufferedPartial => "BUFFERED_PARTIAL",
        BodyMode::Streamed => "STREAMED",
    }
}

/// The `envoy.filters.http.ext_proc` filter for the settings and binding.
pub fn ext_proc_filter(
    s: &GlueSettings,
    dp: &DataPlaneEndpoint,
    binding: &str,
    warnings: &mut Vec<Diagnostic>,
) -> Value {
    let mut request_body = s.body_mode;
    if s.shadow && request_body != BodyMode::Streamed {
        warnings.push(Diagnostic::warning(
            codes::SHADOW_STREAMED,
            "shadow: Envoy observability_mode requires streamed body processing; the request body is streamed to the data plane",
        ));
        request_body = BodyMode::Streamed;
    }
    let response_body = match (s.response_body, s.shadow) {
        (false, _) => "NONE",
        (true, true) => "STREAMED",
        (true, false) => "BUFFERED_PARTIAL",
    };
    let timeout = proto_duration(s.message_timeout);
    let mut config = json!({
        "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
        "grpc_service": {
            "envoy_grpc": {"cluster_name": dp.istio_grpc_cluster(), "authority": dp.fqdn()},
            "timeout": timeout,
            "initial_metadata": [{"key": BINDING_METADATA_KEY, "value": binding}],
        },
        "failure_mode_allow": s.fail_open,
        "message_timeout": timeout,
        "allow_mode_override": true,
        "processing_mode": {
            "request_header_mode": "SEND",
            "response_header_mode": if s.response_headers || s.response_body { "SEND" } else { "SKIP" },
            "request_body_mode": body_mode_name(request_body),
            "response_body_mode": response_body,
            "request_trailer_mode": "SKIP",
            "response_trailer_mode": "SKIP",
        },
        "request_attributes": ATTRIBUTES,
    });
    if s.shadow {
        config["observability_mode"] = json!(true);
    }
    json!({"name": "envoy.filters.http.ext_proc", "typed_config": config})
}

/// `trafficPolicy.tls` of the installation-level `DestinationRule` with gateway TLS.
pub fn destination_rule_tls(tls: &DataPlaneTls) -> Value {
    match tls.istio_mode {
        IstioTlsMode::IstioMutual => json!({"mode": "ISTIO_MUTUAL"}),
        IstioTlsMode::Mutual => json!({
            "mode": if tls.client_certificate { "MUTUAL" } else { "SIMPLE" },
            "credentialName": tls.client_secret,
            "sni": tls.server_name,
            "subjectAltNames": [tls.server_name],
        }),
    }
}

/// Installation-level `DestinationRule`: passive outlier detection on the data-plane host, and
/// the upstream TLS settings with gateway TLS.
pub fn destination_rule(dp: &DataPlaneEndpoint) -> kube::core::DynamicObject {
    let mut traffic = json!({"outlierDetection": {
        "splitExternalLocalOriginErrors": true,
        "consecutiveLocalOriginFailures": 5,
        "consecutiveGatewayErrors": 5,
        "interval": "5s",
        "baseEjectionTime": "30s",
        "maxEjectionPercent": 50,
    }});
    if let Some(tls) = &dp.tls {
        traffic["tls"] = destination_rule_tls(tls);
    }
    object(
        DESTINATION_RULE_API_VERSION,
        "DestinationRule",
        &dp.namespace,
        DESTINATION_RULE_NAME,
        managed_labels(),
        None,
        json!({"spec": {"host": dp.fqdn(), "trafficPolicy": traffic}}),
    )
}

fn listener_match(port: Option<u16>, with_filter: bool) -> Value {
    let mut listener = json!({});
    if let Some(p) = port {
        listener["portNumber"] = json!(p);
    }
    if with_filter {
        listener["filterChain"] = json!({"filter": {
            "name": "envoy.filters.network.http_connection_manager",
            "subFilter": {"name": "envoy.filters.http.router"},
        }});
    }
    if listener.as_object().is_some_and(|m| m.is_empty()) {
        json!({"context": "GATEWAY"})
    } else {
        json!({"context": "GATEWAY", "listener": listener})
    }
}

/// One entry of a Gateway's merged `EnvoyFilter`: the listener port (`None` = every listener),
/// the binding name sent as `x-fastwaf-binding` (`<gateway namespace>/<binding>`) and the
/// settings of the effective policy behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayFilterEntry {
    /// Listener port; `None` = the whole Gateway.
    pub port: Option<u16>,
    /// Binding name (a `Glue{namespace, name}` key in the binding table).
    pub binding: String,
    /// Glue settings of the effective policy.
    pub settings: GlueSettings,
}

/// Name of the controller-owned `EnvoyFilter` of a Gateway (`fastwaf-<gateway>`).
pub fn gateway_filter_name(gateway: &str) -> String {
    truncate_name(&format!("fastwaf-{gateway}"))
}

/// The one controller-owned `EnvoyFilter` per Gateway (§14), merged across the Gateway- and
/// listener-level policies: one ext_proc filter per entry (whole Gateway or per listener port),
/// each with its own binding, and the listener buffer sized for the entry's body limit. Owned
/// by the Gateway (same namespace) when `owner` is given; labelled with the Gateway label.
pub fn gateway_envoy_filter(
    namespace: &str,
    gateway: &str,
    entries: &[GatewayFilterEntry],
    dp: &DataPlaneEndpoint,
    owner: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference>,
) -> GlueOutput {
    let mut out = GlueOutput::default();
    if entries.is_empty() {
        return out;
    }
    let name = gateway_filter_name(gateway);
    let mut filter_patches = Vec::new();
    let mut listener_patches = Vec::new();
    for e in entries {
        let filter = ext_proc_filter(
            &e.settings,
            dp,
            &format!("{namespace}/{}", e.binding),
            &mut out.warnings,
        );
        filter_patches.push(json!({
            "applyTo": "HTTP_FILTER",
            "match": listener_match(e.port, true),
            "patch": {"operation": "INSERT_BEFORE", "value": filter},
        }));
        listener_patches.push(json!({
            "applyTo": "LISTENER",
            "match": listener_match(e.port, false),
            "patch": {"operation": "MERGE", "value": {"per_connection_buffer_limit_bytes": buffer_for(e.settings.max_buffered_bytes())}},
        }));
        out.binding_keys.push(BindingKey::Glue {
            namespace: namespace.to_owned(),
            name: e.binding.clone(),
        });
    }
    filter_patches.extend(listener_patches);
    out.objects.push(object(
        ENVOY_FILTER_API_VERSION,
        "EnvoyFilter",
        namespace,
        &name,
        crate::names::gateway_labels(gateway),
        owner,
        json!({"spec": {
            "workloadSelector": {"labels": {GATEWAY_NAME_LABEL: gateway}},
            "configPatches": filter_patches,
        }}),
    ));
    out.warnings.dedup();
    out
}

impl GlueGenerator for IstioGlue {
    fn gateway_kind(&self) -> GatewayKind {
        GatewayKind::Istio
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
        let mut by_gateway: BTreeMap<&str, Vec<&TargetRef>> = BTreeMap::new();
        for t in &input.target.targets {
            if t.kind != TargetKind::Gateway {
                return Err(GlueError::Unsupported {
                    target: t.display(),
                    reason: "Istio has one filter per Gateway for all route-level policies".into(),
                });
            }
            if t.section_name.is_some() && t.listener_port.is_none() {
                return Err(GlueError::Invalid(format!(
                    "{}: listener port not resolved",
                    t.display()
                )));
            }
            by_gateway.entry(t.name.as_str()).or_default().push(t);
        }
        let single = by_gateway.len() == 1;
        let buffer = buffer_for(input.settings.max_buffered_bytes());
        let mut out = GlueOutput::default();
        for (gateway, targets) in by_gateway {
            let name = if single {
                input.glue_name.clone()
            } else {
                truncate_name(&format!("{}-{gateway}", input.glue_name))
            };
            let mut ports: Vec<Option<u16>> = if targets.iter().any(|t| t.section_name.is_none()) {
                vec![None]
            } else {
                targets.iter().map(|t| t.listener_port).collect()
            };
            ports.sort();
            ports.dedup();
            let filter = ext_proc_filter(
                &input.settings,
                &input.data_plane,
                &format!("{ns}/{name}"),
                &mut out.warnings,
            );
            let mut patches = Vec::new();
            for port in &ports {
                patches.push(json!({
                    "applyTo": "HTTP_FILTER",
                    "match": listener_match(*port, true),
                    "patch": {"operation": "INSERT_BEFORE", "value": filter},
                }));
            }
            for port in &ports {
                patches.push(json!({
                    "applyTo": "LISTENER",
                    "match": listener_match(*port, false),
                    "patch": {"operation": "MERGE", "value": {"per_connection_buffer_limit_bytes": buffer}},
                }));
            }
            out.objects.push(policy_object(
                policy,
                ENVOY_FILTER_API_VERSION,
                "EnvoyFilter",
                ns,
                &name,
                json!({"spec": {
                    "workloadSelector": {"labels": {GATEWAY_NAME_LABEL: gateway}},
                    "configPatches": patches,
                }}),
            ));
            out.binding_keys.push(BindingKey::Glue {
                namespace: ns.clone(),
                name,
            });
        }
        out.warnings.dedup();
        Ok(out)
    }

    fn generate_data_plane(&self, data_plane: &DataPlaneEndpoint) -> GlueOutput {
        GlueOutput {
            objects: vec![destination_rule(data_plane)],
            warnings: vec![Diagnostic::warning(
                codes::ACTIVE_HEALTH_UNSUPPORTED,
                "Istio has no active health checks; passive outlier detection on the data-plane host only",
            )],
            ..GlueOutput::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_gateway_filter_has_one_entry_per_binding() {
        let dp = DataPlaneEndpoint::default();
        let open = GlueSettings {
            fail_open: true,
            ..GlueSettings::default()
        };
        let entries = vec![
            GatewayFilterEntry {
                port: Some(80),
                binding: "fastwaf-public-http".into(),
                settings: GlueSettings::default(),
            },
            GatewayFilterEntry {
                port: Some(443),
                binding: "fastwaf-public-https".into(),
                settings: open,
            },
        ];
        let out = gateway_envoy_filter("infra", "public", &entries, &dp, None);
        assert_eq!(out.objects.len(), 1);
        let f = &out.objects[0];
        assert_eq!(f.metadata.name.as_deref(), Some("fastwaf-public"));
        let patches = f.data["spec"]["configPatches"].as_array().unwrap();
        assert_eq!(patches.len(), 4);
        assert_eq!(patches[0]["match"]["listener"]["portNumber"], 80);
        let md =
            &patches[1]["patch"]["value"]["typed_config"]["grpc_service"]["initial_metadata"][0];
        assert_eq!(md["value"], "infra/fastwaf-public-https");
        assert_eq!(
            patches[1]["patch"]["value"]["typed_config"]["failure_mode_allow"],
            true
        );
        assert_eq!(out.binding_keys.len(), 2);
        assert!(
            gateway_envoy_filter("infra", "public", &[], &dp, None)
                .objects
                .is_empty()
        );
    }
}
