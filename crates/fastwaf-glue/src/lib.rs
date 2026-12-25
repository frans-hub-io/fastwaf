//! FastWAF gateway glue generators (contract §2.3, §7).
//!
//! The controller turns every `FastWafPolicy` into gateway-specific objects that make the
//! gateway call the FastWAF data plane. This crate holds the [`GlueGenerator`] trait, its
//! input and output types, and one generator per gateway:
//!
//! | Gateway | Per policy ([`GlueGenerator::generate`]) | Per Gateway ([`GlueGenerator::generate_gateway`]) | Per installation ([`GlueGenerator::generate_data_plane`]) | Binding keys |
//! |---|---|---|---|---|
//! | Envoy Gateway ([`envoy_gateway`]) | `EnvoyExtensionPolicy` | `ClientTrafficPolicy` (buffer, request id), `BackendTrafficPolicy` (gateway-local 5xx) | — (health checks inline) | `Route{kind, ns, name, rule}` |
//! | kgateway ([`kgateway`]) | `GatewayExtension` + `TrafficPolicy` | `ListenerPolicy` | `BackendConfigPolicy` (outlier detection) | `Glue{ns, TrafficPolicy}` |
//! | Istio ([`istio`]) | `EnvoyFilter` (Gateway and listener targets) | — (buffer in the EnvoyFilter) | `DestinationRule` (outlier detection) | `Glue{ns, EnvoyFilter}` |
//! | Traefik ([`traefik`]) | `Middleware` per namespace (+ HTTPRoute filter patch in patch mode) | — | — | `Glue{ns, Middleware}` |
//!
//! With gateway TLS ([`DataPlaneEndpoint::tls`]) Envoy Gateway references a data-plane
//! `Backend`, kgateway's `BackendConfigPolicy` and Istio's `DestinationRule` carry the upstream
//! TLS settings, and Traefik calls an `https` address with `forwardAuth.tls`; see each module.
//!
//! Cross-namespace references to the data-plane Service are collected in
//! [`GlueOutput::reference_grants`] and merged by the controller with [`reference_grants`].
//!
//! Generators are pure functions: they return [`kube::core::DynamicObject`] values (the same type
//! as `kube::api::DynamicObject`) and never call the Kubernetes API. Names, labels and owner
//! references follow §7.3 ([`names`]); settings of glue that covers several targets are the
//! strictest union (ADR-19, [`GlueSettings::strictest_union`]).
//!
//! The trait and types were planned under `fastwaf-controller::plugin` (§2.3); they live here so
//! the controller and Enterprise generators depend on this crate only.

pub mod envoy_gateway;
pub mod istio;
pub mod kgateway;
pub mod names;
pub mod traefik;
mod types;
mod union;
pub mod units;

use std::collections::BTreeSet;
use std::sync::Arc;

use fastwaf_core::GatewayKind;
use kube::core::DynamicObject;
use serde_json::json;

pub use names::{glue_name, truncate_name};
pub use types::{
    ApiResourceRef, DataPlaneEndpoint, DataPlaneTls, GATEWAY_API_GROUP, GatewayGlueInput,
    GlueError, GlueInput, GlueOutput, GlueSettings, GlueTarget, GrantFrom, IstioTlsMode, PolicyRef,
    RouteRef, TargetKind, TargetRef, UserListenerPolicy,
};

/// Generates gateway glue for one gateway kind (contract §2.3).
pub trait GlueGenerator: Send + Sync + 'static {
    /// The gateway kind.
    fn gateway_kind(&self) -> GatewayKind;

    /// `GatewayClass.spec.controllerName` values this generator handles.
    fn controller_names(&self) -> &[&'static str];

    /// API resources the generator writes; disabled with a warning if one is absent.
    fn required_crds(&self) -> &[ApiResourceRef];

    /// Glue for one policy.
    fn generate(&self, input: &GlueInput) -> Result<GlueOutput, GlueError>;

    /// Gateway-level glue for one Gateway that has at least one policy at any level (buffer
    /// sizing, request id, gateway-local error bodies). Default: nothing.
    fn generate_gateway(&self, _input: &GatewayGlueInput) -> Result<GlueOutput, GlueError> {
        Ok(GlueOutput::default())
    }

    /// Installation-level glue for the data-plane Service (health checks the gateway reads from
    /// a separate object). Default: nothing.
    fn generate_data_plane(&self, _data_plane: &DataPlaneEndpoint) -> GlueOutput {
        GlueOutput::default()
    }
}

/// The built-in generators, in the order the controller tries them. kgateway's cross-namespace
/// data-plane backend is on (with a ReferenceGrant entry), as decided in §14 (K2).
pub fn community_generators() -> Vec<Arc<dyn GlueGenerator>> {
    vec![
        Arc::new(envoy_gateway::EnvoyGatewayGlue::default()),
        Arc::new(kgateway::KgatewayGlue {
            cross_namespace_backend: true,
        }),
        Arc::new(istio::IstioGlue),
        Arc::new(traefik::TraefikGlue::default()),
    ]
}

/// Stable codes of glue diagnostics (`Diagnostic::code`).
pub mod codes {
    /// `shadow: true` on a gateway without a shadow mode: inline monitor instead (§7.5).
    pub const SHADOW_UNSUPPORTED: &str = "glue.shadowUnsupported";
    /// `shadow: true` forces streamed body processing (Envoy `observability_mode`).
    pub const SHADOW_STREAMED: &str = "glue.shadowStreamed";
    /// A route-rule `sectionName` the gateway cannot express: the glue covers the whole route (ADR-19).
    pub const SECTION_NAME_WIDENED: &str = "glue.sectionNameWidened";
    /// The user's listener buffer is smaller than the largest body limit (`BufferLimitTooSmall`).
    pub const BUFFER_LIMIT_TOO_SMALL: &str = "glue.bufferLimitTooSmall";
    /// A user-owned policy occupies the slot of a gateway-level glue object; it is not generated.
    pub const USER_POLICY_PRESENT: &str = "glue.userPolicyPresent";
    /// `failureMode: failOpen` cannot be expressed: the gateway fails closed when the data plane is
    /// unreachable or has no snapshot yet.
    pub const FAIL_OPEN_UNSUPPORTED: &str = "glue.failOpenUnsupported";
    /// A gateway extension the controller did not write sends the policy's traffic to the data
    /// plane fail-open while the effective policy is fail-closed, or omits the fail mode where
    /// the gateway's default is open (`GatewayFailOpen`).
    pub const USER_EXTENSION_FAIL_OPEN: &str = "glue.userExtensionFailOpen";
    /// Response processing cannot be expressed on this gateway.
    pub const RESPONSE_UNSUPPORTED: &str = "glue.responseUnsupported";
    /// The body mode cannot be expressed on this gateway.
    pub const BODY_MODE_UNSUPPORTED: &str = "glue.bodyModeUnsupported";
    /// The gateway does not send the request body (Traefik headers-only Middleware): body
    /// limits, body parsing and its limits are not applied on these routes.
    pub const BODY_NOT_FORWARDED: &str = "glue.bodyNotForwarded";
    /// The gateway has no active health check on the data-plane admin port: passive only.
    pub const ACTIVE_HEALTH_UNSUPPORTED: &str = "glue.activeHealthUnsupported";
    /// Gateway TLS to the data plane: the active health check on the plaintext admin port is
    /// not written (the gateway would run it over the cluster's TLS connection); passive
    /// outlier detection stays.
    pub const TLS_ACTIVE_HEALTH_DROPPED: &str = "glue.tlsActiveHealthDropped";
    /// Gateway TLS on Envoy Gateway without a `Backend`: the glue references the Service, so TLS
    /// comes from a user `BackendTLSPolicy` and the client certificate from
    /// `EnvoyProxy.spec.backendTLS.clientCertificateRef`.
    pub const TLS_SERVICE_BACKEND: &str = "glue.tlsServiceBackend";
    /// Gateway TLS with a client certificate through an Envoy Gateway `Backend`: Envoy Gateway
    /// 1.10 never sends the client certificate Secret to the proxy for `extProc` clusters
    /// (envoyproxy/gateway#9726), so the TLS context waits for it and every request on the
    /// affected routes fails closed.
    pub const TLS_EG_CLIENT_CERT_UNDELIVERED: &str = "glue.tlsEgClientCertUndelivered";
    /// Gateway TLS on a gateway that verifies the address host only: a configured server name
    /// other than `<service>.<namespace>.svc` is not used.
    pub const TLS_SERVER_NAME_IGNORED: &str = "glue.tlsServerNameIgnored";
}

/// Name of the controller-managed ReferenceGrant (§7.3).
pub const REFERENCE_GRANT_NAME: &str = "fastwaf-glue";
/// Largest `spec.from` list of a ReferenceGrant (Gateway API v1.7 CRD `maxItems`).
pub const REFERENCE_GRANT_MAX_FROM: usize = 16;
/// Largest number of controller-managed ReferenceGrants ([`REFERENCE_GRANT_MAX_FROM`] entries
/// each). The controller RBAC names exactly these objects ([`reference_grant_names`]).
pub const MAX_REFERENCE_GRANTS: usize = 64;

/// Name of the `index`-th (0-based) controller-managed ReferenceGrant: `fastwaf-glue`,
/// `fastwaf-glue-2`, ...
pub fn reference_grant_name(index: usize) -> String {
    if index == 0 {
        REFERENCE_GRANT_NAME.to_owned()
    } else {
        format!("{REFERENCE_GRANT_NAME}-{}", index + 1)
    }
}

/// Every name [`reference_grants`] can produce, in order ([`MAX_REFERENCE_GRANTS`] names).
pub fn reference_grant_names() -> Vec<String> {
    (0..MAX_REFERENCE_GRANTS)
        .map(reference_grant_name)
        .collect()
}

/// The ReferenceGrants that let glue in other namespaces reference the data-plane Service (and,
/// with gateway TLS on Envoy Gateway, the data-plane `Backend` named in
/// [`DataPlaneTls::envoy_gateway_backend`]). Entries from the data plane's own namespace are dropped, duplicates merged, and the list is
/// split into objects of at most [`REFERENCE_GRANT_MAX_FROM`] entries: `fastwaf-glue`,
/// `fastwaf-glue-2`, ... Empty when nothing crosses namespaces. Entries beyond
/// [`MAX_REFERENCE_GRANTS`] objects are dropped (the controller logs a warning).
pub fn reference_grants<I>(data_plane: &DataPlaneEndpoint, from: I) -> Vec<DynamicObject>
where
    I: IntoIterator<Item = GrantFrom>,
{
    let set: BTreeSet<GrantFrom> = from
        .into_iter()
        .filter(|f| f.namespace != data_plane.namespace)
        .collect();
    let all: Vec<GrantFrom> = set.into_iter().collect();
    let mut to = vec![json!({"group": "", "kind": "Service", "name": data_plane.service})];
    if let Some(backend) = data_plane
        .tls
        .as_ref()
        .and_then(|t| t.envoy_gateway_backend.as_ref())
    {
        to.push(json!({"group": envoy_gateway::GROUP, "kind": "Backend", "name": backend}));
    }
    all.chunks(REFERENCE_GRANT_MAX_FROM)
        .take(MAX_REFERENCE_GRANTS)
        .enumerate()
        .map(|(i, chunk)| {
            let name = reference_grant_name(i);
            let from: Vec<_> = chunk
                .iter()
                .map(|f| json!({"group": f.group, "kind": f.kind, "namespace": f.namespace}))
                .collect();
            names::object(
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                &data_plane.namespace,
                &name,
                names::managed_labels(),
                None,
                json!({"spec": {
                    "from": from,
                    "to": to,
                }}),
            )
        })
        .collect()
}

/// Checks shared by every generator.
pub(crate) fn validate(input: &GlueInput) -> Result<(), GlueError> {
    let t = &input.target;
    if t.targets.is_empty() || t.targets.len() > 16 {
        return Err(GlueError::Invalid(format!(
            "expected 1 to 16 targets, got {}",
            t.targets.len()
        )));
    }
    if !names::is_valid_glue_name(&input.glue_name) {
        return Err(GlueError::Invalid(format!(
            "glue name {:?} is not a DNS-1123 subdomain of at most 63 characters",
            input.glue_name
        )));
    }
    if t.policy.namespace.is_empty() || t.policy.name.is_empty() {
        return Err(GlueError::Invalid(
            "policy namespace and name are required".into(),
        ));
    }
    let s = &input.settings;
    if s.message_timeout.is_zero() {
        return Err(GlueError::Invalid("message timeout is zero".into()));
    }
    if s.max_body_bytes == 0 || units::buffer_for(s.max_buffered_bytes()) > i32::MAX as u64 {
        return Err(GlueError::Invalid(format!(
            "max body bytes {} out of range",
            s.max_buffered_bytes()
        )));
    }
    for target in &t.targets {
        if target.kind != TargetKind::Gateway
            && target.section_name.is_some()
            && target.rule_index.is_none()
        {
            return Err(GlueError::Invalid(format!(
                "{}: rule index not resolved",
                target.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_gateway(input: &GatewayGlueInput) -> Result<(), GlueError> {
    if input.namespace.is_empty() || input.name.is_empty() {
        return Err(GlueError::Invalid(
            "gateway namespace and name are required".into(),
        ));
    }
    if input.max_body_bytes == 0 || units::buffer_for(input.max_body_bytes) > i32::MAX as u64 {
        return Err(GlueError::Invalid(format!(
            "max body bytes {} out of range",
            input.max_body_bytes
        )));
    }
    Ok(())
}

/// A Gateway API `targetRefs[]` entry.
pub(crate) fn target_ref_json(t: &TargetRef, with_section: bool) -> serde_json::Value {
    let mut v = json!({"group": GATEWAY_API_GROUP, "kind": t.kind.as_str(), "name": t.name});
    if with_section && let Some(s) = &t.section_name {
        v["sectionName"] = json!(s);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_grants_split_at_max_items() {
        let dp = DataPlaneEndpoint::default();
        let mut from: Vec<GrantFrom> = (0..20)
            .map(|i| GrantFrom {
                group: "gateway.envoyproxy.io".into(),
                kind: "EnvoyExtensionPolicy".into(),
                namespace: format!("ns{i:02}"),
            })
            .collect();
        from.push(from[0].clone());
        from.push(GrantFrom {
            group: "gateway.envoyproxy.io".into(),
            kind: "EnvoyExtensionPolicy".into(),
            namespace: dp.namespace.clone(),
        });
        let grants = reference_grants(&dp, from);
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].metadata.name.as_deref(), Some("fastwaf-glue"));
        assert_eq!(grants[1].metadata.name.as_deref(), Some("fastwaf-glue-2"));
        assert_eq!(grants[0].data["spec"]["from"].as_array().unwrap().len(), 16);
        assert_eq!(grants[1].data["spec"]["from"].as_array().unwrap().len(), 4);
        assert!(reference_grants(&dp, Vec::new()).is_empty());
    }

    #[test]
    fn reference_grants_allow_the_envoy_gateway_backend_with_tls() {
        let from = || {
            vec![GrantFrom {
                group: "gateway.envoyproxy.io".into(),
                kind: "EnvoyExtensionPolicy".into(),
                namespace: "shop".into(),
            }]
        };
        let tls = DataPlaneTls {
            server_name: "fastwaf-dataplane.fastwaf-system.svc".into(),
            ca_secret: "ca".into(),
            client_secret: "client".into(),
            client_certificate: true,
            envoy_gateway_backend: Some("waf-backend".into()),
            istio_mode: IstioTlsMode::Mutual,
        };
        let mut dp = DataPlaneEndpoint {
            tls: Some(tls),
            ..DataPlaneEndpoint::default()
        };
        let to =
            |dp: &DataPlaneEndpoint| reference_grants(dp, from())[0].data["spec"]["to"].clone();
        assert_eq!(
            to(&dp),
            json!([
                {"group": "", "kind": "Service", "name": "fastwaf-dataplane"},
                {"group": "gateway.envoyproxy.io", "kind": "Backend", "name": "waf-backend"},
            ])
        );
        if let Some(t) = dp.tls.as_mut() {
            t.envoy_gateway_backend = None;
        }
        assert_eq!(
            to(&dp),
            json!([{"group": "", "kind": "Service", "name": "fastwaf-dataplane"}])
        );
    }

    #[test]
    fn reference_grants_stop_at_the_named_maximum() {
        let dp = DataPlaneEndpoint::default();
        let n = REFERENCE_GRANT_MAX_FROM * MAX_REFERENCE_GRANTS + 3;
        let from = (0..n).map(|i| GrantFrom {
            group: "gateway.envoyproxy.io".into(),
            kind: "EnvoyExtensionPolicy".into(),
            namespace: format!("ns{i:05}"),
        });
        let grants = reference_grants(&dp, from);
        let names: Vec<String> = grants
            .iter()
            .map(|g| g.metadata.name.clone().unwrap())
            .collect();
        assert_eq!(names, reference_grant_names());
        assert_eq!(names[1], "fastwaf-glue-2");
    }
}
