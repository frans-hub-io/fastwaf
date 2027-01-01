//! Traefik glue (contract §7.7, ADR-20; Traefik 3.7 CRDs).
//!
//! Per policy: one `Middleware` (`forwardAuth`) named `fastwaf-<policy>` in every namespace
//! that holds a covered route (ExtensionRef is namespace-local, so a Gateway-level policy gets
//! one per route namespace). The address path `/v1/check/<ns>/<name>` names the Middleware and
//! is the binding key (`Glue{ns, name}`, `forwardSource: xForwardedHeaders`).
//!
//! The Middleware forwards the body (`forwardBody`, `maxBodySize` = body limit; Traefik answers
//! 401 above it, spike) only when the effective policy inspects the body; otherwise it is
//! headers-only (§7.3). Traefik has no fail-open, timeout, shadow or response hook on
//! ForwardAuth: failOpen, shadow and response processing produce warnings; the data plane
//! enforces its own time budget. Traefik returns any non-2xx answer to the client, so a
//! data-plane pod without a snapshot (503 under `noSnapshotAction: gateway` or `failClosed`)
//! fails closed on every route. `X-Request-Id` and `X-Fastwaf-Tags` come back to the backend
//! through `authResponseHeaders`, and `authResponseHeadersRegex` ([`STRIP_REGEX`]) covers every
//! other `X-Fastwaf-*` name and the headers for the original path, its prefix and the host:
//! Traefik deletes listed and matching headers from the client request before copying the data plane's values (§12 T1, confirmed on kind), so a client-sent
//! `X-Fastwaf-Tags` never reaches the backend even when the data plane answers no tags.
//!
//! Gateway TLS (`DataPlaneEndpoint::tls`): the address is `https://<svc>.<ns>.svc:<port>/...`
//! and `forwardAuth.tls` names the client Secret as `caSecret` (its `ca.crt` verifies the data
//! plane) and as `certSecret` (omitted without a client certificate). Traefik reads both from
//! the Middleware's namespace, so the Secret must exist in every route namespace that gets a
//! Middleware, and it verifies the address host; a different configured server name is not used
//! ([`codes::TLS_SERVER_NAME_IGNORED`]).
//!
//! Attachment is manual by default (the user adds the [`extension_ref_filter`] to route rules);
//! in patch mode the controller server-side applies [`attachment_patch`] to the HTTPRoute.

use std::collections::BTreeSet;

use fastwaf_core::{BindingKey, Diagnostic, GatewayKind};
use fastwaf_ir::BodyMode;
use kube::core::{DynamicObject, TypeMeta};
use serde_json::{Value, json};

use crate::names::policy_object;
use crate::types::{ApiResourceRef, GlueError, GlueInput, GlueOutput, TargetKind};
use crate::{GlueGenerator, codes, validate};

/// Traefik API group.
pub const GROUP: &str = "traefik.io";
/// `apiVersion` of `Middleware`.
pub const API_VERSION: &str = "traefik.io/v1alpha1";
/// Header carrying the request id back to the backend.
pub const REQUEST_ID_HEADER: &str = "X-Request-Id";
/// Header carrying Tag action values back to the backend.
pub const TAGS_HEADER: &str = "X-Fastwaf-Tags";
/// `authResponseHeadersRegex`: client-sent `X-Fastwaf-*` headers and those that name the
/// original path, its prefix or the host of a request are removed, also spelled with `_`, as
/// the ext_proc path does.
/// Traefik writes a name with `_` in lower case after the first letter, so case is ignored.
pub const STRIP_REGEX: &str = "(?i)^(x[-_](fastwaf[-_]|original[-_]ur[il]$|rewrite[-_]url$|host$|script[-_]name$)|script[-_]name$|path[-_]info$)";
/// Largest `filters` list of an HTTPRoute rule (Gateway API v1.7 CRD `maxItems`).
pub const MAX_RULE_FILTERS: usize = 16;

const CRDS: [ApiResourceRef; 1] = [ApiResourceRef {
    group: GROUP,
    version: "v1alpha1",
    kind: "Middleware",
    plural: "middlewares",
}];

const CONTROLLER_NAMES: [&str; 1] = ["traefik.io/gateway-controller"];

/// How Middlewares get attached to routes (ADR-20).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttachMode {
    /// The user adds the ExtensionRef filter; status reports routes that lack it.
    #[default]
    Manual,
    /// The controller server-side applies the filter into HTTPRoute rules ([`attachment_patch`]).
    Patch,
}

/// Traefik generator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraefikGlue {
    /// Attachment mode (the generator's output is the same; the controller acts on it).
    pub attach: AttachMode,
}

/// The HTTPRoute filter that attaches a Middleware (manual mode: printed by `fastwaf glue`).
pub fn extension_ref_filter(middleware: &str) -> Value {
    json!({
        "type": "ExtensionRef",
        "extensionRef": {"group": GROUP, "kind": "Middleware", "name": middleware},
    })
}

fn has_filter(filters: &[Value], middleware: &str) -> bool {
    filters.iter().any(|f| {
        f.get("type").and_then(Value::as_str) == Some("ExtensionRef")
            && f.pointer("/extensionRef/group").and_then(Value::as_str) == Some(GROUP)
            && f.pointer("/extensionRef/kind").and_then(Value::as_str) == Some("Middleware")
            && f.pointer("/extensionRef/name").and_then(Value::as_str) == Some(middleware)
    })
}

/// Patch mode: the server-side-apply patch that puts the Middleware's ExtensionRef filter first
/// in the selected rules (`None` = every rule) of `route`, an HTTPRoute as read from the API.
/// `spec.rules` is an atomic list, so the patch carries every rule. `Ok(None)` when every
/// selected rule already has the filter.
pub fn attachment_patch(
    route: &DynamicObject,
    middleware: &str,
    rules: Option<&[u32]>,
) -> Result<Option<DynamicObject>, GlueError> {
    let invalid = |m: &str| GlueError::Invalid(format!("HTTPRoute: {m}"));
    let (Some(name), Some(namespace)) = (&route.metadata.name, &route.metadata.namespace) else {
        return Err(invalid("name and namespace are required"));
    };
    let Some(current) = route.data.pointer("/spec/rules").and_then(Value::as_array) else {
        return Err(invalid("spec.rules missing"));
    };
    if let Some(sel) = rules
        && let Some(bad) = sel.iter().find(|i| **i as usize >= current.len())
    {
        return Err(invalid(&format!("rule index {bad} out of range")));
    }
    let mut changed = false;
    let mut new_rules = Vec::with_capacity(current.len());
    for (i, rule) in current.iter().enumerate() {
        let selected = rules.is_none_or(|sel| sel.contains(&(i as u32)));
        let mut rule = rule.clone();
        if selected {
            let filters: Vec<Value> = rule
                .get("filters")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !has_filter(&filters, middleware) {
                if filters.len() >= MAX_RULE_FILTERS {
                    return Err(invalid(&format!(
                        "rule {i} already has {MAX_RULE_FILTERS} filters"
                    )));
                }
                let mut with = Vec::with_capacity(filters.len() + 1);
                with.push(extension_ref_filter(middleware));
                with.extend(filters);
                rule["filters"] = Value::Array(with);
                changed = true;
            }
        }
        new_rules.push(rule);
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some(DynamicObject {
        types: Some(TypeMeta {
            api_version: "gateway.networking.k8s.io/v1".into(),
            kind: "HTTPRoute".into(),
        }),
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some(name.clone()),
            namespace: Some(namespace.clone()),
            ..Default::default()
        },
        data: json!({"spec": {"rules": new_rules}}),
    }))
}

impl GlueGenerator for TraefikGlue {
    fn gateway_kind(&self) -> GatewayKind {
        GatewayKind::Traefik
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
        let s = &input.settings;
        let mut namespaces = BTreeSet::new();
        for t in &input.target.targets {
            match t.kind {
                TargetKind::Gateway => {
                    namespaces.extend(t.attached_routes.iter().map(|r| r.namespace.clone()));
                }
                TargetKind::HttpRoute | TargetKind::GrpcRoute => {
                    namespaces.insert(policy.namespace.clone());
                }
            }
        }
        let mut out = GlueOutput::default();
        if s.fail_open {
            out.warnings.push(Diagnostic::warning(
                codes::FAIL_OPEN_UNSUPPORTED,
                "failOpen: Traefik ForwardAuth cannot fail open: it answers 500 when the data plane is unreachable and returns the 503 of a data-plane pod without a snapshot; only budget, overload and internal failures in a pod with a snapshot fail open",
            ));
        }
        if s.shadow {
            out.warnings.push(Diagnostic::warning(
                codes::SHADOW_UNSUPPORTED,
                "shadow: Traefik ForwardAuth has no shadow mode; the policy runs inline in monitor mode",
            ));
        }
        if s.response_headers || s.response_body {
            out.warnings.push(Diagnostic::warning(
                codes::RESPONSE_UNSUPPORTED,
                "Traefik ForwardAuth is request-only: responses are not inspected",
            ));
        }
        if !s.request_body {
            out.warnings.push(Diagnostic::warning(
                codes::BODY_NOT_FORWARDED,
                "the Traefik Middleware does not forward the request body because the policy has no signatures, OpenAPI document or body and multipart rules: bodyLimits (maxBodyBytes, allowedContentTypes) and the JSON, XML and multipart limits are not applied on these routes",
            ));
        }
        if s.request_body && s.body_mode == BodyMode::Streamed {
            out.warnings.push(Diagnostic::warning(
                codes::BODY_MODE_UNSUPPORTED,
                "bodyMode streamed: Traefik ForwardAuth buffers the body up to maxBodySize",
            ));
        }
        let dp = &input.data_plane;
        if let Some(tls) = &dp.tls
            && tls.server_name != dp.service_host()
        {
            out.warnings.push(Diagnostic::warning(
                codes::TLS_SERVER_NAME_IGNORED,
                format!(
                    "gateway TLS: Traefik ForwardAuth verifies the address host {}; the configured server name {} is not used",
                    dp.service_host(),
                    tls.server_name
                ),
            ));
        }
        let response_headers = [REQUEST_ID_HEADER, TAGS_HEADER];
        for ns in namespaces {
            let mut forward_auth = json!({
                "address": dp.forward_auth_address(&ns, &input.glue_name),
                "trustForwardHeader": false,
                "authResponseHeaders": response_headers,
                "authResponseHeadersRegex": STRIP_REGEX,
            });
            if s.request_body {
                forward_auth["forwardBody"] = json!(true);
                forward_auth["maxBodySize"] = json!(s.max_body_bytes);
            }
            if let Some(tls) = &dp.tls {
                let mut t = json!({"caSecret": tls.client_secret});
                if tls.client_certificate {
                    t["certSecret"] = json!(tls.client_secret);
                }
                forward_auth["tls"] = t;
            }
            out.objects.push(policy_object(
                policy,
                API_VERSION,
                "Middleware",
                &ns,
                &input.glue_name,
                json!({"spec": {"forwardAuth": forward_auth}}),
            ));
            out.binding_keys.push(BindingKey::Glue {
                namespace: ns,
                name: input.glue_name.clone(),
            });
        }
        Ok(out)
    }
}
