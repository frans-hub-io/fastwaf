//! `FastWafInstallation` (`fastwaf.franshub.io/v1alpha1`): installation-wide settings in one
//! cluster-scoped object named `default`.
//!
//! The Helm values are the defaults; every field set here replaces one of them, and without
//! the object the Helm values apply. Controller settings change with the next reconcile;
//! data-plane settings travel in the `SETTINGS` object of the snapshot
//! ([`RuntimeSettingsIr`]) and apply without a restart. An object that does not validate
//! leaves the last good settings in force and does not stop policies from updating.
//!
//! What needs Kubernetes rights, pods or files (images, replicas, RBAC, watched namespaces,
//! TLS, addresses, logs, concurrency limits, restrictions on remote sources) stays in Helm.

use std::collections::BTreeMap;

use fastwaf_core::GatewayKind;
use fastwaf_ir::{
    ClientIpGatewayIr, ClientIpRuleIr, ForwardHeaderIr, RuntimeSettingsIr, UnmappedAction,
};
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{BODY_BYTES_RANGE, ControllerConfig, RouteAttachment, Switch};
use crate::crd::{Condition, Quantity};
use crate::summary::EntitlementSummary;

/// Kind.
pub const KIND: &str = "FastWafInstallation";
/// The only name an installation object may have.
pub const NAME: &str = "default";

/// `FastWafInstallation` spec. Every field is optional; a field that is not set keeps the Helm
/// value.
#[derive(
    CustomResource, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[kube(
    group = "fastwaf.franshub.io",
    version = "v1alpha1",
    kind = "FastWafInstallation",
    plural = "fastwafinstallations",
    shortname = "fwi",
    category = "fastwaf",
    status = "FastWafInstallationStatus",
    validation = Rule::new("self.metadata.name == 'default'").message("the installation object must be named default"),
    printcolumn = r#"{"name":"Accepted","type":"string","jsonPath":".status.conditions[?(@.type==\"Accepted\")].status"}"#,
    printcolumn = r#"{"name":"Edition","type":"string","jsonPath":".status.edition"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct FastWafInstallationSpec {
    /// Gateway integrations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrations: Option<IntegrationsSpec>,
    /// Traefik settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traefik: Option<TraefikSpec>,
    /// Istio settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub istio: Option<IstioSpec>,
    /// Requests that map to no route with a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped: Option<UnmappedSpec>,
    /// Limits on what namespace policies may ask of a shared gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancySpec>,
    /// Time limits of the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineSpec>,
    /// Audit output of the data plane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditOutputSpec>,
    /// How the client address is found behind proxies, per gateway kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_address: Option<ClientIpSpec>,
}

/// `integrations`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationsSpec {
    /// Envoy Gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envoy_gateway: Option<IntegrationSwitch>,
    /// kgateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kgateway: Option<IntegrationSwitch>,
    /// Istio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub istio: Option<IntegrationSwitch>,
    /// Traefik.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traefik: Option<IntegrationSwitch>,
}

/// State of one integration. An integration that the Helm values turn off cannot be turned on
/// here: the controller has no rights for its objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum IntegrationSwitch {
    /// On when the gateway's CRDs exist.
    Auto,
    /// Always on.
    Enabled,
    /// Off; the objects written for it are removed.
    Disabled,
}

impl IntegrationSwitch {
    fn switch(self) -> Switch {
        match self {
            IntegrationSwitch::Auto => Switch::Auto,
            IntegrationSwitch::Enabled => Switch::On,
            IntegrationSwitch::Disabled => Switch::Off,
        }
    }
}

/// `traefik`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraefikSpec {
    /// `Manual`: the route owner adds the `ExtensionRef` filter. `Patch`: the controller adds
    /// it; the Helm values must grant the right to patch routes
    /// (`controller.allowRoutePatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_attachment: Option<RouteAttachmentSpec>,
}

/// `traefik.routeAttachment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum RouteAttachmentSpec {
    /// The route owner adds the filter.
    Manual,
    /// The controller adds the filter.
    Patch,
}

/// `istio`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IstioSpec {
    /// The mesh root namespace (`meshConfig.rootNamespace`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 63))]
    #[schemars(regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"))]
    pub root_namespace: Option<String>,
}

/// `unmapped`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnmappedSpec {
    /// `Baseline` runs the baseline policy, `FailClosed` answers 503, `Allow` lets the request
    /// pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<UnmappedActionSpec>,
}

/// `unmapped.action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum UnmappedActionSpec {
    /// Run the baseline policy.
    Baseline,
    /// 503.
    FailClosed,
    /// Allow.
    Allow,
}

/// `tenancy`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenancySpec {
    /// Largest gateway buffer a route-level policy may cause when the Gateway's own policy sets
    /// no `overrides.bodyLimits.maxBodyBytes` (1Ki to 16Mi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tenant_body_bytes: Option<Quantity>,
}

/// `engine`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpec {
    /// Longest wait for an evaluation slot (duration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1ms') && duration(self) <= duration('1m')", "message": "queueTimeout must be between 1ms and 1m"}]))]
    pub queue_timeout: Option<String>,
    /// Wall-clock ceiling of one request's evaluation (duration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^([0-9]{1,5}(h|m|s|ms)){1,4}$"))]
    #[schemars(extend("x-kubernetes-validations" = [{"rule": "duration(self) >= duration('1ms') && duration(self) <= duration('10m')", "message": "wallCeiling must be between 1ms and 10m"}]))]
    pub wall_ceiling: Option<String>,
}

/// `audit`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditOutputSpec {
    /// Audit events as JSON lines on stdout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<bool>,
    /// Encrypted payload envelopes on the stdout lines too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_envelopes: Option<bool>,
}

/// `clientAddress`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientIpSpec {
    /// Rule of gateway kinds without their own rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ClientIpRuleSpec>,
    /// Rules per gateway kind. One rule applies to every Gateway of the kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateways: Option<ClientIpGatewaysSpec>,
    /// Rules of single Istio Gateways, before the rule of the kind. Istio is the only gateway
    /// whose requests name their Gateway to the data plane.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["namespace", "name"]))]
    pub istio_gateways: Vec<ClientIpIstioGatewaySpec>,
}

/// The client-address rule of one Istio Gateway.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientIpIstioGatewaySpec {
    /// Namespace of the Gateway.
    #[schemars(length(min = 1, max = 63))]
    pub namespace: String,
    /// Name of the Gateway.
    #[schemars(length(min = 1, max = 253))]
    pub name: String,
    /// The rule.
    pub rule: ClientIpRuleSpec,
}

/// `clientAddress.gateways`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientIpGatewaysSpec {
    /// Envoy Gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envoy_gateway: Option<ClientIpRuleSpec>,
    /// kgateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kgateway: Option<ClientIpRuleSpec>,
    /// Istio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub istio: Option<ClientIpRuleSpec>,
    /// Traefik.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traefik: Option<ClientIpRuleSpec>,
    /// Gateway API `ExternalAuth` over HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_auth: Option<ClientIpRuleSpec>,
}

/// One client-address rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(has(self.header) && self.header == 'Custom') == has(self.customHeader)", "message": "customHeader is required with header Custom and only used with it"}
]))]
pub struct ClientIpRuleSpec {
    /// CIDRs (or single addresses) of the proxies in front of the gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    #[schemars(inner(length(min = 1, max = 64)))]
    pub trusted_proxies: Vec<String>,
    /// Hops trusted by position, counting the gateway's peer as the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 16))]
    pub trusted_hops: Option<i64>,
    /// Header that carries the chain or the client address (default `XForwardedFor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<ForwardHeaderSpec>,
    /// Header name with `header: Custom` (lowercase).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[a-z0-9-]{1,64}$"))]
    pub custom_header: Option<String>,
    /// The gateway listener receives PROXY protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<bool>,
}

/// `clientAddress.*.header`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum ForwardHeaderSpec {
    /// `X-Forwarded-For`.
    XForwardedFor,
    /// `Forwarded` (RFC 7239).
    Forwarded,
    /// `X-Real-IP`.
    #[serde(rename = "XRealIP")]
    XRealIp,
    /// `customHeader`.
    Custom,
}

impl ClientIpRuleSpec {
    fn rule(&self, path: &str) -> Result<ClientIpRuleIr, String> {
        let hops = self.trusted_hops.unwrap_or(0);
        let rule = ClientIpRuleIr {
            trusted_proxies: self.trusted_proxies.clone(),
            trusted_hops: u8::try_from(hops)
                .map_err(|_| format!("{path}.trustedHops: must be 0 to 16"))?,
            header: match self.header {
                None | Some(ForwardHeaderSpec::XForwardedFor) => ForwardHeaderIr::XForwardedFor,
                Some(ForwardHeaderSpec::Forwarded) => ForwardHeaderIr::Forwarded,
                Some(ForwardHeaderSpec::XRealIp) => ForwardHeaderIr::XRealIp,
                Some(ForwardHeaderSpec::Custom) => ForwardHeaderIr::Custom,
            },
            custom_header: self.custom_header.clone().unwrap_or_default(),
            proxy_protocol: self.proxy_protocol.unwrap_or(false),
        };
        rule.validate()
            .map_err(|(field, m)| format!("{path}.{field}: {m}"))?;
        Ok(rule)
    }
}

/// `FastWafInstallation` status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FastWafInstallationStatus {
    /// `Accepted`: `True` when the settings of this generation are in force.
    #[serde(default)]
    #[schemars(length(max = 8))]
    pub conditions: Vec<Condition>,
    /// Generation the status was computed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// The settings in force and where each one comes from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub settings: Vec<EffectiveSetting>,
    /// `community` or `enterprise`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// The license (Enterprise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicenseSummaryStatus>,
}

/// One `status.settings[]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveSetting {
    /// Field path in `spec`.
    pub name: String,
    /// The value in force (objects as JSON).
    #[schemars(length(max = 4096))]
    pub value: String,
    /// `crd` (this object) or `helm` (the Helm values).
    pub source: SettingSource,
}

/// Where a setting comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum SettingSource {
    /// The `FastWafInstallation` object.
    Crd,
    /// The Helm values.
    #[default]
    Helm,
}

/// `status.license`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LicenseSummaryStatus {
    /// `Absent`, `NotYetValid`, `Valid`, `Expiring`, `Grace`, `Frozen` or `Invalid`.
    pub state: String,
    /// End of validity (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Granted features.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// The settings in force: the controller configuration with the object applied over it, and
/// what the data plane gets.
#[derive(Clone, Debug, PartialEq)]
pub struct InForce {
    /// Controller configuration.
    pub config: ControllerConfig,
    /// `SETTINGS.runtime` (`None` when the object sets no data-plane setting).
    pub runtime: Option<RuntimeSettingsIr>,
}

impl InForce {
    /// The Helm values alone.
    pub fn helm(base: &ControllerConfig) -> Self {
        InForce {
            config: base.clone(),
            runtime: None,
        }
    }
}

const NO_RIGHTS: &str = "is turned off in the Helm values (controller.config.gateways), so the controller has no rights for it; turn it on there first";

/// Applies `spec` over the Helm configuration `base`. The error names the field.
pub fn apply(base: &ControllerConfig, spec: &FastWafInstallationSpec) -> Result<InForce, String> {
    let mut cfg = base.clone();
    if let Some(i) = &spec.integrations {
        for (name, wanted, slot) in [
            (
                "envoyGateway",
                i.envoy_gateway,
                &mut cfg.gateways.envoy_gateway,
            ),
            ("kgateway", i.kgateway, &mut cfg.gateways.kgateway),
            ("istio", i.istio, &mut cfg.gateways.istio),
            ("traefik", i.traefik, &mut cfg.gateways.traefik),
        ] {
            let Some(w) = wanted.map(IntegrationSwitch::switch) else {
                continue;
            };
            if *slot == Switch::Off && w != Switch::Off {
                return Err(format!("spec.integrations.{name}: {name} {NO_RIGHTS}"));
            }
            *slot = w;
        }
    }
    if let Some(m) = spec.traefik.as_ref().and_then(|t| t.route_attachment) {
        cfg.traefik.route_attachment = match m {
            RouteAttachmentSpec::Manual => RouteAttachment::Manual,
            RouteAttachmentSpec::Patch => {
                if base.traefik.route_attachment != RouteAttachment::Patch
                    && !base.traefik.allow_patch
                {
                    return Err("spec.traefik.routeAttachment: patch needs the right to patch HTTPRoutes; set controller.allowRoutePatch in the Helm values".to_owned());
                }
                RouteAttachment::Patch
            }
        };
    }
    if let Some(ns) = spec.istio.as_ref().and_then(|i| i.root_namespace.clone()) {
        if ns != base.istio.root_namespace
            && !base.watch_namespaces.is_empty()
            && !base.glue_scope().namespaces().contains(&ns)
        {
            return Err(format!(
                "spec.istio.rootNamespace: the controller has no rights in {ns}; list it in controller.config.glueNamespaces of the Helm values"
            ));
        }
        cfg.istio.root_namespace = ns;
    }
    if let Some(a) = spec.unmapped.as_ref().and_then(|u| u.action) {
        cfg.unmapped.action = match a {
            UnmappedActionSpec::Baseline => UnmappedAction::Baseline,
            UnmappedActionSpec::FailClosed => UnmappedAction::FailClosed,
            UnmappedActionSpec::Allow => UnmappedAction::Allow,
        };
    }
    if let Some(q) = spec
        .tenancy
        .as_ref()
        .and_then(|t| t.max_tenant_body_bytes.as_ref())
    {
        cfg.max_tenant_body_bytes = q
            .bytes()
            .filter(|b| BODY_BYTES_RANGE.contains(b))
            .ok_or("spec.tenancy.maxTenantBodyBytes: must be between 1Ki and 16Mi")?;
    }
    cfg.check()
        .map_err(|e| format!("{}: {}", e.path, e.message))?;
    let runtime = runtime(spec)?;
    Ok(InForce {
        config: cfg,
        runtime: (runtime != RuntimeSettingsIr::default()).then_some(runtime),
    })
}

fn millis(v: Option<&String>, max: u64, path: &str) -> Result<Option<u64>, String> {
    v.map(|text| {
        crate::crd::parse_duration_ms(text)
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| format!("{path}: must be a duration of 1 to {max} ms"))
    })
    .transpose()
}

fn runtime(spec: &FastWafInstallationSpec) -> Result<RuntimeSettingsIr, String> {
    let mut out = RuntimeSettingsIr::default();
    if let Some(c) = &spec.client_address {
        if let Some(r) = &c.default {
            out.client_ip_default = Some(r.rule("spec.clientAddress.default")?);
        }
        let g = c.gateways.clone().unwrap_or_default();
        let kinds: BTreeMap<GatewayKind, (&str, Option<ClientIpRuleSpec>)> = BTreeMap::from([
            (GatewayKind::EnvoyGateway, ("envoyGateway", g.envoy_gateway)),
            (GatewayKind::Kgateway, ("kgateway", g.kgateway)),
            (GatewayKind::Istio, ("istio", g.istio)),
            (GatewayKind::Traefik, ("traefik", g.traefik)),
            (GatewayKind::ExternalAuth, ("externalAuth", g.external_auth)),
        ]);
        for (kind, (name, rule)) in kinds {
            if let Some(r) = rule {
                out.client_ip_gateways.insert(
                    kind,
                    r.rule(&format!("spec.clientAddress.gateways.{name}"))?,
                );
            }
        }
        for (i, g) in c.istio_gateways.iter().enumerate() {
            let path = format!("spec.clientAddress.istioGateways[{i}]");
            let rule = ClientIpGatewayIr {
                namespace: g.namespace.clone(),
                name: g.name.clone(),
                rule: g.rule.rule(&format!("{path}.rule"))?,
            };
            if out
                .client_ip_istio_gateways
                .iter()
                .any(|x| x.namespace == rule.namespace && x.name == rule.name)
            {
                return Err(format!("{path}: the Gateway is listed twice"));
            }
            out.client_ip_istio_gateways.push(rule);
        }
    }
    if let Some(e) = &spec.engine {
        out.queue_timeout_millis =
            millis(e.queue_timeout.as_ref(), 60_000, "spec.engine.queueTimeout")?;
        out.wall_ceiling_millis =
            millis(e.wall_ceiling.as_ref(), 600_000, "spec.engine.wallCeiling")?;
    }
    if let Some(a) = &spec.audit {
        out.audit_stdout = a.stdout;
        out.audit_payload_envelopes = a.payload_envelopes;
    }
    Ok(out)
}

/// `status.settings`: every setting the object can set, its value in force and its source.
/// `spec` is the spec in force (`None`: no object was ever accepted).
pub fn effective_settings(
    base: &ControllerConfig,
    in_force: &InForce,
    spec: Option<&FastWafInstallationSpec>,
) -> Vec<EffectiveSetting> {
    let mut out = Vec::new();
    let mut add = |name: &str, value: String, crd: bool| {
        out.push(EffectiveSetting {
            name: name.to_owned(),
            value: value.chars().take(4096).collect(),
            source: if crd {
                SettingSource::Crd
            } else {
                SettingSource::Helm
            },
        });
    };
    let none = FastWafInstallationSpec::default();
    let s = spec.unwrap_or(&none);
    let cfg = &in_force.config;
    let i = s.integrations.clone().unwrap_or_default();
    for (name, v, crd) in [
        (
            "integrations.envoyGateway",
            cfg.gateways.envoy_gateway,
            i.envoy_gateway.is_some(),
        ),
        (
            "integrations.kgateway",
            cfg.gateways.kgateway,
            i.kgateway.is_some(),
        ),
        ("integrations.istio", cfg.gateways.istio, i.istio.is_some()),
        (
            "integrations.traefik",
            cfg.gateways.traefik,
            i.traefik.is_some(),
        ),
    ] {
        let shown = match v {
            Switch::Auto => "Auto",
            Switch::On => "Enabled",
            Switch::Off => "Disabled",
        };
        add(name, shown.to_owned(), crd);
    }
    add(
        "traefik.routeAttachment",
        format!("{:?}", cfg.traefik.route_attachment),
        s.traefik
            .as_ref()
            .is_some_and(|t| t.route_attachment.is_some()),
    );
    add(
        "istio.rootNamespace",
        cfg.istio.root_namespace.clone(),
        s.istio.as_ref().is_some_and(|t| t.root_namespace.is_some()),
    );
    add(
        "unmapped.action",
        format!("{:?}", cfg.unmapped.action),
        s.unmapped.as_ref().is_some_and(|t| t.action.is_some()),
    );
    add(
        "tenancy.maxTenantBodyBytes",
        cfg.max_tenant_body_bytes.to_string(),
        s.tenancy
            .as_ref()
            .is_some_and(|t| t.max_tenant_body_bytes.is_some()),
    );
    let d = &base.data_plane_defaults;
    let r = in_force.runtime.clone().unwrap_or_default();
    for (name, crd, helm) in [
        (
            "engine.queueTimeout",
            r.queue_timeout_millis,
            d.queue_timeout_millis,
        ),
        (
            "engine.wallCeiling",
            r.wall_ceiling_millis,
            d.wall_ceiling_millis,
        ),
    ] {
        add(name, format!("{}ms", crd.unwrap_or(helm)), crd.is_some());
    }
    for (name, crd, helm) in [
        ("audit.stdout", r.audit_stdout, d.audit_stdout),
        (
            "audit.payloadEnvelopes",
            r.audit_payload_envelopes,
            d.audit_payload_envelopes,
        ),
    ] {
        add(name, crd.unwrap_or(helm).to_string(), crd.is_some());
    }
    add(
        "clientAddress.default",
        json_text(r.client_ip_default.as_ref().unwrap_or(&d.client_ip_default)),
        r.client_ip_default.is_some(),
    );
    for (kind, name) in [
        (GatewayKind::EnvoyGateway, "envoyGateway"),
        (GatewayKind::Kgateway, "kgateway"),
        (GatewayKind::Istio, "istio"),
        (GatewayKind::Traefik, "traefik"),
        (GatewayKind::ExternalAuth, "externalAuth"),
    ] {
        let crd = r.client_ip_gateways.get(&kind);
        if let Some(rule) = crd.or_else(|| d.client_ip_gateways.get(&kind)) {
            add(
                &format!("clientAddress.gateways.{name}"),
                json_text(rule),
                crd.is_some(),
            );
        }
    }
    if !r.client_ip_istio_gateways.is_empty() {
        add(
            "clientAddress.istioGateways",
            json_text(&r.client_ip_istio_gateways),
            true,
        );
    }
    out
}

/// JSON of a value; plain text for strings.
fn json_text<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(v) => v.to_string(),
        Err(_) => String::new(),
    }
}

/// `status.license` of an entitlement summary (`None` in Community).
pub fn license_status(s: &EntitlementSummary) -> Option<LicenseSummaryStatus> {
    (s.edition != "community").then(|| LicenseSummaryStatus {
        state: s.state.clone(),
        expires_at: (!s.expires_at.is_empty()).then(|| s.expires_at.clone()),
        features: s.features.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(yaml: &str) -> FastWafInstallationSpec {
        serde_saphyr::from_str(yaml).unwrap()
    }

    #[test]
    fn unset_fields_keep_the_helm_values() {
        let mut base = ControllerConfig::default();
        base.unmapped.action = UnmappedAction::FailClosed;
        let f = apply(&base, &FastWafInstallationSpec::default()).unwrap();
        assert_eq!(f, InForce::helm(&base));
        let f = apply(
            &base,
            &spec("integrations: {istio: Disabled}\ntenancy: {maxTenantBodyBytes: 1Mi}\nengine: {wallCeiling: 700ms}"),
        )
        .unwrap();
        assert_eq!(f.config.gateways.istio, Switch::Off);
        assert_eq!(f.config.gateways.traefik, Switch::Auto);
        assert_eq!(f.config.unmapped.action, UnmappedAction::FailClosed);
        assert_eq!(f.config.max_tenant_body_bytes, 1024 * 1024);
        let r = f.runtime.clone().unwrap();
        assert_eq!(r.wall_ceiling_millis, Some(700));
        assert_eq!(r.queue_timeout_millis, None);
        let s = effective_settings(
            &base,
            &f,
            Some(&spec(
                "integrations: {istio: Disabled}\ntenancy: {maxTenantBodyBytes: 1Mi}",
            )),
        );
        let get = |n: &str| s.iter().find(|x| x.name == n).unwrap();
        assert_eq!(get("integrations.istio").value, "Disabled");
        assert_eq!(get("integrations.istio").source, SettingSource::Crd);
        assert_eq!(get("unmapped.action").value, "FailClosed");
        assert_eq!(get("unmapped.action").source, SettingSource::Helm);
        assert_eq!(get("engine.wallCeiling").source, SettingSource::Crd);
        assert_eq!(get("engine.queueTimeout").value, "100ms");
    }

    #[test]
    fn client_address_rules_reach_the_data_plane_settings() {
        let f = apply(
            &ControllerConfig::default(),
            &spec("clientAddress: {gateways: {traefik: {trustedProxies: [198.51.100.0/24], header: XRealIP}}}"),
        )
        .unwrap();
        let r = f.runtime.unwrap();
        assert_eq!(r.client_ip_default, None);
        assert_eq!(
            r.client_ip_gateways[&GatewayKind::Traefik].header,
            ForwardHeaderIr::XRealIp
        );
    }

    #[test]
    fn istio_gateways_have_rules_of_their_own() {
        let yaml = "clientAddress: {istioGateways: [{namespace: infra, name: public, rule: {trustedHops: 1}}]}";
        let base = ControllerConfig::default();
        let f = apply(&base, &spec(yaml)).unwrap();
        let r = f.runtime.clone().unwrap();
        let g = &r.client_ip_istio_gateways[0];
        assert_eq!((g.namespace.as_str(), g.name.as_str()), ("infra", "public"));
        assert_eq!(g.rule.trusted_hops, 1);
        let s = effective_settings(&base, &f, Some(&spec(yaml)));
        let shown = s
            .iter()
            .find(|x| x.name == "clientAddress.istioGateways")
            .unwrap();
        assert!(shown.value.contains("\"public\""), "{}", shown.value);

        for (yaml, want) in [
            (
                "clientAddress: {istioGateways: [{namespace: a, name: b, rule: {trustedHops: 17}}]}",
                "spec.clientAddress.istioGateways[0].rule.trustedHops",
            ),
            (
                "clientAddress: {istioGateways: [{namespace: a, name: b, rule: {}}, {namespace: a, name: b, rule: {}}]}",
                "spec.clientAddress.istioGateways[1]",
            ),
        ] {
            let e = apply(&base, &spec(yaml)).unwrap_err();
            assert!(e.to_string().contains(want), "{e}");
        }
    }

    #[test]
    fn what_needs_rights_or_does_not_validate_is_refused() {
        let mut base = ControllerConfig::default();
        base.gateways.istio = Switch::Off;
        base.watch_namespaces = vec!["shop".into()];
        base.pod.namespace = "waf".into();
        for (yaml, field) in [
            ("integrations: {istio: Enabled}", "spec.integrations.istio"),
            (
                "traefik: {routeAttachment: Patch}",
                "spec.traefik.routeAttachment",
            ),
            ("istio: {rootNamespace: mesh}", "spec.istio.rootNamespace"),
            (
                "tenancy: {maxTenantBodyBytes: 1Gi}",
                "spec.tenancy.maxTenantBodyBytes",
            ),
            (
                "clientAddress: {default: {trustedProxies: [0.0.0.0/0]}}",
                "spec.clientAddress.default.trustedProxies[0]",
            ),
            ("engine: {queueTimeout: 0s}", "spec.engine.queueTimeout"),
        ] {
            let e = apply(&base, &spec(yaml)).unwrap_err();
            assert!(e.starts_with(field), "{yaml}: {e}");
        }
        base.traefik.allow_patch = true;
        assert!(apply(&base, &spec("traefik: {routeAttachment: Patch}")).is_ok());
    }
}
