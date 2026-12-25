//! Payloads of the installation-level snapshot objects (contract §5.1, §7.2): `SETTINGS`,
//! `BINDINGS` and `EXTENSION`. `POLICY`, `RULESET` and `API_MODEL` are [`crate::PolicyIr`],
//! [`crate::RuleSet`] and [`crate::ApiModel`].

use std::collections::BTreeMap;

use fastwaf_core::{Digest, GatewayKind, RouteKind};
use serde::{Deserialize, Serialize};

/// What happens to a request that maps to no binding (ADR-07).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnmappedAction {
    /// Run the baseline policy.
    Baseline,
    /// 503.
    FailClosed,
    /// Allow.
    Allow,
}

/// `SETTINGS`: installation settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsIr {
    /// Deprecated and ignored by the data plane: the binding table's
    /// [`BindingTableIr::unmapped`] is authoritative for unmapped requests. Kept so existing
    /// `SETTINGS` payloads still decode; controllers should write the same value as the binding
    /// table until the field is removed.
    pub unmapped_action: UnmappedAction,
    /// Baseline policy (`POLICY` object).
    pub baseline_policy: Digest,
    /// Installation-wide sampled allows per mille.
    pub allow_sample_permille: u16,
    /// Test mode.
    pub test_mode: TestModeIr,
    /// Data-plane settings of the `FastWafInstallation`; each one replaces the value of the
    /// data plane's configuration file. Absent: the file applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeSettingsIr>,
}

/// Data-plane settings that apply with a snapshot, without a restart. A setting that is not
/// set keeps the value of the data plane's configuration file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSettingsIr {
    /// `clientIp` rule of gateway kinds without their own rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip_default: Option<ClientIpRuleIr>,
    /// `clientIp` rules per gateway kind.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_ip_gateways: BTreeMap<GatewayKind, ClientIpRuleIr>,
    /// `clientIp` rules of single Istio Gateways, before the rule of the kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ip_istio_gateways: Vec<ClientIpGatewayIr>,
    /// `evaluation.queueTimeoutMillis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_timeout_millis: Option<u64>,
    /// `evaluation.wallCeilingMillis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_ceiling_millis: Option<u64>,
    /// `audit.stdout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_stdout: Option<bool>,
    /// `audit.payloadEnvelopes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_payload_envelopes: Option<bool>,
}

/// The client-address rule of one Gateway.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientIpGatewayIr {
    /// Namespace of the Gateway.
    pub namespace: String,
    /// Name of the Gateway.
    pub name: String,
    /// The rule.
    pub rule: ClientIpRuleIr,
}

/// One client-address rule (`clientIp` in the data-plane configuration and in a
/// `FastWafInstallation`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ClientIpRuleIr {
    /// CIDRs (or single addresses) of the proxies in front of the gateway.
    pub trusted_proxies: Vec<String>,
    /// Hops trusted by position, counting the gateway's peer as the first (Envoy
    /// `xff_num_trusted_hops`).
    pub trusted_hops: u8,
    /// Header that carries the chain or the client address.
    pub header: ForwardHeaderIr,
    /// Header name with `header: custom` (lowercase), e.g. `cf-connecting-ip`.
    pub custom_header: String,
    /// The gateway listener receives PROXY protocol (labels the peer source only).
    pub proxy_protocol: bool,
}

/// `clientIp.header`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForwardHeaderIr {
    /// `X-Forwarded-For` (comma-separated chain).
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), the `for=` parameters.
    Forwarded,
    /// `X-Real-IP` (one address).
    XRealIp,
    /// `customHeader` (one address).
    Custom,
}

/// Largest `clientIp.trustedProxies` list.
pub const MAX_TRUSTED_PROXIES: usize = 64;
/// Largest `clientIp.trustedHops`.
pub const MAX_TRUSTED_HOPS: u8 = 16;

impl ClientIpRuleIr {
    /// Checks the rule; the error is `(field path below the rule, message)`.
    pub fn validate(&self) -> Result<(), (String, String)> {
        let bad = |field: &str, m: &str| Err((field.to_owned(), m.to_owned()));
        if self.trusted_proxies.len() > MAX_TRUSTED_PROXIES {
            return bad(
                "trustedProxies",
                &format!("at most {MAX_TRUSTED_PROXIES} entries"),
            );
        }
        for (i, c) in self.trusted_proxies.iter().enumerate() {
            let field = format!("trustedProxies[{i}]");
            match parse_cidr(c) {
                None => return bad(&field, "not a CIDR or an IP address"),
                Some(net) if net.prefix_len() == 0 => {
                    return bad(&field, "would trust every client");
                }
                Some(_) => {}
            }
        }
        if self.trusted_hops > MAX_TRUSTED_HOPS {
            return bad("trustedHops", &format!("must be 0 to {MAX_TRUSTED_HOPS}"));
        }
        let custom = self.custom_header.as_str();
        match self.header {
            ForwardHeaderIr::Custom => {
                let token = !custom.is_empty()
                    && custom.len() <= 64
                    && custom
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                if !token {
                    return bad(
                        "customHeader",
                        "with header: custom, a lowercase header name of letters, digits and '-'",
                    );
                }
                if matches!(
                    custom,
                    "x-forwarded-for"
                        | "forwarded"
                        | "host"
                        | "x-forwarded-host"
                        | "x-forwarded-uri"
                ) {
                    return bad("customHeader", "not a single-address header");
                }
            }
            _ if !custom.is_empty() => {
                return bad("customHeader", "only used with header: custom");
            }
            _ => {}
        }
        Ok(())
    }

    /// The parsed `trustedProxies` (validated).
    pub fn trusted_networks(&self) -> Vec<ipnet::IpNet> {
        self.trusted_proxies
            .iter()
            .filter_map(|c| parse_cidr(c))
            .collect()
    }
}

/// Parses a CIDR or a single address (as a host network).
pub fn parse_cidr(s: &str) -> Option<ipnet::IpNet> {
    let s = s.trim();
    s.parse::<ipnet::IpNet>()
        .ok()
        .or_else(|| s.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from))
        .map(|n| n.trunc())
}

/// Test mode (FW-R83).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestModeIr {
    /// Test mode on.
    pub enabled: bool,
    /// Log every request with the `X-CRS-Test` marker.
    pub ftw_markers: bool,
}

/// `BINDINGS`: the binding table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingTableIr {
    /// Route bindings (one per route, and per rule where the effective policy differs).
    pub routes: Vec<RouteBindingIr>,
    /// Glue bindings.
    pub glue: Vec<GlueBindingIr>,
    /// Unmapped action.
    pub unmapped: UnmappedBindingIr,
}

impl BindingTableIr {
    /// Every policy digest the table references, in table order (duplicates kept).
    pub fn policy_digests(&self) -> impl Iterator<Item = &Digest> {
        self.routes
            .iter()
            .map(|r| &r.policy)
            .chain(self.glue.iter().flat_map(GlueBindingIr::policy_digests))
            .chain(self.unmapped.policy.iter())
    }
}

/// A route binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteBindingIr {
    /// Route kind.
    pub kind: RouteKind,
    /// Route namespace.
    pub namespace: String,
    /// Route name.
    pub name: String,
    /// Rule index; `None` = whole route.
    pub rule: Option<u32>,
    /// Effective policy.
    pub policy: Digest,
}

/// A glue binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlueBindingIr {
    /// Glue object namespace.
    pub namespace: String,
    /// Glue object name.
    pub name: String,
    /// Gateway kind.
    pub gateway_kind: GatewayKind,
    /// Glue object kind (`TrafficPolicy`, `Middleware`, `EnvoyFilter`, ...).
    pub glue_kind: String,
    /// Where forward-auth takes the original request line from.
    pub forward_source: Option<ForwardSource>,
    /// Effective policy; `None` = the unmapped action. Only a Gateway's own binding
    /// ([`Self::gateway`]) goes without a policy.
    pub policy: Option<Digest>,
    /// The Gateway this binding belongs to, in the binding's namespace, when the glue object
    /// serves exactly one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// The kind of every route the glue object covers, when its targets say so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<RouteKind>,
    /// Istio: what the Envoy route names of this Gateway stand for. A route that is not listed
    /// runs [`Self::policy`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envoy_routes: Vec<EnvoyRouteIr>,
}

impl GlueBindingIr {
    /// A binding of one policy.
    pub fn new(
        namespace: impl Into<String>,
        name: impl Into<String>,
        gateway_kind: GatewayKind,
        glue_kind: impl Into<String>,
        policy: Digest,
    ) -> Self {
        GlueBindingIr {
            namespace: namespace.into(),
            name: name.into(),
            gateway_kind,
            glue_kind: glue_kind.into(),
            forward_source: None,
            policy: Some(policy),
            gateway: None,
            route_kind: None,
            envoy_routes: Vec::new(),
        }
    }

    /// Every policy digest the binding references (duplicates kept).
    pub fn policy_digests(&self) -> impl Iterator<Item = &Digest> {
        self.policy
            .iter()
            .chain(self.envoy_routes.iter().filter_map(|r| match &r.policy {
                RoutePolicyIr::Policy(d) => Some(d),
                RoutePolicyIr::Binding | RoutePolicyIr::NoPolicy => None,
            }))
    }
}

/// What one Envoy route name stands for on the listeners and hosts it was looked at for. Route
/// owners choose the names of their rules, so a name says something only together with the
/// listener and the host it is served on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvoyRouteIr {
    /// Envoy route name.
    pub name: String,
    /// Gateway listeners.
    pub listeners: Vec<String>,
    /// Route hostnames, lowercase; `*` for a route without hostnames.
    pub hosts: Vec<String>,
    /// The route rule; `None` when several routes share the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteRefIr>,
    /// What its requests run.
    pub policy: RoutePolicyIr,
}

/// A route, or one of its rules.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRefIr {
    /// Route kind.
    pub kind: RouteKind,
    /// Route namespace.
    pub namespace: String,
    /// Route name.
    pub name: String,
    /// Rule index; `None` = whole route.
    pub rule: Option<u32>,
}

/// The policy of an [`EnvoyRouteIr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RoutePolicyIr {
    /// The policy of the glue binding.
    Binding,
    /// No policy applies to the route at any level: its requests pass.
    NoPolicy,
    /// This policy.
    Policy(Digest),
}

/// Where the forward-auth handler reads the original request line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForwardSource {
    /// `X-Forwarded-*` headers (Traefik with `trustForwardHeader: false`).
    XForwardedHeaders,
    /// Path suffix after `/v1/check/<ns>/<name>` (`ExternalAuth`).
    PathSuffix,
}

/// Unmapped entry of the binding table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnmappedBindingIr {
    /// Action.
    pub action: UnmappedAction,
    /// Baseline policy when `action` is `baseline`.
    pub policy: Option<Digest>,
}

/// `EXTENSION`: Enterprise plugin config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionIr {
    /// Plugin id.
    pub plugin: String,
    /// Plugin config format version.
    pub version: u32,
    /// Config, validated by the controller.
    pub config: serde_json::Value,
}
