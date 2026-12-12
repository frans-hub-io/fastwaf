//! Payloads of the installation-level snapshot objects (contract §5.1, §7.2): `SETTINGS`,
//! `BINDINGS` and `EXTENSION`. `POLICY`, `RULESET` and `API_MODEL` are [`crate::PolicyIr`],
//! [`crate::RuleSet`] and [`crate::ApiModel`].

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
            .chain(self.glue.iter().map(|g| &g.policy))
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
    /// Effective policy.
    pub policy: Digest,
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
