//! Licensing seam (contract §8.4, ADR-22, FW-L5).
//!
//! The controller is the only component that evaluates a license. Community ships
//! [`CommunityEntitlements`]: no feature is ever granted, so a policy that uses an Enterprise
//! field is reported `Accepted=False, reason LicenseRequired` and its Community settings apply
//! without the Enterprise ones. Another edition supplies its own implementation through the same
//! trait; when it reports [`EntitlementState::freeze`], Enterprise settings that are not granted
//! freeze (ADR-23, [`crate::freeze`]) instead of being dropped.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use fastwaf_core::Feature;

use crate::crd::{FastWafPolicySpec, PolicySettings};
use crate::plugin::PolicyExtension;

/// Edition the controller runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edition {
    /// Apache-2.0 code only, or Enterprise without a valid license.
    Community,
    /// Enterprise with a license.
    Enterprise,
}

impl Edition {
    /// Lowercase name (`community`, `enterprise`).
    pub fn as_str(self) -> &'static str {
        match self {
            Edition::Community => "community",
            Edition::Enterprise => "enterprise",
        }
    }
}

/// License state (§8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LicenseStatus {
    /// No license Secret.
    Absent,
    /// `not_before` in the future.
    NotYetValid,
    /// Valid.
    Valid,
    /// Valid, expiring within 30 days.
    Expiring {
        /// Days left.
        days: u32,
    },
    /// Expired, within the grace period.
    Grace {
        /// End of the grace period.
        until: DateTime<Utc>,
    },
    /// Expired after grace: Enterprise subsets are frozen (ADR-23).
    Frozen {
        /// Freeze start.
        since: DateTime<Utc>,
    },
    /// Malformed, wrong signature or wrong cluster.
    Invalid {
        /// Reason (never license content).
        reason: String,
    },
}

impl LicenseStatus {
    /// Metric label of `fastwaf_license_state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            LicenseStatus::Absent => "absent",
            LicenseStatus::NotYetValid => "not_yet_valid",
            LicenseStatus::Valid => "valid",
            LicenseStatus::Expiring { .. } => "expiring",
            LicenseStatus::Grace { .. } => "grace",
            LicenseStatus::Frozen { .. } => "frozen",
            LicenseStatus::Invalid { .. } => "invalid",
        }
    }
}

/// Result of evaluating the license.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntitlementState {
    /// Edition.
    pub edition: Edition,
    /// License status.
    pub status: LicenseStatus,
    /// Granted Enterprise features.
    pub granted: BTreeSet<Feature>,
    /// License id (loggable).
    pub license_id: Option<String>,
    /// Expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// ADR-23 freeze (contract §14): true once a valid license has been seen. Enterprise
    /// settings whose feature is not granted then keep their last accepted values (the stored
    /// Enterprise subset of each policy) instead of being dropped: unchanged values and removals
    /// apply, new or changed values are rejected with `LicenseRequired`. False means "no
    /// Enterprise at all": Enterprise settings that are not granted are dropped.
    pub freeze: bool,
}

impl EntitlementState {
    /// Community: nothing granted, no freeze.
    pub fn community() -> Self {
        EntitlementState {
            edition: Edition::Community,
            status: LicenseStatus::Absent,
            granted: BTreeSet::new(),
            license_id: None,
            expires_at: None,
            freeze: false,
        }
    }

    /// True when `feature` is granted.
    pub fn grants(&self, feature: Feature) -> bool {
        self.granted.contains(&feature)
    }
}

/// Evaluates the license (implemented by Community and Enterprise).
pub trait Entitlements: Send + Sync + 'static {
    /// `license` is the Secret content (None if absent); `cluster_uid` is the kube-system
    /// namespace UID.
    fn evaluate(
        &self,
        license: Option<&[u8]>,
        cluster_uid: &str,
        now: DateTime<Utc>,
    ) -> EntitlementState;

    /// Whether the controller has to read the license Secret for this implementation. An
    /// implementation that never evaluates a license returns false: the controller then neither
    /// reads nor watches the Secret and passes `None` to [`Entitlements::evaluate`].
    fn reads_license(&self) -> bool {
        true
    }

    /// True when this build accepts development license keys. The controller then logs a
    /// warning at start and sets `fastwaf_license_dev_keys` to 1.
    fn accepts_dev_keys(&self) -> bool {
        false
    }

    /// Non-secret details of the license for the entitlement summary the controller writes to
    /// ConfigMap `fastwaf-entitlements` ([`crate::summary`]), called with the same arguments
    /// as the [`Entitlements::evaluate`] it accompanies. Never signatures, keys or the license
    /// document itself. The default reports nothing (Community).
    fn license_details(
        &self,
        license: Option<&[u8]>,
        cluster_uid: &str,
        now: DateTime<Utc>,
    ) -> LicenseDetails {
        let _ = (license, cluster_uid, now);
        LicenseDetails::default()
    }
}

/// Non-secret license details for the entitlement summary ([`Entitlements::license_details`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LicenseDetails {
    /// Licensee name.
    pub licensee: Option<String>,
    /// Start of validity.
    pub not_before: Option<DateTime<Utc>>,
    /// Grace period after expiry, in days.
    pub grace_days: Option<u32>,
    /// Whether the license is bound to this cluster.
    pub cluster_binding: Option<ClusterBinding>,
    /// Production clusters counted against the license.
    pub production_clusters: Option<ProductionClusters>,
}

/// Cluster binding of a license.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterBinding {
    /// The license names this cluster.
    Matches,
    /// The license names other clusters only.
    Mismatch,
    /// The license names no cluster.
    Unbound,
}

impl ClusterBinding {
    /// Lowercase name (`matches`, `mismatch`, `unbound`).
    pub fn as_str(self) -> &'static str {
        match self {
            ClusterBinding::Matches => "matches",
            ClusterBinding::Mismatch => "mismatch",
            ClusterBinding::Unbound => "unbound",
        }
    }
}

/// Production clusters used and allowed by a license.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionClusters {
    /// Used.
    pub used: u32,
    /// Allowed.
    pub limit: u32,
}

/// ConfigMap (controller namespace) holding the persisted license state (§8.2 step 7).
pub const LICENSE_STATE_CONFIG_MAP: &str = "fastwaf-license-state";
/// Key of the state in [`LICENSE_STATE_CONFIG_MAP`].
pub const LICENSE_STATE_KEY: &str = "state.json";
/// Largest persisted license state the controller stores.
pub const MAX_LICENSE_STATE_BYTES: usize = 32 * 1024;

/// Persisted license state of an [`Entitlements`] implementation that evaluates real licenses
/// (contract §8.2 step 7, §14: time high-water mark, last valid license).
///
/// [`Entitlements::evaluate`] is synchronous and its signature is final, so the implementation
/// keeps the state in memory and the controller owns the storage:
///
/// 1. When it becomes leader, the controller reads ConfigMap [`LICENSE_STATE_CONFIG_MAP`] (key
///    [`LICENSE_STATE_KEY`]) in its namespace and calls [`LicenseStateStore::restore`] before
///    the first evaluation (`None` when there is no ConfigMap yet).
/// 2. After every evaluation it calls [`LicenseStateStore::persist`] and writes the bytes when
///    they differ from what is stored, with a `resourceVersion` precondition. On a conflict it
///    re-reads, calls `restore` with the stored bytes (the implementation merges) and retries.
///
/// The bytes are opaque to the controller and at most [`MAX_LICENSE_STATE_BYTES`]. Implementations
/// should keep them stable between meaningful changes (for example a time mark rounded to the
/// hour), because every change is a write. Registering a store
/// (`ControllerOptions::license_state`) also makes the controller watch the license Secret named
/// in `license.secretName` instead of polling it.
pub trait LicenseStateStore: Send + Sync + 'static {
    /// Merges the stored state into the in-memory state (`None`: nothing stored yet).
    fn restore(&self, stored: Option<&[u8]>);
    /// The state to store after an evaluation.
    fn persist(&self) -> Vec<u8>;
}

/// Community: always [`Edition::Community`], [`LicenseStatus::Absent`], nothing granted. Logs
/// once if a license Secret exists.
#[derive(Debug, Default)]
pub struct CommunityEntitlements {
    warned: AtomicBool,
}

impl CommunityEntitlements {
    /// A new instance.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Entitlements for CommunityEntitlements {
    fn evaluate(
        &self,
        license: Option<&[u8]>,
        _cluster_uid: &str,
        _now: DateTime<Utc>,
    ) -> EntitlementState {
        if license.is_some() && !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "a FastWAF license Secret exists but this is the Community image; use franshub/fastwaf-enterprise"
            );
        }
        EntitlementState::community()
    }

    fn reads_license(&self) -> bool {
        false
    }
}

/// One Enterprise field used by a policy.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EnterpriseField {
    /// Field path, e.g. `spec.defaults.openapi.sources[0].url`.
    pub path: String,
    /// The feature it needs.
    pub feature: Feature,
}

/// Every Enterprise field in a spec (§6.3 edition column).
pub fn enterprise_fields(spec: &FastWafPolicySpec) -> Vec<EnterpriseField> {
    enterprise_fields_with(spec, &[])
}

/// Every Enterprise field in a spec: the §6.3 fields plus the fields owned by the registered
/// policy extensions ([`PolicyExtension::fields`], JSON pointers into the settings).
pub fn enterprise_fields_with(
    spec: &FastWafPolicySpec,
    extensions: &[Arc<dyn PolicyExtension>],
) -> Vec<EnterpriseField> {
    let mut out = Vec::new();
    for (section, settings) in [("defaults", &spec.defaults), ("overrides", &spec.overrides)] {
        if let Some(s) = settings {
            let base = format!("spec.{section}");
            settings_fields(&base, s, &mut out);
            if extensions.is_empty() {
                continue;
            }
            let v = serde_json::to_value(s).unwrap_or_default();
            for ext in extensions {
                for ptr in ext.fields() {
                    if v.pointer(ptr).is_some_and(|x| !x.is_null()) {
                        let path = format!("{base}{}", pointer_path(ptr));
                        if !out.iter().any(|f| f.path == path) {
                            out.push(EnterpriseField {
                                path,
                                feature: ext.feature(),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// `.a.b` for the JSON pointer `/a/b` (status messages).
pub fn pointer_path(ptr: &str) -> String {
    ptr.split('/')
        .skip(1)
        .map(|seg| format!(".{}", seg.replace("~1", "/").replace("~0", "~")))
        .collect()
}

/// `protocols.ai.llm.tokenBudgets`.
pub(crate) fn token_budgets(s: &PolicySettings) -> &[crate::crd::TokenBudgetSpec] {
    s.protocols
        .as_ref()
        .and_then(|p| p.ai.as_ref()?.llm.as_ref()?.token_budgets.as_deref())
        .unwrap_or_default()
}

/// The blocks of the inspection plugins that `s` sets, as paths in the settings.
pub(crate) fn inspection_fields(s: &PolicySettings) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Some(ri) = &s.response_inspection {
        if ri.validation.is_some() {
            out.push("responseInspection.validation");
        } else if ri.dlp.is_none() {
            out.push("responseInspection");
        }
        if ri.dlp.is_some() {
            out.push("responseInspection.dlp");
        }
    }
    if let Some(p) = &s.protocols {
        for (path, set) in [
            ("protocols.graphql", p.graphql.is_some()),
            ("protocols.grpc", p.grpc.is_some()),
            ("protocols.webSocket", p.web_socket.is_some()),
            ("protocols.ai", p.ai.is_some()),
        ] {
            if set {
                out.push(path);
            }
        }
    }
    if s.ip_reputation.is_some() {
        out.push("ipReputation");
    }
    if s.geo.is_some() {
        out.push("geo");
    }
    if s.tls_fingerprint.is_some() {
        out.push("tlsFingerprint");
    }
    if s.login_protection.is_some() {
        out.push("loginProtection");
    }
    if s.webhooks.is_some() {
        out.push("webhooks");
    }
    if s.page_scripts.is_some() {
        out.push("pageScripts");
    }
    if s.api_discovery.is_some() {
        out.push("apiDiscovery");
    }
    if s.file_scan.is_some() {
        out.push("fileScan");
    }
    if s.caller_identity.is_some() {
        out.push("callerIdentity");
    }
    if s.access_control.is_some() {
        out.push("accessControl");
    }
    if s.csrf.is_some() {
        out.push("csrf");
    }
    if s.security_headers.is_some() {
        out.push("securityHeaders");
    }
    if s.bot_protection.is_some() {
        out.push("botProtection");
    }
    if s.ddos_protection.is_some() {
        out.push("ddosProtection");
    }
    out
}

fn settings_fields(base: &str, s: &PolicySettings, out: &mut Vec<EnterpriseField>) {
    let mut push = |path: String, feature: Feature| out.push(EnterpriseField { path, feature });
    if let Some(openapi) = &s.openapi {
        for (i, src) in openapi.sources.iter().flatten().enumerate() {
            let p = format!("{base}.openapi.sources[{i}]");
            for (field, set) in [
                ("url", src.url.is_some()),
                ("git", src.git.is_some()),
                ("oci", src.oci.is_some()),
                ("refreshInterval", src.refresh_interval.is_some()),
                ("signature", src.signature.is_some()),
            ] {
                if set {
                    push(format!("{p}.{field}"), Feature::OpenapiRemoteSources);
                }
            }
        }
    }
    for (i, rl) in s.rate_limits.iter().flatten().enumerate() {
        let p = format!("{base}.rateLimits[{i}]");
        if rl.distributed == Some(true) {
            push(format!("{p}.distributed"), Feature::RatelimitDistributed);
        }
    }
    for (i, b) in token_budgets(s).iter().enumerate() {
        if b.distributed == Some(true) {
            push(
                format!("{base}.protocols.ai.llm.tokenBudgets[{i}].distributed"),
                Feature::RatelimitDistributed,
            );
        }
    }
    if s.payload_capture.is_some() {
        push(
            format!("{base}.payloadCapture"),
            Feature::EventsPayloadCapture,
        );
    }
}

/// A copy of the spec without its Enterprise fields (the Community subset that still applies).
pub fn strip_enterprise(spec: &FastWafPolicySpec) -> FastWafPolicySpec {
    strip_enterprise_with(spec, &[])
}

/// [`strip_enterprise`] that also removes the fields owned by the registered policy extensions.
pub fn strip_enterprise_with(
    spec: &FastWafPolicySpec,
    extensions: &[Arc<dyn PolicyExtension>],
) -> FastWafPolicySpec {
    let mut out = strip_crd_enterprise(spec);
    if extensions.is_empty() {
        return out;
    }
    for s in [&mut out.defaults, &mut out.overrides]
        .into_iter()
        .flatten()
    {
        let Ok(mut v) = serde_json::to_value(&*s) else {
            continue;
        };
        let mut changed = false;
        for ext in extensions {
            for ptr in ext.fields() {
                changed |= remove_pointer(&mut v, ptr);
            }
        }
        if changed && let Ok(stripped) = serde_json::from_value::<PolicySettings>(v) {
            *s = stripped;
        }
    }
    out
}

/// Removes the value at a JSON pointer; true when something was removed.
pub fn remove_pointer(v: &mut serde_json::Value, ptr: &str) -> bool {
    let Some((parent, last)) = ptr.rsplit_once('/') else {
        return false;
    };
    let last = last.replace("~1", "/").replace("~0", "~");
    let target = if parent.is_empty() {
        Some(v)
    } else {
        v.pointer_mut(parent)
    };
    match target {
        Some(serde_json::Value::Object(m)) => m.remove(&last).is_some(),
        _ => false,
    }
}

fn strip_crd_enterprise(spec: &FastWafPolicySpec) -> FastWafPolicySpec {
    let mut out = spec.clone();
    for s in [&mut out.defaults, &mut out.overrides]
        .into_iter()
        .flatten()
    {
        if let Some(sources) = s.openapi.as_mut().and_then(|o| o.sources.as_mut()) {
            sources.retain(|src| src.url.is_none() && src.git.is_none() && src.oci.is_none());
            for src in sources.iter_mut() {
                src.refresh_interval = None;
                src.signature = None;
            }
        }
        if let Some(rls) = &mut s.rate_limits {
            for rl in rls.iter_mut() {
                rl.distributed = None;
            }
        }
        let llm = s
            .protocols
            .as_mut()
            .and_then(|p| p.ai.as_mut()?.llm.as_mut());
        for b in llm
            .and_then(|l| l.token_budgets.as_mut())
            .into_iter()
            .flatten()
        {
            b.distributed = None;
        }
        s.payload_capture = None;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{OpenApiSourceSpec, OpenApiSpec, RateLimitSpec};

    #[test]
    fn community_does_not_read_the_license_secret() {
        assert!(!CommunityEntitlements::new().reads_license());
    }

    #[test]
    fn community_grants_nothing() {
        let e = CommunityEntitlements::new();
        let s = e.evaluate(Some(b"{}"), "uid", crate::now());
        assert_eq!(s.edition, Edition::Community);
        assert_eq!(s.status, LicenseStatus::Absent);
        assert!(s.granted.is_empty());
        assert!(!s.grants(Feature::OpenapiRemoteSources));
    }

    #[test]
    fn detects_and_strips_enterprise_fields() {
        let spec = FastWafPolicySpec {
            defaults: Some(PolicySettings {
                openapi: Some(OpenApiSpec {
                    sources: Some(vec![
                        OpenApiSourceSpec {
                            name: "a".into(),
                            url: Some(crate::crd::UrlSourceSpec {
                                url: "https://example.com/a.json".into(),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                        OpenApiSourceSpec {
                            name: "b".into(),
                            inline: Some("{}".into()),
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                }),
                rate_limits: Some(vec![RateLimitSpec {
                    name: "r".into(),
                    key: crate::crd::RateLimitKeySpec::ClientIp,
                    requests: 1,
                    distributed: Some(true),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let fields = enterprise_fields(&spec);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].path, "spec.defaults.openapi.sources[0].url");
        assert_eq!(fields[1].feature, Feature::RatelimitDistributed);
        let stripped = strip_enterprise(&spec);
        assert!(enterprise_fields(&stripped).is_empty());
        let d = stripped.defaults.unwrap();
        assert_eq!(d.openapi.unwrap().sources.unwrap().len(), 1);
        assert_eq!(d.rate_limits.unwrap().len(), 1);
    }
}
