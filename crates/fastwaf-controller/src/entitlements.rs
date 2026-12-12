//! Licensing seam (contract §8.4, ADR-22, FW-L5).
//!
//! The controller is the only component that evaluates a license. Community ships
//! [`CommunityEntitlements`]: no feature is ever granted, so a policy that uses an Enterprise
//! field is reported `Accepted=False, reason LicenseRequired` and its Community settings apply
//! without the Enterprise ones. The Enterprise implementation lives in the private repository.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use fastwaf_core::Feature;

use crate::crd::{FastWafPolicySpec, PolicySettings};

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
}

impl EntitlementState {
    /// Community: nothing granted.
    pub fn community() -> Self {
        EntitlementState {
            edition: Edition::Community,
            status: LicenseStatus::Absent,
            granted: BTreeSet::new(),
            license_id: None,
            expires_at: None,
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
    let mut out = Vec::new();
    for (section, settings) in [("defaults", &spec.defaults), ("overrides", &spec.overrides)] {
        if let Some(s) = settings {
            settings_fields(&format!("spec.{section}"), s, &mut out);
        }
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
        if openapi.violation_actions.is_some() {
            push(
                format!("{base}.openapi.violationActions"),
                Feature::OpenapiViolationActions,
            );
        }
    }
    for (i, rl) in s.rate_limits.iter().flatten().enumerate() {
        let p = format!("{base}.rateLimits[{i}]");
        if matches!(rl.key.as_str(), "jwtClaim" | "apiKey") || rl.identity.is_some() {
            push(format!("{p}.key"), Feature::RatelimitIdentityKeys);
        }
        if rl.distributed == Some(true) {
            push(format!("{p}.distributed"), Feature::RatelimitDistributed);
        }
    }
    if let Some(ri) = &s.response_inspection {
        let dlp = ri.get("dlp").is_some();
        let validation = ri.get("validation").is_some() || !dlp;
        if validation {
            push(
                format!("{base}.responseInspection"),
                Feature::ResponseValidation,
            );
        }
        if dlp {
            push(
                format!("{base}.responseInspection.dlp"),
                Feature::ResponseDlp,
            );
        }
    }
}

/// A copy of the spec without its Enterprise fields (the Community subset that still applies).
pub fn strip_enterprise(spec: &FastWafPolicySpec) -> FastWafPolicySpec {
    let mut out = spec.clone();
    for s in [&mut out.defaults, &mut out.overrides]
        .into_iter()
        .flatten()
    {
        if let Some(openapi) = &mut s.openapi {
            openapi.violation_actions = None;
            if let Some(sources) = &mut openapi.sources {
                sources.retain(|src| src.url.is_none() && src.git.is_none() && src.oci.is_none());
                for src in sources.iter_mut() {
                    src.refresh_interval = None;
                    src.signature = None;
                }
            }
        }
        if let Some(rls) = &mut s.rate_limits {
            rls.retain(|rl| !matches!(rl.key.as_str(), "jwtClaim" | "apiKey"));
            for rl in rls.iter_mut() {
                rl.distributed = None;
                rl.identity = None;
            }
        }
        s.response_inspection = None;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{OpenApiSourceSpec, OpenApiSpec, RateLimitSpec};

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
                            url: Some(serde_json::json!({"url": "https://example.com/a.json"})),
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
                    key: "clientIP".into(),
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
