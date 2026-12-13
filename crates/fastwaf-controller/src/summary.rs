//! The entitlement summary (contract §15.10, console design §7.5): a non-secret ConfigMap the
//! leader writes in its namespace so that readers outside the controller (the Enterprise
//! console) never need the license Secret.
//!
//! ConfigMap [`ENTITLEMENTS_CONFIG_MAP`], key [`SUMMARY_KEY`], a JSON object
//! ([`EntitlementSummary`]):
//!
//! | Key | Type | Meaning |
//! |---|---|---|
//! | `edition` | string | `community` or `enterprise` (the edition the controller enforces now) |
//! | `state` | string | `Absent`, `NotYetValid`, `Valid`, `Expiring`, `Grace`, `Frozen`, `Invalid` |
//! | `licenseId` | string | license id, `""` without a license |
//! | `licensee` | string | licensee name, `""` when unknown |
//! | `notBefore` | string | RFC 3339, `""` when unknown |
//! | `expiresAt` | string | RFC 3339, `""` without a license |
//! | `graceDays` | number | grace period after expiry, `0` when unknown |
//! | `graceEndsAt` | string, optional | RFC 3339; end of the grace period (`Grace`, `Frozen`) |
//! | `features` | string array | granted feature ids (`console`, `export.siem`, ...), sorted |
//! | `freeze` | bool | Enterprise configuration is frozen now (ADR-23): last accepted values apply, new or changed ones are rejected |
//! | `frozenSince` | string, optional | RFC 3339 (`Frozen`) |
//! | `clusterBinding` | string | `matches`, `mismatch`, `unbound`; `""` when unknown |
//! | `productionClusters` | object, optional | `{used, limit}` |
//! | `controllerVersion` | string | version of the controller crate that wrote it |
//! | `mergeCodeVersion` | string | [`crate::merge::MERGE_CODE_VERSION`] |
//! | `updatedAt` | string | RFC 3339, when the content last changed |
//!
//! Readers must ignore unknown keys; keys are only ever added. The summary carries no
//! signature, key, license document or other secret. Community writes `edition: community`,
//! `state: Absent`.
//!
//! The leader writes the ConfigMap only when the content (everything but `updatedAt`) changes,
//! with `update` on that name only (RBAC `resourceNames`, [`crate::rbac`]).

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::entitlements::{EntitlementState, LicenseDetails, LicenseStatus, ProductionClusters};

/// Name of the summary ConfigMap in the controller namespace.
pub const ENTITLEMENTS_CONFIG_MAP: &str = "fastwaf-entitlements";
/// Key of the summary in [`ENTITLEMENTS_CONFIG_MAP`].
pub const SUMMARY_KEY: &str = "summary.json";
/// Version of the controller crate.
pub const CONTROLLER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The non-secret entitlement summary (see the module docs for the format).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementSummary {
    /// `community` or `enterprise`.
    #[serde(default)]
    pub edition: String,
    /// `Absent`, `NotYetValid`, `Valid`, `Expiring`, `Grace`, `Frozen`, `Invalid`.
    #[serde(default)]
    pub state: String,
    /// License id.
    #[serde(default)]
    pub license_id: String,
    /// Licensee name.
    #[serde(default)]
    pub licensee: String,
    /// RFC 3339.
    #[serde(default)]
    pub not_before: String,
    /// RFC 3339.
    #[serde(default)]
    pub expires_at: String,
    /// Grace days.
    #[serde(default)]
    pub grace_days: u32,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_ends_at: Option<String>,
    /// Granted feature ids, sorted.
    #[serde(default)]
    pub features: Vec<String>,
    /// Enterprise configuration is frozen now.
    #[serde(default)]
    pub freeze: bool,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_since: Option<String>,
    /// `matches`, `mismatch`, `unbound`, or `""` when unknown.
    #[serde(default)]
    pub cluster_binding: String,
    /// Production clusters used and allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub production_clusters: Option<ProductionClusters>,
    /// The controller's version.
    #[serde(default)]
    pub controller_version: String,
    /// The merge-code version the controller runs.
    #[serde(default)]
    pub merge_code_version: String,
    /// RFC 3339, when the content last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The `state` value of a license status.
pub fn state_name(s: &LicenseStatus) -> &'static str {
    match s {
        LicenseStatus::Absent => "Absent",
        LicenseStatus::NotYetValid => "NotYetValid",
        LicenseStatus::Valid => "Valid",
        LicenseStatus::Expiring { .. } => "Expiring",
        LicenseStatus::Grace { .. } => "Grace",
        LicenseStatus::Frozen { .. } => "Frozen",
        LicenseStatus::Invalid { .. } => "Invalid",
    }
}

impl EntitlementSummary {
    /// The summary of an evaluation (without `updatedAt`).
    pub fn from_state(state: &EntitlementState, details: &LicenseDetails) -> Self {
        let in_term = matches!(
            state.status,
            LicenseStatus::Valid | LicenseStatus::Expiring { .. } | LicenseStatus::Grace { .. }
        );
        let (grace_ends_at, frozen_since) = match &state.status {
            LicenseStatus::Grace { until } => (Some(rfc3339(*until)), None),
            LicenseStatus::Frozen { since } => (Some(rfc3339(*since)), Some(rfc3339(*since))),
            _ => (None, None),
        };
        let mut features: Vec<String> = state
            .granted
            .iter()
            .filter_map(|f| serde_json::to_value(f).ok()?.as_str().map(str::to_owned))
            .collect();
        features.sort();
        EntitlementSummary {
            edition: state.edition.as_str().to_owned(),
            state: state_name(&state.status).to_owned(),
            license_id: state.license_id.clone().unwrap_or_default(),
            licensee: details.licensee.clone().unwrap_or_default(),
            not_before: details.not_before.map(rfc3339).unwrap_or_default(),
            expires_at: state.expires_at.map(rfc3339).unwrap_or_default(),
            grace_days: details.grace_days.unwrap_or(0),
            grace_ends_at,
            features,
            freeze: state.freeze && !in_term,
            frozen_since,
            cluster_binding: details
                .cluster_binding
                .map(|b| b.as_str().to_owned())
                .unwrap_or_default(),
            production_clusters: details.production_clusters,
            controller_version: CONTROLLER_VERSION.to_owned(),
            merge_code_version: crate::merge::MERGE_CODE_VERSION.to_owned(),
            updated_at: None,
        }
    }

    /// Whether the summary lists a granted feature id (`console`, `export.siem`, ...).
    pub fn grants(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// True when both carry the same content (`updatedAt` ignored).
    pub fn same_content(&self, other: &EntitlementSummary) -> bool {
        let strip = |s: &EntitlementSummary| EntitlementSummary {
            updated_at: None,
            ..s.clone()
        };
        strip(self) == strip(other)
    }

    /// The summary with `updatedAt` set.
    pub fn stamped(&self, now: DateTime<Utc>) -> Self {
        EntitlementSummary {
            updated_at: Some(rfc3339(now)),
            ..self.clone()
        }
    }

    /// The JSON written under [`SUMMARY_KEY`].
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Parses the ConfigMap data (`None` when the key is missing or not a summary).
    pub fn from_data(data: Option<&BTreeMap<String, String>>) -> Option<Self> {
        serde_json::from_str(data?.get(SUMMARY_KEY)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use fastwaf_core::Feature;
    use serde_json::json;

    use super::*;
    use crate::entitlements::{ClusterBinding, Edition};

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn enterprise(status: LicenseStatus, granted: &[Feature], freeze: bool) -> EntitlementState {
        EntitlementState {
            edition: Edition::Enterprise,
            status,
            granted: granted.iter().copied().collect::<BTreeSet<_>>(),
            license_id: Some("lic-1".into()),
            expires_at: Some(t("2027-01-01T00:00:00Z")),
            freeze,
        }
    }

    #[test]
    fn community_summary() {
        let s = EntitlementSummary::from_state(
            &EntitlementState::community(),
            &LicenseDetails::default(),
        );
        let v: serde_json::Value = serde_json::from_str(&s.to_json()).unwrap();
        assert_eq!(
            v,
            json!({
                "edition": "community", "state": "Absent", "licenseId": "", "licensee": "",
                "notBefore": "", "expiresAt": "", "graceDays": 0, "features": [],
                "freeze": false, "clusterBinding": "",
                "controllerVersion": CONTROLLER_VERSION,
                "mergeCodeVersion": crate::merge::MERGE_CODE_VERSION,
            })
        );
    }

    #[test]
    fn valid_license_with_details() {
        let details = LicenseDetails {
            licensee: Some("Example Ltd".into()),
            not_before: Some(t("2026-01-01T00:00:00Z")),
            grace_days: Some(30),
            cluster_binding: Some(ClusterBinding::Matches),
            production_clusters: Some(ProductionClusters { used: 1, limit: 3 }),
        };
        let s = EntitlementSummary::from_state(
            &enterprise(
                LicenseStatus::Valid,
                &[Feature::ExportSiem, Feature::Console],
                true,
            ),
            &details,
        );
        assert_eq!(s.edition, "enterprise");
        assert_eq!(s.state, "Valid");
        assert_eq!(s.features, ["console", "export.siem"]);
        assert!(s.grants("console") && !s.grants("response.dlp"));
        assert!(!s.freeze, "a valid license is not frozen");
        assert_eq!(s.expires_at, "2027-01-01T00:00:00Z");
        assert_eq!(s.not_before, "2026-01-01T00:00:00Z");
        assert_eq!(s.licensee, "Example Ltd");
        assert_eq!(s.grace_days, 30);
        assert_eq!(s.cluster_binding, "matches");
        let v: serde_json::Value = serde_json::from_str(&s.to_json()).unwrap();
        assert_eq!(v["productionClusters"], json!({"used": 1, "limit": 3}));
        assert!(v.get("graceEndsAt").is_none() && v.get("updatedAt").is_none());
    }

    #[test]
    fn grace_expiring_frozen_and_invalid() {
        let d = LicenseDetails::default();
        let s = EntitlementSummary::from_state(
            &enterprise(
                LicenseStatus::Expiring { days: 5 },
                &[Feature::Console],
                true,
            ),
            &d,
        );
        assert_eq!((s.state.as_str(), s.freeze), ("Expiring", false));
        let s = EntitlementSummary::from_state(
            &enterprise(
                LicenseStatus::Grace {
                    until: t("2027-01-31T00:00:00Z"),
                },
                &[Feature::Console],
                true,
            ),
            &d,
        );
        assert_eq!(s.state, "Grace");
        assert_eq!(s.grace_ends_at.as_deref(), Some("2027-01-31T00:00:00Z"));
        assert!(!s.freeze && s.frozen_since.is_none());
        let s = EntitlementSummary::from_state(
            &enterprise(
                LicenseStatus::Frozen {
                    since: t("2027-01-31T00:00:00Z"),
                },
                &[],
                true,
            ),
            &d,
        );
        assert_eq!(s.state, "Frozen");
        assert!(s.freeze);
        assert_eq!(s.frozen_since.as_deref(), Some("2027-01-31T00:00:00Z"));
        assert!(s.features.is_empty());
        let s = EntitlementSummary::from_state(
            &enterprise(
                LicenseStatus::Invalid {
                    reason: "signature".into(),
                },
                &[],
                true,
            ),
            &d,
        );
        assert_eq!((s.state.as_str(), s.freeze), ("Invalid", true));
        assert!(!s.to_json().contains("signature"), "no reason text");
        let mut never = enterprise(LicenseStatus::Absent, &[], false);
        never.edition = Edition::Community;
        let s = EntitlementSummary::from_state(&never, &d);
        assert_eq!((s.edition.as_str(), s.freeze), ("community", false));
    }

    #[test]
    fn same_content_ignores_updated_at_and_round_trips() {
        let a = EntitlementSummary::from_state(
            &enterprise(LicenseStatus::Valid, &[Feature::Console], true),
            &LicenseDetails::default(),
        );
        let b = a.stamped(t("2026-12-13T10:00:00Z"));
        assert!(a.same_content(&b));
        assert_eq!(b.updated_at.as_deref(), Some("2026-12-13T10:00:00Z"));
        let mut data = BTreeMap::new();
        data.insert(SUMMARY_KEY.to_owned(), b.to_json());
        assert_eq!(EntitlementSummary::from_data(Some(&data)), Some(b.clone()));
        let mut c = b.clone();
        c.features.push("export.siem".into());
        assert!(!c.same_content(&b));
        data.insert(SUMMARY_KEY.to_owned(), "{not json".into());
        assert_eq!(EntitlementSummary::from_data(Some(&data)), None);
        let unknown = r#"{"edition":"enterprise","state":"Valid","later":1}"#;
        data.insert(SUMMARY_KEY.to_owned(), unknown.into());
        assert_eq!(
            EntitlementSummary::from_data(Some(&data)).unwrap().state,
            "Valid",
            "unknown keys are ignored"
        );
    }
}
