//! ADR-23 freeze of a policy's Enterprise subset (contract §8.3, §14).
//!
//! The Enterprise subset of a policy is the set of its Enterprise settings: the §6.3 Enterprise
//! fields and the fields owned by registered [`PolicyExtension`]s. It is cut into entries that
//! can be compared and re-applied one by one:
//!
//! | Entry | Key (status messages) |
//! |---|---|
//! | an `openapi.sources[]` item with any Enterprise field (`url`, `git`, `oci`, `refreshInterval`, `signature`) | `spec.defaults.openapi.sources[<name>]` |
//! | a `rateLimits[]` item with `distributed: true` | `spec.defaults.rateLimits[<name>]` |
//! | a `protocols.ai.llm.tokenBudgets[]` item with `distributed: true` | `spec.defaults.protocols.ai.llm.tokenBudgets[<name>]` |
//! | `payloadCapture` | `spec.defaults.payloadCapture` |
//! | a field owned by a policy extension (outside the fields above) | `spec.defaults.<pointer as dotted path>` |
//!
//! [`decide`] computes what applies for one policy generation from the entitlement state and
//! the stored subset (ConfigMap `fastwaf-ee-accepted-<policy uid>`):
//!
//! | Situation | Applies | `Accepted` |
//! |---|---|---|
//! | no freeze (Community, or never licensed) | Community fields and granted Enterprise entries; other entries dropped | `False, LicenseRequired` naming the dropped entries |
//! | feature granted | the current entry | `True` |
//! | frozen, not granted, entry unchanged | the current entry | `True` |
//! | frozen, not granted, entries only removed (strict subset of the stored subset) | the remaining current entries | `True` |
//! | frozen, not granted, an entry new or changed | the stored entries (not granted) plus granted current entries | `False, LicenseRequired` naming the new or changed entries |
//! | frozen, nothing stored, an entry new | Community fields and granted entries only | `False, LicenseRequired` |
//!
//! Community fields of the current generation always apply. On a name collision between a
//! stored list item and a Community item of the current generation (the user turned an
//! Enterprise source or rate limit into a Community one), the Community item wins. What applies
//! is stored again after every reconcile in which the generation resolves.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fastwaf_core::{Digest, Feature};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crd::FastWafPolicySpec;
use crate::entitlements::{
    EnterpriseField, EntitlementState, LicenseStatus, enterprise_fields_with, pointer_path,
    strip_enterprise_with, token_budgets,
};
use crate::plugin::PolicyExtension;

/// Largest stored subset (the ConfigMap limit of §8.3).
pub const MAX_SUBSET_BYTES: usize = 64 * 1024;
/// Format of the stored subset.
pub const SUBSET_FORMAT: u32 = 1;
/// Prefix of the ConfigMap that stores a policy's accepted subset (`<prefix><policy uid>`).
pub const ACCEPTED_CONFIG_MAP_PREFIX: &str = "fastwaf-ee-accepted-";
/// Key of the subset in that ConfigMap.
pub const SUBSET_KEY: &str = "subset.json";
/// Key of the recovery index (API model digests by source list) in that ConfigMap.
pub const RECOVERY_KEY: &str = "recovery.json";

/// Section of the spec an entry belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Section {
    /// `spec.defaults`.
    Defaults,
    /// `spec.overrides`.
    Overrides,
}

impl Section {
    /// `defaults` or `overrides`.
    pub fn as_str(self) -> &'static str {
        match self {
            Section::Defaults => "defaults",
            Section::Overrides => "overrides",
        }
    }
}

/// One Enterprise setting of a policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubsetEntry {
    /// Section.
    pub section: Section,
    /// JSON pointer in the section's settings: the field, or the list of a list item.
    pub pointer: String,
    /// `name` of the list item (`None` for a field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Position of the list item when it was read (ordering only, never compared).
    #[serde(default)]
    pub index: usize,
    /// Features the entry needs.
    pub features: BTreeSet<Feature>,
    /// The value (the whole item for list items).
    pub value: Value,
}

impl SubsetEntry {
    /// Key used in status messages and for comparison.
    pub fn key(&self) -> String {
        let path = pointer_path(&self.pointer);
        match &self.item {
            Some(name) => format!("spec.{}{path}[{name}]", self.section.as_str()),
            None => format!("spec.{}{path}", self.section.as_str()),
        }
    }

    fn same_value(&self, other: &SubsetEntry) -> bool {
        self.section == other.section
            && self.pointer == other.pointer
            && self.item == other.item
            && self.value == other.value
    }

    fn granted(&self, ent: &EntitlementState) -> bool {
        self.features.iter().all(|f| ent.grants(*f))
    }

    fn first_missing(&self, ent: &EntitlementState) -> Option<Feature> {
        self.features.iter().copied().find(|f| !ent.grants(*f))
    }
}

/// The Enterprise subset of a policy, by entry key.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EnterpriseSubset {
    /// Entries by [`SubsetEntry::key`].
    pub entries: BTreeMap<String, SubsetEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredForm {
    format: u32,
    entries: Vec<SubsetEntry>,
}

const TOKEN_BUDGETS: &str = "/protocols/ai/llm/tokenBudgets";
const CRD_POINTERS: [&str; 4] = [
    "/openapi/sources",
    "/rateLimits",
    TOKEN_BUDGETS,
    "/payloadCapture",
];

fn covered_by_crd(ptr: &str) -> bool {
    CRD_POINTERS
        .iter()
        .any(|p| ptr == *p || ptr.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
}

impl EnterpriseSubset {
    /// The subset of a spec.
    pub fn of(spec: &FastWafPolicySpec, extensions: &[Arc<dyn PolicyExtension>]) -> Self {
        let mut out = EnterpriseSubset::default();
        for (section, settings) in [
            (Section::Defaults, &spec.defaults),
            (Section::Overrides, &spec.overrides),
        ] {
            let Some(s) = settings else {
                continue;
            };
            let v = serde_json::to_value(s).unwrap_or_default();
            if let Some(openapi) = &s.openapi {
                for (i, src) in openapi.sources.iter().flatten().enumerate() {
                    let enterprise = src.url.is_some()
                        || src.git.is_some()
                        || src.oci.is_some()
                        || src.refresh_interval.is_some()
                        || src.signature.is_some();
                    if enterprise {
                        out.push(SubsetEntry {
                            section,
                            pointer: "/openapi/sources".into(),
                            item: Some(src.name.clone()),
                            index: i,
                            features: BTreeSet::from([Feature::OpenapiRemoteSources]),
                            value: serde_json::to_value(src).unwrap_or_default(),
                        });
                    }
                }
            }
            for (i, rl) in s.rate_limits.iter().flatten().enumerate() {
                if rl.distributed == Some(true) {
                    out.push(SubsetEntry {
                        section,
                        pointer: "/rateLimits".into(),
                        item: Some(rl.name.clone()),
                        index: i,
                        features: BTreeSet::from([Feature::RatelimitDistributed]),
                        value: serde_json::to_value(rl).unwrap_or_default(),
                    });
                }
            }
            for (i, b) in token_budgets(s).iter().enumerate() {
                if b.distributed == Some(true) {
                    out.push(SubsetEntry {
                        section,
                        pointer: TOKEN_BUDGETS.into(),
                        item: Some(b.name.clone()),
                        index: i,
                        features: BTreeSet::from([Feature::RatelimitDistributed]),
                        value: serde_json::to_value(b).unwrap_or_default(),
                    });
                }
            }
            if let Some(pc) = &s.payload_capture {
                out.push(SubsetEntry {
                    section,
                    pointer: "/payloadCapture".into(),
                    item: None,
                    index: 0,
                    features: BTreeSet::from([Feature::EventsPayloadCapture]),
                    value: serde_json::to_value(pc).unwrap_or_default(),
                });
            }
            for ext in extensions {
                for ptr in ext.fields() {
                    if covered_by_crd(ptr) {
                        if let Some(e) = out
                            .entries
                            .values_mut()
                            .find(|e| e.section == section && ptr.starts_with(e.pointer.as_str()))
                        {
                            e.features.insert(ext.feature());
                        }
                        continue;
                    }
                    let Some(value) = v.pointer(ptr).filter(|x| !x.is_null()) else {
                        continue;
                    };
                    let entry = SubsetEntry {
                        section,
                        pointer: (*ptr).to_owned(),
                        item: None,
                        index: 0,
                        features: BTreeSet::from([ext.feature()]),
                        value: value.clone(),
                    };
                    match out.entries.get_mut(&entry.key()) {
                        Some(e) => {
                            e.features.insert(ext.feature());
                        }
                        None => out.push(entry),
                    }
                }
            }
        }
        out
    }

    fn push(&mut self, e: SubsetEntry) {
        self.entries.insert(e.key(), e);
    }

    /// True when there is no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The stored form (canonical JSON).
    pub fn to_stored(&self) -> Vec<u8> {
        let form = StoredForm {
            format: SUBSET_FORMAT,
            entries: self.entries.values().cloned().collect(),
        };
        serde_json::to_value(&form)
            .ok()
            .and_then(|v| fastwaf_ir::canonical::value_to_canonical_vec(&v).ok())
            .unwrap_or_default()
    }

    /// Reads the stored form; `None` when it is too large, malformed or of another format.
    pub fn from_stored(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SUBSET_BYTES {
            return None;
        }
        let mut form: Value = serde_json::from_slice(bytes).ok()?;
        // Another version may have stored features this one does not have (they need no license
        // any more): the rest of the entry still counts.
        if let Some(entries) = form.get_mut("entries").and_then(Value::as_array_mut) {
            entries.retain_mut(|e| {
                let Some(features) = e.get_mut("features").and_then(Value::as_array_mut) else {
                    return true;
                };
                features.retain(|f| Feature::deserialize(f).is_ok());
                !features.is_empty()
            });
        }
        let form: StoredForm = serde_json::from_value(form).ok()?;
        if form.format != SUBSET_FORMAT {
            return None;
        }
        let mut out = EnterpriseSubset::default();
        for e in form.entries {
            out.push(e);
        }
        Some(out)
    }

    /// Digest of the subset (entries without their positions).
    pub fn digest(&self) -> Digest {
        let mut v: Vec<Value> = Vec::new();
        for e in self.entries.values() {
            let mut e = e.clone();
            e.index = 0;
            v.push(serde_json::to_value(&e).unwrap_or_default());
        }
        let bytes =
            fastwaf_ir::canonical::value_to_canonical_vec(&Value::Array(v)).unwrap_or_default();
        Digest::sha256(&bytes)
    }
}

/// What applies for one policy generation.
#[derive(Clone, Debug)]
pub struct Decision {
    /// The spec to resolve: Community fields of the current generation plus the Enterprise
    /// entries that apply.
    pub spec: FastWafPolicySpec,
    /// Entries named by `Accepted=False, LicenseRequired` (empty: accepted).
    pub license_required: Vec<EnterpriseField>,
    /// True when the freeze applies to this policy: non-granted Enterprise entries apply
    /// because they were accepted before, or new ones were rejected while frozen.
    pub frozen: bool,
    /// Rejected while frozen and a stored subset keeps applying.
    pub kept_stored: bool,
    /// The subset to store when the generation resolves (`None`: do not store anything;
    /// empty: delete the stored subset).
    pub store: Option<EnterpriseSubset>,
    /// True when the policy uses Enterprise settings (current or applied).
    pub uses_enterprise: bool,
    /// The `fastwaf.franshub.io/Licensed` condition: `(status, reason, message)`.
    pub licensed: Option<(bool, &'static str, String)>,
}

fn status_reason(status: &LicenseStatus) -> &'static str {
    match status {
        LicenseStatus::Frozen { .. } => "LicenseExpired",
        LicenseStatus::Invalid { .. } => "LicenseInvalid",
        LicenseStatus::NotYetValid => "LicenseNotYetValid",
        _ => "LicenseRequired",
    }
}

fn license_words(status: &LicenseStatus) -> String {
    match status {
        LicenseStatus::Frozen { since } => format!(
            "the license expired (frozen since {})",
            since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
        LicenseStatus::Invalid { reason } => format!("the license is invalid ({reason})"),
        LicenseStatus::NotYetValid => "the license is not valid yet".to_owned(),
        LicenseStatus::Absent => "there is no license".to_owned(),
        _ => "the license does not grant these features".to_owned(),
    }
}

/// Decides what applies for one policy generation (see the module table).
pub fn decide(
    spec: &FastWafPolicySpec,
    extensions: &[Arc<dyn PolicyExtension>],
    ent: &EntitlementState,
    stored: Option<&EnterpriseSubset>,
) -> Decision {
    let current = EnterpriseSubset::of(spec, extensions);
    let persist = ent.freeze || !ent.granted.is_empty();
    let (granted, not_granted): (Vec<&SubsetEntry>, Vec<&SubsetEntry>) =
        current.entries.values().partition(|e| e.granted(ent));
    let field = |e: &SubsetEntry| EnterpriseField {
        path: e.key(),
        feature: e
            .first_missing(ent)
            .or_else(|| e.features.iter().next().copied())
            .unwrap_or(Feature::OpenapiRemoteSources),
    };
    let mut applied: Vec<SubsetEntry> = granted.iter().map(|e| (*e).clone()).collect();
    let mut license_required = Vec::new();
    let mut frozen = false;
    let mut kept_stored = false;
    if !ent.freeze {
        license_required = enterprise_fields_with(spec, extensions)
            .into_iter()
            .filter(|f| !ent.grants(f.feature))
            .collect();
        if license_required.is_empty() {
            license_required = not_granted.iter().map(|e| field(e)).collect();
        }
    } else {
        let stored_ng: Vec<&SubsetEntry> = stored
            .map(|s| s.entries.values().filter(|e| !e.granted(ent)).collect())
            .unwrap_or_default();
        let unchanged = |e: &SubsetEntry| {
            stored_ng
                .iter()
                .any(|s| s.key() == e.key() && s.same_value(e))
        };
        let rejected: Vec<&SubsetEntry> = not_granted
            .iter()
            .copied()
            .filter(|e| !unchanged(e))
            .collect();
        if rejected.is_empty() {
            applied.extend(not_granted.iter().map(|e| (*e).clone()));
            frozen = !not_granted.is_empty();
        } else {
            license_required = rejected.iter().map(|e| field(e)).collect();
            let taken: BTreeSet<String> = applied.iter().map(SubsetEntry::key).collect();
            for s in &stored_ng {
                if !taken.contains(&s.key()) {
                    applied.push((*s).clone());
                }
            }
            kept_stored = !stored_ng.is_empty();
            frozen = true;
        }
    }
    let unchanged_spec = license_required.is_empty()
        && applied.len() == current.entries.len()
        && applied.iter().all(|a| {
            current
                .entries
                .get(&a.key())
                .is_some_and(|c| c.same_value(a))
        });
    let effective = if unchanged_spec {
        spec.clone()
    } else {
        apply_entries(spec, extensions, &applied, &current)
    };
    let mut applied_subset = EnterpriseSubset::default();
    for a in &applied {
        applied_subset.push(a.clone());
    }
    let uses_enterprise = !current.is_empty() || !applied_subset.is_empty();
    let licensed = uses_enterprise.then(|| {
        if !license_required.is_empty() {
            let names: Vec<String> = license_required.iter().map(|f| f.path.clone()).collect();
            (
                false,
                status_reason(&ent.status),
                format!(
                    "{}; not applied: {}",
                    license_words(&ent.status),
                    names.join(", ")
                ),
            )
        } else if frozen {
            let missing: BTreeSet<&'static str> = applied
                .iter()
                .flat_map(|e| e.features.iter())
                .filter(|f| !ent.grants(**f))
                .map(|f| f.as_str())
                .collect();
            (
                false,
                status_reason(&ent.status),
                format!(
                    "{}; the accepted Enterprise settings stay frozen (changes need {})",
                    license_words(&ent.status),
                    missing.into_iter().collect::<Vec<_>>().join(", ")
                ),
            )
        } else {
            match &ent.status {
                LicenseStatus::Expiring { days } => (
                    true,
                    "LicenseExpiring",
                    format!("the license expires in {days} days"),
                ),
                LicenseStatus::Grace { until } => (
                    true,
                    "LicenseGracePeriod",
                    format!(
                        "the license expired; grace period until {}",
                        until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    ),
                ),
                _ => (true, "Licensed", String::new()),
            }
        }
    });
    Decision {
        spec: effective,
        license_required,
        frozen,
        kept_stored,
        store: persist.then_some(applied_subset),
        uses_enterprise,
        licensed,
    }
}

fn section_mut(v: &mut Value, section: Section) -> &mut Value {
    let root = match v {
        Value::Object(m) => m,
        other => {
            *other = Value::Object(serde_json::Map::new());
            match other {
                Value::Object(m) => m,
                _ => unreachable!("just replaced with an object"),
            }
        }
    };
    let slot = root
        .entry(section.as_str())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !slot.is_object() {
        *slot = Value::Object(serde_json::Map::new());
    }
    slot
}

fn unescape(seg: &str) -> String {
    seg.replace("~1", "/").replace("~0", "~")
}

/// The value at `ptr` under `v`, creating objects on the way.
fn slot_mut<'a>(v: &'a mut Value, ptr: &str) -> Option<&'a mut Value> {
    let mut cur = v;
    for seg in ptr.split('/').skip(1) {
        if !cur.is_object() {
            *cur = Value::Object(serde_json::Map::new());
        }
        cur = cur
            .as_object_mut()?
            .entry(unescape(seg))
            .or_insert(Value::Null);
    }
    Some(cur)
}

/// The Community part of `spec` plus `applied` entries.
fn apply_entries(
    spec: &FastWafPolicySpec,
    extensions: &[Arc<dyn PolicyExtension>],
    applied: &[SubsetEntry],
    current: &EnterpriseSubset,
) -> FastWafPolicySpec {
    let stripped = strip_enterprise_with(spec, extensions);
    if applied.is_empty() {
        return stripped;
    }
    let Ok(mut v) = serde_json::to_value(&stripped) else {
        return stripped;
    };
    let mut ordered: Vec<&SubsetEntry> = applied.iter().collect();
    ordered.sort_by(|a, b| {
        (a.section, &a.pointer, a.index, &a.item).cmp(&(b.section, &b.pointer, b.index, &b.item))
    });
    for e in ordered {
        let sec = section_mut(&mut v, e.section);
        let Some(slot) = slot_mut(sec, &e.pointer) else {
            continue;
        };
        match &e.item {
            None => *slot = e.value.clone(),
            Some(name) => {
                if !slot.is_array() {
                    *slot = Value::Array(Vec::new());
                }
                let Some(list) = slot.as_array_mut() else {
                    continue;
                };
                let pos = list
                    .iter()
                    .position(|x| x.get("name").and_then(Value::as_str) == Some(name.as_str()));
                match pos {
                    Some(p) if current.entries.contains_key(&e.key()) => list[p] = e.value.clone(),
                    Some(_) => {}
                    None => {
                        let at = e.index.min(list.len());
                        list.insert(at, e.value.clone());
                    }
                }
            }
        }
    }
    serde_json::from_value(v).unwrap_or(stripped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{OpenApiSourceSpec, OpenApiSpec, PolicySettings, RateLimitSpec};

    fn spec(sources: Vec<OpenApiSourceSpec>, rls: Vec<RateLimitSpec>) -> FastWafPolicySpec {
        FastWafPolicySpec {
            defaults: Some(PolicySettings {
                openapi: Some(OpenApiSpec {
                    sources: Some(sources),
                    ..Default::default()
                }),
                rate_limits: Some(rls),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn remote(name: &str, url: &str) -> OpenApiSourceSpec {
        OpenApiSourceSpec {
            name: name.into(),
            url: Some(crate::crd::UrlSourceSpec {
                url: url.to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn inline(name: &str) -> OpenApiSourceSpec {
        OpenApiSourceSpec {
            name: name.into(),
            inline: Some("{}".into()),
            ..Default::default()
        }
    }

    fn ent(granted: &[Feature], freeze: bool, status: LicenseStatus) -> EntitlementState {
        EntitlementState {
            granted: granted.iter().copied().collect(),
            freeze,
            status,
            ..EntitlementState::community()
        }
    }

    fn frozen() -> EntitlementState {
        ent(
            &[],
            true,
            LicenseStatus::Frozen {
                since: crate::now(),
            },
        )
    }

    fn sources(s: &FastWafPolicySpec) -> Vec<String> {
        s.defaults
            .as_ref()
            .and_then(|d| d.openapi.as_ref())
            .and_then(|o| o.sources.as_ref())
            .map(|v| {
                v.iter()
                    .map(|x| {
                        format!(
                            "{}:{}",
                            x.name,
                            x.url
                                .as_ref()
                                .map(|u| u.url.as_str())
                                .unwrap_or("community")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn community_drops_enterprise_entries() {
        let s = spec(
            vec![inline("a"), remote("b", "https://example.com/b")],
            vec![],
        );
        let d = decide(&s, &[], &EntitlementState::community(), None);
        assert_eq!(d.license_required.len(), 1);
        assert_eq!(
            d.license_required[0].path,
            "spec.defaults.openapi.sources[1].url"
        );
        assert_eq!(sources(&d.spec), vec!["a:community"]);
        assert!(d.store.is_none());
        assert_eq!(d.licensed.unwrap().1, "LicenseRequired");
    }

    #[test]
    fn granted_keeps_the_spec_and_stores_the_subset() {
        let s = spec(
            vec![remote("b", "https://example.com/b"), inline("a")],
            vec![],
        );
        let e = ent(&[Feature::OpenapiRemoteSources], true, LicenseStatus::Valid);
        let d = decide(&s, &[], &e, None);
        assert!(d.license_required.is_empty());
        assert_eq!(d.spec, s);
        let stored = d.store.unwrap();
        assert_eq!(stored.entries.len(), 1);
        let back = EnterpriseSubset::from_stored(&stored.to_stored()).unwrap();
        assert_eq!(back, stored);
        assert_eq!(d.licensed.unwrap(), (true, "Licensed", String::new()));
    }

    #[test]
    fn frozen_unchanged_removed_changed_new() {
        let s1 = spec(
            vec![
                remote("b", "https://example.com/b"),
                inline("a"),
                remote("c", "https://example.com/c"),
            ],
            vec![],
        );
        let e = ent(&[Feature::OpenapiRemoteSources], true, LicenseStatus::Valid);
        let stored = decide(&s1, &[], &e, None).store.unwrap();
        let f = frozen();

        let d = decide(&s1, &[], &f, Some(&stored));
        assert!(d.license_required.is_empty(), "unchanged applies");
        assert!(d.frozen);
        assert_eq!(d.spec, s1);
        assert_eq!(d.licensed.as_ref().unwrap().1, "LicenseExpired");

        let s2 = spec(
            vec![remote("b", "https://example.com/b"), inline("a")],
            vec![],
        );
        let d = decide(&s2, &[], &f, Some(&stored));
        assert!(d.license_required.is_empty(), "removal applies");
        assert_eq!(
            sources(&d.spec),
            vec!["b:https://example.com/b", "a:community"]
        );
        assert_eq!(d.store.as_ref().unwrap().entries.len(), 1);

        let s3 = spec(
            vec![
                remote("b", "https://example.com/b2"),
                inline("a"),
                inline("z"),
            ],
            vec![],
        );
        let d = decide(&s3, &[], &f, Some(&stored));
        assert_eq!(
            d.license_required
                .iter()
                .map(|x| x.path.as_str())
                .collect::<Vec<_>>(),
            vec!["spec.defaults.openapi.sources[b]"]
        );
        assert!(d.kept_stored);
        assert_eq!(
            sources(&d.spec),
            vec![
                "b:https://example.com/b",
                "a:community",
                "c:https://example.com/c",
                "z:community"
            ],
            "the stored subset keeps applying, Community fields of the new generation apply"
        );

        let d = decide(&s3, &[], &f, None);
        assert!(!d.kept_stored);
        assert_eq!(sources(&d.spec), vec!["a:community", "z:community"]);
    }

    #[test]
    fn payload_capture_needs_its_feature_and_freezes_like_the_others() {
        let pc = |enabled: bool, max_bytes: i64| FastWafPolicySpec {
            defaults: Some(PolicySettings {
                mode: Some(crate::crd::ModeSpec::EnforceKnown),
                payload_capture: Some(crate::crd::PayloadCaptureSpec {
                    enabled: Some(enabled),
                    max_bytes: Some(max_bytes),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let on = pc(true, 128);
        let d = decide(&on, &[], &EntitlementState::community(), None);
        assert_eq!(d.license_required.len(), 1);
        assert_eq!(d.license_required[0].path, "spec.defaults.payloadCapture");
        assert_eq!(d.licensed.as_ref().unwrap().1, "LicenseRequired");
        let kept = d.spec.defaults.as_ref().unwrap();
        assert!(
            kept.payload_capture.is_none(),
            "stripped without the feature"
        );
        assert!(kept.mode.is_some(), "Community fields still apply");

        let e = ent(&[Feature::EventsPayloadCapture], true, LicenseStatus::Valid);
        let d = decide(&on, &[], &e, None);
        assert!(d.license_required.is_empty());
        assert_eq!(d.spec, on);
        let stored = d.store.unwrap();

        let f = frozen();
        let d = decide(&on, &[], &f, Some(&stored));
        assert!(
            d.license_required.is_empty(),
            "unchanged keeps applying while frozen"
        );
        assert_eq!(d.spec, on);
        let d = decide(&pc(true, 256), &[], &f, Some(&stored));
        assert_eq!(d.license_required.len(), 1, "a change needs the feature");
        assert_eq!(
            d.spec.defaults.unwrap().payload_capture.unwrap().max_bytes,
            Some(128),
            "the stored setting keeps applying"
        );
    }

    #[test]
    fn community_item_wins_a_name_collision() {
        let s1 = spec(vec![remote("b", "https://example.com/b")], vec![]);
        let e = ent(&[Feature::OpenapiRemoteSources], true, LicenseStatus::Valid);
        let stored = decide(&s1, &[], &e, None).store.unwrap();
        let s2 = spec(
            vec![inline("b"), remote("c", "https://example.com/c")],
            vec![],
        );
        let d = decide(&s2, &[], &frozen(), Some(&stored));
        assert_eq!(d.license_required.len(), 1);
        assert_eq!(sources(&d.spec), vec!["b:community"]);
    }

    #[test]
    fn a_shared_token_budget_keeps_applying_and_the_rest_needs_no_license() {
        let of = |shared: Option<bool>, tokens: i64| {
            let s: crate::crd::PolicySettings =
                serde_json::from_value(serde_json::json!({"protocols": {"ai": {
                "llm": {"tokenBudgets": [{"name": "a", "key": "ClientIP", "tokens": tokens,
                                          "distributed": shared}]}}}}))
                .unwrap();
            FastWafPolicySpec {
                defaults: Some(s),
                ..spec(vec![], vec![])
            }
        };
        let e = ent(&[Feature::RatelimitDistributed], true, LicenseStatus::Valid);
        let s = of(Some(true), 5);
        let stored = decide(&s, &[], &e, None).store.unwrap();
        assert_eq!(stored.entries.len(), 1);
        let d = decide(&s, &[], &frozen(), Some(&stored));
        assert!(d.license_required.is_empty());
        assert_eq!(d.spec, s);
        let d = decide(&of(None, 5), &[], &frozen(), None);
        assert!(d.license_required.is_empty());
        let d = decide(&s, &[], &frozen(), None);
        assert_eq!(
            d.license_required[0].path,
            "spec.defaults.protocols.ai.llm.tokenBudgets[a]"
        );
        assert_eq!(d.spec, of(None, 5));
    }

    #[test]
    fn renewal_without_a_feature_keeps_its_stored_subset() {
        let rl = RateLimitSpec {
            name: "global".into(),
            key: crate::crd::RateLimitKeySpec::ClientIp,
            requests: 10,
            distributed: Some(true),
            ..Default::default()
        };
        let s = spec(vec![remote("b", "https://example.com/b")], vec![rl.clone()]);
        let all = ent(
            &[Feature::OpenapiRemoteSources, Feature::RatelimitDistributed],
            true,
            LicenseStatus::Valid,
        );
        let stored = decide(&s, &[], &all, None).store.unwrap();
        let renewed = ent(&[Feature::OpenapiRemoteSources], true, LicenseStatus::Valid);
        let d = decide(&s, &[], &renewed, Some(&stored));
        assert!(d.license_required.is_empty());
        assert!(d.frozen);
        assert_eq!(d.spec, s);
        let mut rl2 = rl;
        rl2.requests = 20;
        let s2 = spec(vec![remote("b", "https://example.com/b")], vec![rl2]);
        let d = decide(&s2, &[], &renewed, Some(&stored));
        assert_eq!(
            d.license_required[0].path,
            "spec.defaults.rateLimits[global]"
        );
        assert_eq!(d.license_required[0].feature, Feature::RatelimitDistributed);
        let applied = d.spec.defaults.unwrap().rate_limits.unwrap();
        assert_eq!(applied[0].requests, 10);
    }

    #[test]
    fn stored_form_limits() {
        assert!(EnterpriseSubset::from_stored(b"{").is_none());
        assert!(EnterpriseSubset::from_stored(br#"{"format":2,"entries":[]}"#).is_none());
        assert!(EnterpriseSubset::from_stored(&vec![b' '; MAX_SUBSET_BYTES + 1]).is_none());
        let empty = EnterpriseSubset::from_stored(br#"{"format":1,"entries":[]}"#).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn a_stored_subset_with_features_of_another_version_is_read() {
        let entry = |pointer: &str, features: &[&str]| {
            serde_json::json!({"section": "defaults", "pointer": pointer,
                "features": features, "value": {}})
        };
        let stored = serde_json::json!({"format": 1, "entries": [
            entry("/a", &["openapi.violationActions", "openapi.remoteSources"]),
            entry("/b", &["response.dlp"]),
        ]});
        let s = EnterpriseSubset::from_stored(stored.to_string().as_bytes()).unwrap();
        let kept: Vec<_> = s
            .entries
            .values()
            .map(|e| (&*e.pointer, &e.features))
            .collect();
        let features = BTreeSet::from([Feature::OpenapiRemoteSources]);
        assert_eq!(kept, [("/a", &features)]);
    }
}
