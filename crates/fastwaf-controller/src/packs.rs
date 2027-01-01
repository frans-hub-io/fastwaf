//! CVE rule packs (`virtualPatchRefs`, `virtualPatchOverrides`, `virtualPatchDefaults`)
//! lowered into the policy's virtual patches (pipeline step 2), never into the signature rule
//! set.
//!
//! Two sources feed a policy:
//!
//! - **explicit** packs, named in `virtualPatchRefs`;
//! - **default** packs, every `FastWafRuleSet` of the controller namespace labelled
//!   `fastwaf.franshub.io/default-pack: "true"` (when `cvePacks.default` is `on`). They apply to every policy and
//!   to the baseline policy unless the merged settings say `virtualPatchDefaults: false`. An
//!   explicit reference to a pack with the same name wins over the default pack.
//!
//! A pack rule applies unless its pack is in `virtualPatchOverrides.disabledPacks` or its id
//! is in `virtualPatchOverrides.disabledRules`. A pack in `virtualPatchOverrides.enforcedPacks`
//! applies in full: those lists do not apply to it, and an installed enforced pack applies even
//! with `virtualPatchDefaults: false` (a warning, `policy.packEnforced`, names each setting that
//! has no effect). Neither a reference to another pack of that name nor a rule with the same id in
//! another pack replaces it. Pack rules never expire: a `reviewBy` date in
//! the past is a warning (`policy.packReviewDue`) and the rule keeps applying. An inline
//! `virtualPatches[]` id equal to an explicit pack rule id is an error, so an inline patch
//! cannot replace (and mute) a pack rule. For default packs the same collision never fails the
//! policy: the pack rule applies and the inline patch is left out with a warning
//! (`policy.packIdConflict`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Datelike, Utc};
use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest};
use fastwaf_ir::PolicyIr;
use fastwaf_rules::{ReviewDate, VirtualPatchPack};

use crate::crd::{
    FastWafPolicySpec, ObjectRef, PackSourceStatus, PolicySettings, VirtualPatchPackStatus,
};

/// Most pack rules in one effective policy.
pub const MAX_PACK_RULES: usize = 1024;

/// Pointer of warnings about default packs.
const DEFAULTS_POINTER: &str = "/virtualPatchDefaults";

/// A loaded CVE rule pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPack {
    /// Digest of the pack document.
    pub digest: Digest,
    /// Where it came from (`FastWafRuleSet <ns>/<name>`).
    pub origin: String,
    /// The pack document.
    pub bytes: bytes::Bytes,
    /// The pack.
    pub pack: Arc<VirtualPatchPack>,
}

fn bad(pointer: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(codes::POLICY_INVALID, message)
        .with_source("policy")
        .with_pointer(pointer.to_owned())
}

fn conflict(pointer: &str, message: String) -> Diagnostic {
    Diagnostic::warning(codes::POLICY_PACK_ID_CONFLICT, message)
        .with_source("policy")
        .with_pointer(pointer.to_owned())
}

/// Today as a [`ReviewDate`].
pub fn today(now: DateTime<Utc>) -> ReviewDate {
    ReviewDate {
        year: u16::try_from(now.year()).unwrap_or(u16::MAX),
        month: u8::try_from(now.month()).unwrap_or(12),
        day: u8::try_from(now.day()).unwrap_or(31),
    }
}

struct Overrides {
    packs: BTreeSet<String>,
    rules: BTreeSet<String>,
    enforced: BTreeSet<String>,
}

impl Overrides {
    fn pack_off(&self, pack: &str) -> bool {
        self.packs.contains(pack) && !self.enforced.contains(pack)
    }

    fn rule_off(&self, pack: &str, id: &str) -> bool {
        self.rules.contains(id) && !self.enforced.contains(pack)
    }
}

fn overrides(s: &PolicySettings) -> Overrides {
    let o = s.virtual_patch_overrides.as_ref();
    Overrides {
        packs: o
            .and_then(|o| o.disabled_packs.clone())
            .unwrap_or_default()
            .into_iter()
            .collect(),
        rules: o
            .and_then(|o| o.disabled_rules.clone())
            .unwrap_or_default()
            .into_iter()
            .collect(),
        enforced: o
            .and_then(|o| o.enforced_packs.clone())
            .unwrap_or_default()
            .into_iter()
            .collect(),
    }
}

/// True when the merged settings take the default packs (`virtualPatchDefaults` is not
/// `false`).
pub fn uses_defaults(s: &PolicySettings) -> bool {
    s.virtual_patch_defaults != Some(false)
}

/// The default packs that apply to the merged settings before overrides: with
/// `virtualPatchDefaults: false` only the enforced ones, and never one whose name
/// `virtualPatchRefs` already names.
pub fn implicit_packs<'a>(
    s: &PolicySettings,
    defaults: &'a [ResolvedPack],
) -> Vec<&'a ResolvedPack> {
    let all = uses_defaults(s);
    let ov = overrides(s);
    let refs = s.virtual_patch_refs.as_deref().unwrap_or_default();
    defaults
        .iter()
        .filter(|d| all || ov.enforced.contains(&d.pack.name))
        .filter(|d| !refs.iter().any(|r| r.name == d.pack.name))
        .collect()
}

/// Keeps the packs of the merged `enforcedPacks` in `merged`: a reference that comes from a policy
/// below the one that enforces the name gives way to the reference of the policies above, or to the
/// installed pack. `chain` has the specs behind `merged`, the most general first.
pub fn keep_enforced(
    chain: &[&FastWafPolicySpec],
    installed: &[ResolvedPack],
    merged: &mut PolicySettings,
) -> Vec<Diagnostic> {
    let enforces = |s: &Option<PolicySettings>| {
        let o = s.as_ref().and_then(|s| s.virtual_patch_overrides.as_ref());
        o.is_some_and(|o| o.enforced_packs.is_some())
    };
    let by_override = chain.iter().position(|p| enforces(&p.overrides));
    let Some(at) = by_override.or_else(|| chain.iter().rposition(|p| enforces(&p.defaults))) else {
        return Vec::new();
    };
    let above = &chain[..=at];
    let of_above = |name: &str| -> Option<&ObjectRef> {
        let overrides = above.iter().map(|p| &p.overrides);
        let defaults = above.iter().rev().map(|p| &p.defaults);
        overrides
            .chain(defaults)
            .flatten()
            .flat_map(|s| s.virtual_patch_refs.iter().flatten())
            .find(|r| r.name == name)
    };
    let names = overrides(merged).enforced;
    let mut warnings = Vec::new();
    let mut warn = |r: &ObjectRef, instead: &str| {
        let namespace = r.namespace.as_deref().unwrap_or_default();
        warnings.push(enforced(
            "/virtualPatchRefs",
            format!(
                "virtualPatchRefs names {namespace}/{}, but enforcedPacks keeps {instead} on; it applies instead",
                r.name
            ),
        ));
    };
    if let Some(refs) = &mut merged.virtual_patch_refs {
        refs.retain_mut(|r| {
            if !names.contains(&r.name) {
                return true;
            }
            if let Some(theirs) = of_above(&r.name) {
                if theirs != r {
                    warn(r, "the pack that a policy above references");
                    *r = theirs.clone();
                }
                return true;
            }
            let replaced = installed.iter().any(|p| p.pack.name == r.name);
            if replaced {
                warn(r, "the installed pack");
            }
            !replaced
        });
    }
    warnings
}

/// True when the merged settings need the installed packs: they take the defaults, or they
/// enforce a pack by name.
pub fn needs_installed(s: &PolicySettings) -> bool {
    uses_defaults(s) || !overrides(s).enforced.is_empty()
}

fn review_due(pack: &str, id: &str, due: ReviewDate, pointer: &str) -> Diagnostic {
    Diagnostic::warning(
        codes::POLICY_PACK_REVIEW_DUE,
        format!("pack {pack} rule {id} was due for review on {due}; it keeps applying"),
    )
    .with_source("policy")
    .with_pointer(pointer.to_owned())
}

/// Appends the enabled pack rules of the merged settings to `ir.virtual_patches` (after the
/// inline patches). `packs` holds the resolved documents of `settings.virtualPatchRefs`;
/// `defaults` the installed packs (empty when `cvePacks.default` is `off`).
pub fn lower_packs(
    s: &PolicySettings,
    packs: &[ResolvedPack],
    defaults: &[ResolvedPack],
    now: DateTime<Utc>,
    ir: &mut PolicyIr,
    errors: &mut Vec<Diagnostic>,
    warnings: &mut Vec<Diagnostic>,
) {
    let refs = s.virtual_patch_refs.as_deref().unwrap_or_default();
    let ov = overrides(s);
    let today = today(now);
    let inline_end = ir.virtual_patches.len();
    let inline: BTreeMap<&str, usize> = s
        .virtual_patches
        .iter()
        .flatten()
        .enumerate()
        .map(|(i, p)| (p.id.as_str(), i))
        .collect();
    let implicit = implicit_packs(s, defaults);
    let reserved: BTreeMap<&str, &str> = implicit
        .iter()
        .filter(|rp| ov.enforced.contains(&rp.pack.name))
        .flat_map(|rp| {
            let rules = rp.pack.rules.iter();
            rules.map(|x| (x.rule.id.as_str(), rp.pack.name.as_str()))
        })
        .collect();
    let mut known_rules = BTreeSet::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    let mut added = 0usize;
    for (i, r) in refs.iter().enumerate() {
        let Some(rp) = packs.iter().find(|p| p.pack.name == r.name) else {
            errors.push(bad(
                &format!("/virtualPatchRefs/{i}"),
                format!("pack {} is not resolved", r.name),
            ));
            continue;
        };
        known_rules.extend(rp.pack.rules.iter().map(|x| x.rule.id.clone()));
        if ov.pack_off(&r.name) {
            continue;
        }
        for rule in &rp.pack.rules {
            let id = &rule.rule.id;
            if ov.rule_off(&r.name, id) {
                continue;
            }
            if let Some(j) = inline.get(id.as_str()) {
                errors.push(bad(
                    &format!("/virtualPatches/{j}/id"),
                    format!(
                        "id {id} is a rule of pack {}; turn it off with virtualPatchOverrides.disabledRules and give the inline patch another id",
                        r.name
                    ),
                ));
                continue;
            }
            if let Some(kept) = reserved.get(id.as_str()) {
                warnings.push(conflict(
                    &format!("/virtualPatchRefs/{i}"),
                    format!("rule id {id} of pack {} is also in the enforced pack {kept}; the rule of {kept} applies", r.name),
                ));
                continue;
            }
            if let Some(other) = owner.insert(id.clone(), r.name.clone()) {
                errors.push(bad(
                    &format!("/virtualPatchRefs/{i}"),
                    format!("rule id {id} is in packs {other} and {}", r.name),
                ));
                continue;
            }
            if rule.review_by < today {
                warnings.push(review_due(
                    &r.name,
                    id,
                    rule.review_by,
                    &format!("/virtualPatchRefs/{i}"),
                ));
            }
            ir.virtual_patches.push(rule.virtual_patch(&rp.pack));
            added += 1;
        }
    }
    if added > MAX_PACK_RULES {
        errors.push(bad(
            "/virtualPatchRefs",
            format!("{added} pack rules apply; at most {MAX_PACK_RULES}"),
        ));
    }
    let mut shadowed: BTreeSet<String> = BTreeSet::new();
    let mut full = false;
    for rp in &implicit {
        let name = &rp.pack.name;
        known_rules.extend(rp.pack.rules.iter().map(|x| x.rule.id.clone()));
        let kept = ov.enforced.contains(name);
        if ov.pack_off(name) || (full && !kept) {
            continue;
        }
        for rule in &rp.pack.rules {
            let id = &rule.rule.id;
            if ov.rule_off(name, id) {
                continue;
            }
            if let Some(other) = owner.get(id) {
                warnings.push(conflict(
                    DEFAULTS_POINTER,
                    format!("rule id {id} of installed pack {name} is also in pack {other}; the rule of {other} applies"),
                ));
                continue;
            }
            if added >= MAX_PACK_RULES && !kept {
                warnings.push(conflict(
                    DEFAULTS_POINTER,
                    format!("more than {MAX_PACK_RULES} pack rules; installed pack {name} and later ones are left out"),
                ));
                full = true;
                break;
            }
            if let Some(j) = inline.get(id.as_str()) {
                shadowed.insert(id.clone());
                warnings.push(conflict(
                    &format!("/virtualPatches/{j}/id"),
                    format!("id {id} is a rule of installed pack {name}; the pack rule applies and the inline patch is left out (give it another id)"),
                ));
            }
            owner.insert(id.clone(), name.clone());
            if rule.review_by < today {
                warnings.push(review_due(name, id, rule.review_by, DEFAULTS_POINTER));
            }
            ir.virtual_patches.push(rule.virtual_patch(&rp.pack));
            added += 1;
        }
    }
    if !shadowed.is_empty() {
        let mut i = 0usize;
        ir.virtual_patches.retain(|p| {
            let keep = i >= inline_end || !shadowed.contains(&p.id);
            i += 1;
            keep
        });
    }
    let applied =
        |p: &str| refs.iter().any(|r| r.name == p) || implicit.iter().any(|d| d.pack.name == p);
    for p in &ov.enforced {
        if !applied(p) {
            warnings.push(unknown_override(
                "/virtualPatchOverrides/enforcedPacks",
                format!("enforcedPacks names {p}, which is neither referenced nor installed"),
            ));
        } else if ov.packs.contains(p) {
            warnings.push(enforced(
                "/virtualPatchOverrides/disabledPacks",
                format!("disabledPacks names {p}, which enforcedPacks keeps on; it applies"),
            ));
        } else if !uses_defaults(s) && !refs.iter().any(|r| &r.name == p) {
            warnings.push(enforced(
                DEFAULTS_POINTER,
                format!("installed pack {p} is enforced; it applies although virtualPatchDefaults is false"),
            ));
        }
    }
    let enforced_rules: BTreeSet<&str> = packs
        .iter()
        .chain(implicit.iter().copied())
        .filter(|rp| ov.enforced.contains(&rp.pack.name) && applied(&rp.pack.name))
        .flat_map(|rp| rp.pack.rules.iter().map(|x| x.rule.id.as_str()))
        .collect();
    for id in ov
        .rules
        .iter()
        .filter(|id| enforced_rules.contains(id.as_str()))
    {
        warnings.push(enforced(
            "/virtualPatchOverrides/disabledRules",
            format!("disabledRules names {id}, a rule of an enforced pack; it applies"),
        ));
    }
    for p in &ov.packs {
        if !applied(p) {
            warnings.push(unknown_override(
                "/virtualPatchOverrides/disabledPacks",
                format!("disabledPacks names {p}, which is neither referenced nor installed"),
            ));
        }
    }
    for id in &ov.rules {
        if !known_rules.contains(id) {
            warnings.push(unknown_override(
                "/virtualPatchOverrides/disabledRules",
                format!("disabledRules names {id}, which no referenced or installed pack contains"),
            ));
        }
    }
}

fn enforced(pointer: &str, message: String) -> Diagnostic {
    Diagnostic::warning(codes::POLICY_PACK_ENFORCED, message)
        .with_source("policy")
        .with_pointer(pointer.to_owned())
}

fn unknown_override(pointer: &str, message: String) -> Diagnostic {
    Diagnostic::warning(codes::POLICY_PACK_OVERRIDE_UNKNOWN, message)
        .with_source("policy")
        .with_pointer(pointer.to_owned())
}

/// `status.virtualPatchPacks` for a policy's own merged settings: explicit packs first, then
/// the default packs that apply.
pub fn pack_status(
    s: &PolicySettings,
    packs: &[ResolvedPack],
    defaults: &[ResolvedPack],
    now: DateTime<Utc>,
) -> Vec<VirtualPatchPackStatus> {
    let ov = overrides(s);
    let today = today(now);
    let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let explicit = s
        .virtual_patch_refs
        .iter()
        .flatten()
        .filter_map(|r| packs.iter().find(|p| p.pack.name == r.name))
        .map(|rp| (PackSourceStatus::Explicit, rp));
    let implicit = implicit_packs(s, defaults)
        .into_iter()
        .map(|rp| (PackSourceStatus::Default, rp));
    explicit
        .chain(implicit)
        .filter(|(_, rp)| !ov.pack_off(&rp.pack.name))
        .map(|(source, rp)| {
            let (on, off): (Vec<_>, Vec<_>) = rp
                .pack
                .rules
                .iter()
                .partition(|x| !ov.rule_off(&rp.pack.name, &x.rule.id));
            VirtualPatchPackStatus {
                pack: rp.pack.name.clone(),
                source,
                version: rp.pack.version.clone(),
                product: rp.pack.product.clone(),
                digest: rp.digest.to_string(),
                rules: count(on.len()),
                disabled_rules: count(off.len()),
                review_due: count(on.iter().filter(|x| x.review_by < today).count()),
            }
        })
        .take(16)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{
        ObjectRef, PackSourceStatus, PatchRuleSpec, VirtualPatchOverridesSpec, VirtualPatchSpec,
    };
    use fastwaf_ir::{PatchStage, RegexEngine};
    use fastwaf_rules::{LoadLimits, load_virtual_patch_pack_yaml};

    const STRAPI: &str = include_str!("../../../rules/cve/strapi.yaml");

    fn strapi() -> ResolvedPack {
        let loaded =
            load_virtual_patch_pack_yaml(STRAPI.as_bytes(), &LoadLimits::default()).unwrap();
        assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
        ResolvedPack {
            digest: Digest::sha256(STRAPI.as_bytes()),
            origin: "FastWafRuleSet fastwaf-system/strapi".into(),
            bytes: bytes::Bytes::from_static(STRAPI.as_bytes()),
            pack: Arc::new(loaded.pack),
        }
    }

    fn settings(over: Option<VirtualPatchOverridesSpec>) -> PolicySettings {
        PolicySettings {
            virtual_patch_refs: Some(vec![ObjectRef {
                name: "strapi".into(),
                namespace: Some("fastwaf-system".into()),
            }]),
            virtual_patch_overrides: over,
            ..Default::default()
        }
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn run(s: &PolicySettings, now: &str) -> (PolicyIr, Vec<Diagnostic>, Vec<Diagnostic>) {
        let mut ir = PolicyIr::with_defaults(Digest::sha256(b"rules"));
        let (mut e, mut w) = (Vec::new(), Vec::new());
        lower_packs(s, &[strapi()], &[], at(now), &mut ir, &mut e, &mut w);
        (ir, e, w)
    }

    #[test]
    fn pack_rules_become_blocking_patches_without_expiry() {
        let (ir, e, w) = run(&settings(None), "2026-12-12T00:00:00Z");
        assert!(e.is_empty() && w.is_empty(), "{e:?} {w:?}");
        let ids: Vec<&str> = ir.virtual_patches.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["strapi-0001", "strapi-0002", "strapi-0003"]);
        for p in &ir.virtual_patches {
            assert_eq!(p.expires, None);
            assert_eq!(p.stage, PatchStage::Block);
            assert_eq!(p.rule.engine, RegexEngine::Linear);
            assert!(p.owner.as_deref().unwrap().starts_with("pack:strapi@"));
            let cve = match p.id.as_str() {
                "strapi-0003" => "advisory/CVE-2023-22894",
                _ => "advisory/CVE-2026-27886",
            };
            assert!(p.rule.tags.contains(&cve.to_owned()));
        }
        assert!(ir.validate().iter().all(|d| !d.is_error()));
    }

    #[test]
    fn review_date_in_the_past_warns_and_keeps_the_rule() {
        let (ir, e, w) = run(&settings(None), "2031-01-01T00:00:00Z");
        assert!(e.is_empty());
        assert_eq!(ir.virtual_patches.len(), 3, "rules keep applying");
        assert_eq!(w.len(), 3);
        assert!(w.iter().all(|d| d.code == codes::POLICY_PACK_REVIEW_DUE));
        let st = pack_status(
            &settings(None),
            &[strapi()],
            &[],
            at("2031-01-01T00:00:00Z"),
        );
        assert_eq!(st[0].review_due, 3);
        assert_eq!(st[0].rules, 3);
    }

    #[test]
    fn only_overrides_turn_rules_off() {
        let s = settings(Some(VirtualPatchOverridesSpec {
            disabled_rules: Some(vec!["strapi-0002".into(), "nope-1".into()]),
            ..Default::default()
        }));
        let (ir, e, w) = run(&s, "2026-12-12T00:00:00Z");
        assert!(e.is_empty());
        let ids: Vec<&str> = ir.virtual_patches.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["strapi-0001", "strapi-0003"]);
        assert_eq!(w[0].code, codes::POLICY_PACK_OVERRIDE_UNKNOWN);
        let st = pack_status(&s, &[strapi()], &[], at("2026-12-12T00:00:00Z"));
        assert_eq!((st[0].rules, st[0].disabled_rules), (2, 1));

        let s = settings(Some(VirtualPatchOverridesSpec {
            disabled_packs: Some(vec!["strapi".into()]),
            ..Default::default()
        }));
        let (ir, e, w) = run(&s, "2026-12-12T00:00:00Z");
        assert!(e.is_empty() && w.is_empty());
        assert!(ir.virtual_patches.is_empty());
        assert!(pack_status(&s, &[strapi()], &[], at("2026-12-12T00:00:00Z")).is_empty());
    }

    #[test]
    fn inline_patch_cannot_take_a_pack_rule_id() {
        let mut s = settings(None);
        s.virtual_patches = Some(vec![VirtualPatchSpec {
            id: "strapi-0001".into(),
            comment: "local copy in count".into(),
            action: Some(crate::crd::PatchActionSpec::Log),
            rule: PatchRuleSpec {
                targets: vec!["query.names".into()],
                r#match: serde_json::json!({"contains": "x"}),
                ..Default::default()
            },
            ..Default::default()
        }]);
        let (_, e, _) = run(&s, "2026-12-12T00:00:00Z");
        assert_eq!(e[0].pointer.as_deref(), Some("/virtualPatches/0/id"));
    }

    #[test]
    fn unresolved_pack_is_an_error() {
        let mut ir = PolicyIr::with_defaults(Digest::sha256(b"rules"));
        let (mut e, mut w) = (Vec::new(), Vec::new());
        lower_packs(
            &settings(None),
            &[],
            &[],
            at("2026-12-12T00:00:00Z"),
            &mut ir,
            &mut e,
            &mut w,
        );
        assert_eq!(e[0].pointer.as_deref(), Some("/virtualPatchRefs/0"));
    }

    fn run_defaults(
        s: &PolicySettings,
        explicit: &[ResolvedPack],
        defaults: &[ResolvedPack],
    ) -> (PolicyIr, Vec<Diagnostic>, Vec<Diagnostic>) {
        let mut ir = PolicyIr::with_defaults(Digest::sha256(b"rules"));
        let (mut e, mut w) = (Vec::new(), Vec::new());
        lower_packs(
            s,
            explicit,
            defaults,
            at("2026-12-12T00:00:00Z"),
            &mut ir,
            &mut e,
            &mut w,
        );
        (ir, e, w)
    }

    fn ids(ir: &PolicyIr) -> Vec<&str> {
        ir.virtual_patches.iter().map(|p| p.id.as_str()).collect()
    }

    #[test]
    fn installed_packs_apply_without_refs() {
        let s = PolicySettings::default();
        let (ir, e, w) = run_defaults(&s, &[], &[strapi()]);
        assert!(e.is_empty() && w.is_empty(), "{e:?} {w:?}");
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002", "strapi-0003"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.stage == PatchStage::Block)
        );
        let st = pack_status(&s, &[], &[strapi()], at("2026-12-12T00:00:00Z"));
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].source, PackSourceStatus::Default);
        assert_eq!(st[0].rules, 3);
    }

    #[test]
    fn virtual_patch_defaults_false_and_disabled_packs_opt_out() {
        let s = PolicySettings {
            virtual_patch_defaults: Some(false),
            ..Default::default()
        };
        let (ir, e, w) = run_defaults(&s, &[], &[strapi()]);
        assert!(e.is_empty() && w.is_empty());
        assert!(ir.virtual_patches.is_empty());
        assert!(pack_status(&s, &[], &[strapi()], at("2026-12-12T00:00:00Z")).is_empty());

        let s = PolicySettings {
            virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                disabled_packs: Some(vec!["strapi".into()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (ir, e, w) = run_defaults(&s, &[], &[strapi()]);
        assert!(e.is_empty() && w.is_empty(), "{w:?}");
        assert!(ir.virtual_patches.is_empty());

        let s = PolicySettings {
            virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                disabled_rules: Some(vec!["strapi-0001".into()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (ir, _, w) = run_defaults(&s, &[], &[strapi()]);
        assert!(w.is_empty());
        assert_eq!(ids(&ir), ["strapi-0002", "strapi-0003"]);

        let (_, _, w) = run_defaults(&s, &[], &[]);
        assert_eq!(w.len(), 1, "an override of a pack that is not installed");
        assert_eq!(w[0].code, codes::POLICY_PACK_OVERRIDE_UNKNOWN);
    }

    /// Gateway `overrides` with `enforcedPacks` merged over a route policy that turns the pack
    /// off in every way the route level can.
    #[test]
    fn gateway_enforced_packs_apply_whatever_the_route_level_says() {
        use crate::merge::{Layer, merge_chain};
        use fastwaf_ir::Level;
        let gateway_overrides = PolicySettings {
            virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                enforced_packs: Some(vec!["strapi".into()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let route_off = [
            PolicySettings {
                virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                    disabled_packs: Some(vec!["strapi".into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            PolicySettings {
                virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                    disabled_rules: Some(vec![
                        "strapi-0001".into(),
                        "strapi-0002".into(),
                        "strapi-0003".into(),
                    ]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            PolicySettings {
                virtual_patch_defaults: Some(false),
                ..Default::default()
            },
            PolicySettings {
                virtual_patch_defaults: Some(false),
                virtual_patch_overrides: Some(VirtualPatchOverridesSpec {
                    enforced_packs: Some(vec![]),
                    disabled_packs: Some(vec!["strapi".into()]),
                    disabled_rules: Some(vec!["strapi-0001".into()]),
                }),
                ..Default::default()
            },
        ];
        for route in &route_off {
            let merged = merge_chain(&[
                Layer {
                    level: Level::Route,
                    settings: route,
                    overrides: false,
                },
                Layer {
                    level: Level::Gateway,
                    settings: &gateway_overrides,
                    overrides: true,
                },
            ]);
            for (packs, defaults) in [(vec![], vec![strapi()]), (vec![strapi()], vec![])] {
                let mut merged = merged.clone();
                if !packs.is_empty() {
                    merged.virtual_patch_refs = settings(None).virtual_patch_refs;
                }
                let (ir, e, w) = run_defaults(&merged, &packs, &defaults);
                assert!(e.is_empty(), "{e:?}");
                assert_eq!(
                    ids(&ir),
                    ["strapi-0001", "strapi-0002", "strapi-0003"],
                    "{route:?}"
                );
                assert!(
                    w.iter().all(|d| d.code == codes::POLICY_PACK_ENFORCED),
                    "{w:?}"
                );
                let st = pack_status(&merged, &packs, &defaults, at("2026-12-12T00:00:00Z"));
                assert_eq!((st.len(), st[0].rules, st[0].disabled_rules), (1, 3, 0));
            }
        }
        let alone = merge_chain(&[Layer {
            level: Level::Route,
            settings: &route_off[0],
            overrides: false,
        }]);
        let (ir, _, _) = run_defaults(&alone, &[], &[strapi()]);
        assert!(
            ir.virtual_patches.is_empty(),
            "without enforcement the route opts out"
        );
        let (_, _, w) = run_defaults(&gateway_overrides, &[], &[]);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].code, codes::POLICY_PACK_OVERRIDE_UNKNOWN);
    }

    #[test]
    fn explicit_reference_wins_over_the_installed_pack() {
        let mut older = strapi();
        let mut pack = (*older.pack).clone();
        pack.version = "2026.11.0".into();
        older.pack = Arc::new(pack);
        older.digest = Digest::sha256(b"older");
        let s = settings(None);
        let (ir, e, w) = run_defaults(&s, &[strapi()], &[older.clone()]);
        assert!(e.is_empty() && w.is_empty(), "{e:?} {w:?}");
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002", "strapi-0003"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.owner.as_deref() == Some("pack:strapi@2027.1.0"))
        );
        let st = pack_status(&s, &[strapi()], &[older], at("2026-12-12T00:00:00Z"));
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].source, PackSourceStatus::Explicit);
        assert_eq!(st[0].version, "2027.1.0");
    }

    #[test]
    fn inline_patch_with_an_installed_rule_id_is_left_out_without_failing() {
        let s = PolicySettings {
            virtual_patches: Some(vec![VirtualPatchSpec {
                id: "strapi-0001".into(),
                comment: "local copy in count".into(),
                action: Some(crate::crd::PatchActionSpec::Log),
                rule: PatchRuleSpec {
                    targets: vec!["query.names".into()],
                    r#match: serde_json::json!({"contains": "x"}),
                    ..Default::default()
                },
                ..Default::default()
            }]),
            ..Default::default()
        };
        let mut ir = PolicyIr::with_defaults(Digest::sha256(b"rules"));
        ir.virtual_patches.push(fastwaf_ir::VirtualPatchIr {
            id: "strapi-0001".into(),
            comment: "local copy in count".into(),
            owner: None,
            expires: None,
            stage: PatchStage::Count,
            rule: strapi().pack.rules[0].rule.clone(),
            scope: None,
        });
        let (mut e, mut w) = (Vec::new(), Vec::new());
        lower_packs(
            &s,
            &[],
            &[strapi()],
            at("2026-12-12T00:00:00Z"),
            &mut ir,
            &mut e,
            &mut w,
        );
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(w[0].code, codes::POLICY_PACK_ID_CONFLICT);
        assert_eq!(w[0].pointer.as_deref(), Some("/virtualPatches/0/id"));
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002", "strapi-0003"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.stage == PatchStage::Block)
        );
    }

    /// The Strapi pack under another name, with the ids of the installed one.
    fn copy_named(name: &str) -> ResolvedPack {
        let mut pack = (*strapi().pack).clone();
        pack.name = name.into();
        for r in &mut pack.rules {
            r.advisories = vec!["CVE-2026-99999".into()];
        }
        ResolvedPack {
            pack: Arc::new(pack),
            ..strapi()
        }
    }

    #[test]
    fn rules_of_another_pack_do_not_replace_those_of_an_enforced_pack() {
        let reference = ObjectRef {
            name: "copy".into(),
            namespace: Some("shop".into()),
        };
        let mut s = PolicySettings {
            virtual_patch_refs: Some(vec![reference]),
            ..PolicySettings::default()
        };
        let lowered = |s: &PolicySettings| {
            let mut ir = PolicyIr::with_defaults(Digest::sha256(b""));
            let (mut e, mut w) = (Vec::new(), Vec::new());
            let (packs, installed) = ([copy_named("copy")], [strapi()]);
            let now = at("2026-12-12T00:00:00Z");
            lower_packs(s, &packs, &installed, now, &mut ir, &mut e, &mut w);
            assert!(e.is_empty(), "{e:?}");
            let owners = ir.virtual_patches.iter().map(|p| p.owner.clone());
            (owners.collect::<BTreeSet<_>>(), ir.virtual_patches.len(), w)
        };
        let (referenced, count, _) = lowered(&s);
        s.virtual_patch_overrides = Some(VirtualPatchOverridesSpec {
            enforced_packs: Some(vec!["strapi".into()]),
            ..VirtualPatchOverridesSpec::default()
        });
        let (kept, same, warnings) = lowered(&s);
        assert_eq!(count, same);
        assert!(referenced.is_disjoint(&kept), "{referenced:?} {kept:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == codes::POLICY_PACK_ID_CONFLICT),
            "{warnings:?}"
        );
    }
}
