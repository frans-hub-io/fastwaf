//! CVE rule packs (`virtualPatchRefs`, `virtualPatchOverrides`, `virtualPatchDefaults`)
//! lowered into the policy's virtual patches (pipeline step 2), never into the signature rule
//! set.
//!
//! Two sources feed a policy:
//!
//! - **explicit** packs, named in `virtualPatchRefs`;
//! - **default** packs, every pack of the installation ConfigMap (`cvePacks.configMap` in the
//!   controller configuration, when `cvePacks.default` is `on`). They apply to every policy and
//!   to the baseline policy unless the merged settings say `virtualPatchDefaults: false`. An
//!   explicit reference to a pack with the same name wins over the default pack.
//!
//! A pack rule applies unless its pack is in `virtualPatchOverrides.disabledPacks` or its id
//! is in `virtualPatchOverrides.disabledRules`. Pack rules never expire: a `reviewBy` date in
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

use crate::crd::{PackSourceStatus, PolicySettings, VirtualPatchPackStatus};

/// Most pack rules in one effective policy.
pub const MAX_PACK_RULES: usize = 1024;

/// Pointer of warnings about default packs.
const DEFAULTS_POINTER: &str = "/virtualPatchDefaults";

/// A pack fetched from its ConfigMap and loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPack {
    /// Digest of the pack document.
    pub digest: Digest,
    /// Where it came from (`configmap:<ns>/<name>#<key>`).
    pub origin: String,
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
    }
}

/// True when the merged settings take the default packs (`virtualPatchDefaults` is not
/// `false`).
pub fn uses_defaults(s: &PolicySettings) -> bool {
    s.virtual_patch_defaults != Some(false)
}

/// The default packs that apply to the merged settings before overrides: none with
/// `virtualPatchDefaults: false`, and never one whose name `virtualPatchRefs` already names.
pub fn implicit_packs<'a>(
    s: &PolicySettings,
    defaults: &'a [ResolvedPack],
) -> Vec<&'a ResolvedPack> {
    if !uses_defaults(s) {
        return Vec::new();
    }
    let refs = s.virtual_patch_refs.as_deref().unwrap_or_default();
    defaults
        .iter()
        .filter(|d| !refs.iter().any(|r| r.pack == d.pack.name))
        .collect()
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
    let mut known_rules = BTreeSet::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    let mut added = 0usize;
    for (i, r) in refs.iter().enumerate() {
        let Some(rp) = packs.iter().find(|p| p.pack.name == r.pack) else {
            errors.push(bad(
                &format!("/virtualPatchRefs/{i}"),
                format!("pack {} is not resolved", r.pack),
            ));
            continue;
        };
        known_rules.extend(rp.pack.rules.iter().map(|x| x.rule.id.clone()));
        if ov.packs.contains(&r.pack) {
            continue;
        }
        for rule in &rp.pack.rules {
            let id = &rule.rule.id;
            if ov.rules.contains(id) {
                continue;
            }
            if let Some(j) = inline.get(id.as_str()) {
                errors.push(bad(
                    &format!("/virtualPatches/{j}/id"),
                    format!(
                        "id {id} is a rule of pack {}; turn it off with virtualPatchOverrides.disabledRules and give the inline patch another id",
                        r.pack
                    ),
                ));
                continue;
            }
            if let Some(other) = owner.insert(id.clone(), r.pack.clone()) {
                errors.push(bad(
                    &format!("/virtualPatchRefs/{i}"),
                    format!("rule id {id} is in packs {other} and {}", r.pack),
                ));
                continue;
            }
            if rule.review_by < today {
                warnings.push(review_due(
                    &r.pack,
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
    let implicit = implicit_packs(s, defaults);
    let mut shadowed: BTreeSet<String> = BTreeSet::new();
    let mut full = false;
    for rp in &implicit {
        let name = &rp.pack.name;
        known_rules.extend(rp.pack.rules.iter().map(|x| x.rule.id.clone()));
        if ov.packs.contains(name) || full {
            continue;
        }
        for rule in &rp.pack.rules {
            let id = &rule.rule.id;
            if ov.rules.contains(id) {
                continue;
            }
            if let Some(other) = owner.get(id) {
                warnings.push(conflict(
                    DEFAULTS_POINTER,
                    format!("rule id {id} of installed pack {name} is also in pack {other}; the rule of {other} applies"),
                ));
                continue;
            }
            if added >= MAX_PACK_RULES {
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
    for p in &ov.packs {
        if !refs.iter().any(|r| &r.pack == p) && !implicit.iter().any(|d| &d.pack.name == p) {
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
        .filter_map(|r| packs.iter().find(|p| p.pack.name == r.pack))
        .map(|rp| (PackSourceStatus::Explicit, rp));
    let implicit = implicit_packs(s, defaults)
        .into_iter()
        .map(|rp| (PackSourceStatus::Default, rp));
    explicit
        .chain(implicit)
        .filter(|(_, rp)| !ov.packs.contains(&rp.pack.name))
        .map(|(source, rp)| {
            let (on, off): (Vec<_>, Vec<_>) = rp
                .pack
                .rules
                .iter()
                .partition(|x| !ov.rules.contains(&x.rule.id));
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
        PackConfigMapRef, PackSourceStatus, PatchRuleSpec, VirtualPatchOverridesSpec,
        VirtualPatchRefSpec, VirtualPatchSpec,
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
            origin: "configmap:fastwaf-system/fastwaf-cve-packs#strapi.yaml".into(),
            pack: Arc::new(loaded.pack),
        }
    }

    fn settings(over: Option<VirtualPatchOverridesSpec>) -> PolicySettings {
        PolicySettings {
            virtual_patch_refs: Some(vec![VirtualPatchRefSpec {
                pack: "strapi".into(),
                config_map_ref: PackConfigMapRef {
                    name: "fastwaf-cve-packs".into(),
                    key: None,
                    namespace: Some("fastwaf-system".into()),
                },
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
        assert_eq!(ids, ["strapi-0001", "strapi-0002"]);
        for p in &ir.virtual_patches {
            assert_eq!(p.expires, None);
            assert_eq!(p.stage, PatchStage::Block);
            assert_eq!(p.rule.engine, RegexEngine::Linear);
            assert!(p.owner.as_deref().unwrap().starts_with("pack:strapi@"));
            assert!(p.rule.tags.contains(&"advisory/CVE-2026-27886".to_owned()));
        }
        assert!(ir.validate().iter().all(|d| !d.is_error()));
    }

    #[test]
    fn review_date_in_the_past_warns_and_keeps_the_rule() {
        let (ir, e, w) = run(&settings(None), "2031-01-01T00:00:00Z");
        assert!(e.is_empty());
        assert_eq!(ir.virtual_patches.len(), 2, "rules keep applying");
        assert_eq!(w.len(), 2);
        assert!(w.iter().all(|d| d.code == codes::POLICY_PACK_REVIEW_DUE));
        let st = pack_status(
            &settings(None),
            &[strapi()],
            &[],
            at("2031-01-01T00:00:00Z"),
        );
        assert_eq!(st[0].review_due, 2);
        assert_eq!(st[0].rules, 2);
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
        assert_eq!(ids, ["strapi-0001"]);
        assert_eq!(w[0].code, codes::POLICY_PACK_OVERRIDE_UNKNOWN);
        let st = pack_status(&s, &[strapi()], &[], at("2026-12-12T00:00:00Z"));
        assert_eq!((st[0].rules, st[0].disabled_rules), (1, 1));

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
            stage: Some(crate::crd::PatchStageSpec::Count),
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
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.stage == PatchStage::Block)
        );
        let st = pack_status(&s, &[], &[strapi()], at("2026-12-12T00:00:00Z"));
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].source, PackSourceStatus::Default);
        assert_eq!(st[0].rules, 2);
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
        assert_eq!(ids(&ir), ["strapi-0002"]);

        let (_, _, w) = run_defaults(&s, &[], &[]);
        assert_eq!(w.len(), 1, "an override of a pack that is not installed");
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
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.owner.as_deref() == Some("pack:strapi@2026.12.0"))
        );
        let st = pack_status(&s, &[strapi()], &[older], at("2026-12-12T00:00:00Z"));
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].source, PackSourceStatus::Explicit);
        assert_eq!(st[0].version, "2026.12.0");
    }

    #[test]
    fn inline_patch_with_an_installed_rule_id_is_left_out_without_failing() {
        let s = PolicySettings {
            virtual_patches: Some(vec![VirtualPatchSpec {
                id: "strapi-0001".into(),
                comment: "local copy in count".into(),
                stage: Some(crate::crd::PatchStageSpec::Count),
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
        assert_eq!(ids(&ir), ["strapi-0001", "strapi-0002"]);
        assert!(
            ir.virtual_patches
                .iter()
                .all(|p| p.stage == PatchStage::Block)
        );
    }
}
