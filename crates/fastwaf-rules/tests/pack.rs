//! CVE rule pack loader: the shipped packs, the pack keys, and every construct packs reject
//! because it could silently unprotect a user (`expires`, `allow`, exclusions, target
//! exclusions, `engine: backtrack`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use fastwaf_ir::{Family, PatchStage, RuleSeverity};
use fastwaf_rules::{
    LoadLimits, LoadedPack, ReviewDate, load_rule_set_yaml, load_virtual_patch_pack_yaml,
};

fn pack(rules: &str) -> String {
    format!(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: VirtualPatchPack\nmetadata: {{name: demo, version: \"1\", product: Demo}}\nrules:\n{rules}"
    )
}

const RULE: &str = "  - id: demo-0001\n    advisories: [CVE-2026-00001]\n    reviewBy: \"2027-01-31\"\n    targets: [query.names]\n    match: {beginsWith: \"debug[\"}\n";

fn load(yaml: &str) -> LoadedPack {
    load_virtual_patch_pack_yaml(yaml.as_bytes(), &LoadLimits::default()).expect("document loads")
}

fn rule_error(extra: &str) -> String {
    let loaded = load(&pack(&format!("{RULE}{extra}")));
    assert!(loaded.pack.rules.is_empty(), "rule must be rejected");
    let e = loaded
        .diagnostics
        .iter()
        .find(|d| d.is_error())
        .expect("an error diagnostic");
    format!("{} {}", e.pointer.clone().unwrap_or_default(), e.message)
}

fn doc_error(yaml: &str) -> String {
    let e = load_virtual_patch_pack_yaml(yaml.as_bytes(), &LoadLimits::default())
        .expect_err("document rejected");
    e.diagnostics[0].message.clone()
}

fn cve_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/cve")
}

#[test]
fn shipped_packs_load_cleanly() {
    let mut seen = 0;
    for entry in std::fs::read_dir(cve_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let loaded = load_virtual_patch_pack_yaml(&bytes, &LoadLimits::default()).unwrap();
        assert!(
            loaded.diagnostics.is_empty(),
            "{}: {:?}",
            path.display(),
            loaded.diagnostics
        );
        let stem = path.file_stem().unwrap().to_str().unwrap();
        assert_eq!(loaded.pack.name, stem, "file name equals metadata.name");
        assert!(!loaded.pack.rules.is_empty());
        for r in &loaded.pack.rules {
            assert!(!r.advisories.is_empty());
            let patch = r.virtual_patch(&loaded.pack);
            assert_eq!(patch.expires, None);
        }
        seen += 1;
    }
    assert!(seen >= 1, "rules/cve holds at least one pack");
}

#[test]
fn pack_keys_and_defaults() {
    let loaded = load(&pack(&format!(
        "{RULE}  - id: demo-0002\n    advisories: [GHSA-aaaa-bbbb-cccc, vendor:2026-01]\n    reviewBy: \"2027-02-28\"\n    stage: count\n    affects: \"demo < 2.0\"\n    family: generic\n    severity: warning\n    targets: [query.raw]\n    transforms: [urlDecodeUni]\n    match: {{rx: \"x\\\\[y\"}}\n"
    )));
    assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
    let [a, b] = &loaded.pack.rules[..] else {
        panic!("two rules")
    };
    assert_eq!(a.stage, PatchStage::Block);
    assert_eq!(a.rule.family, Family::Custom);
    assert_eq!(a.rule.severity, RuleSeverity::Critical);
    assert_eq!(a.review_by, ReviewDate::parse("2027-01-31").unwrap());
    assert_eq!(b.stage, PatchStage::Count);
    assert_eq!(b.affects.as_deref(), Some("demo < 2.0"));
    assert_eq!(b.rule.family, Family::Generic);
    let patches = loaded
        .pack
        .virtual_patches(&BTreeSet::from(["demo-0001".to_owned()]));
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].id, "demo-0002");
    assert_eq!(patches[0].owner.as_deref(), Some("pack:demo@1"));
    assert!(patches[0].rule.tags.contains(&"pack/demo".to_owned()));
}

#[test]
fn expires_is_rejected() {
    let e = rule_error("    expires: \"2027-01-31T00:00:00Z\"\n");
    assert!(e.contains("/rules/0/expires"), "{e}");
    assert!(e.contains("do not expire"), "{e}");
    let e = doc_error(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: VirtualPatchPack\nmetadata: {name: demo, version: \"1\", product: Demo, expires: \"2027-01-01\"}\nrules: []\n",
    );
    assert!(e.contains("do not expire"), "{e}");
}

#[test]
fn allow_actions_are_rejected() {
    let e = rule_error("    action: allow\n");
    assert!(e.contains("/rules/0/action"), "{e}");
    assert!(e.contains("allow"), "{e}");
    let e = rule_error("    stage: allow\n");
    assert!(e.contains("/rules/0/stage"), "{e}");
}

#[test]
fn exclusions_are_rejected() {
    let e = rule_error("    exclusions: [{paths: [/]}]\n");
    assert!(e.contains("/rules/0/exclusions"), "{e}");
    let e = doc_error(&format!("{}exclusions: []\n", pack(RULE)));
    assert!(e.contains("exclusions are not allowed"), "{e}");
    let loaded = load(&pack(
        "  - id: demo-0001\n    advisories: [CVE-2026-00001]\n    reviewBy: \"2027-01-31\"\n    targets: [query.values, \"!query.values:token\"]\n    match: {contains: x}\n",
    ));
    assert!(loaded.pack.rules.is_empty());
    assert!(
        loaded
            .diagnostics
            .iter()
            .any(|d| d.message.contains("target exclusions")),
        "{:?}",
        loaded.diagnostics
    );
}

#[test]
fn backtrack_engine_is_rejected() {
    let e = rule_error("    engine: backtrack\n");
    assert!(e.contains("/rules/0/engine"), "{e}");
    let loaded = load(&pack(&format!("{RULE}    engine: linear\n")));
    assert!(
        loaded.is_clean(),
        "linear is fine: {:?}",
        loaded.diagnostics
    );
}

#[test]
fn review_date_advisories_and_ids_are_required() {
    let missing = load(&pack(
        "  - id: demo-0001\n    targets: [query.names]\n    match: {contains: x}\n",
    ));
    let msgs: Vec<String> = missing
        .diagnostics
        .iter()
        .map(|d| d.pointer.clone().unwrap_or_default())
        .collect();
    assert!(msgs.contains(&"/rules/0/advisories".to_owned()), "{msgs:?}");
    assert!(msgs.contains(&"/rules/0/reviewBy".to_owned()), "{msgs:?}");
    let bad_date = load(&pack(&RULE.replace("2027-01-31", "2027-02-30")));
    assert!(bad_date.pack.rules.is_empty());
    assert_eq!(
        bad_date.diagnostics[0].pointer.as_deref(),
        Some("/rules/0/reviewBy")
    );
    let wrong_prefix = load(&pack(
        "  - id: other-1\n    advisories: [CVE-2026-00001]\n    reviewBy: \"2027-01-31\"\n    targets: [query.names]\n    match: {contains: x}\n",
    ));
    assert!(wrong_prefix.pack.rules.is_empty());
    assert!(
        wrong_prefix.diagnostics[0]
            .message
            .contains("must start with \"demo-\"")
    );
    let dup = load(&pack(&format!("{RULE}{RULE}")));
    assert_eq!(dup.pack.rules.len(), 1);
    assert!(dup.diagnostics[0].message.contains("duplicate"));
}

#[test]
fn packs_and_rule_sets_do_not_mix() {
    let e = doc_error(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {name: demo}\nrules: []\n",
    );
    assert!(e.contains("signatures.ruleSetRefs"), "{e}");
    let shipped = std::fs::read(cve_dir().join("strapi.yaml")).unwrap();
    assert!(
        load_rule_set_yaml(&shipped, &LoadLimits::default()).is_err(),
        "a pack cannot load as a signature rule set"
    );
    let e = doc_error(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: VirtualPatchPack\nmetadata: {name: demo, version: \"1\"}\nrules: []\n",
    );
    assert!(e.contains("metadata.product"), "{e}");
}
