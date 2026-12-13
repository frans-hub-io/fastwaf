//! The embedded rule catalog covers every rule FastWAF ships, and every card is consistent with
//! its rule.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fastwaf_ir::{PatchStage, RuleIr};
use fastwaf_rules::catalog::{RULE_CATALOG_JSON, RuleCatalog};
use fastwaf_rules::crs::{CRS_V4_31_0_VERSION, load_crs_v4_31_0};
use fastwaf_rules::{
    BASE_RULES_YAML, LoadLimits, load_rule_set_yaml, load_virtual_patch_pack_yaml,
};
use serde_json::Value;

fn catalog() -> &'static RuleCatalog {
    RuleCatalog::embedded().expect("embedded catalog parses")
}

fn card(id: &str) -> &'static Value {
    catalog()
        .get(id)
        .unwrap_or_else(|| panic!("no catalog card for {id}"))
}

fn check_rule(r: &RuleIr, kind: &str) {
    let c = card(&r.id);
    assert_eq!(c["kind"], kind, "{}", r.id);
    assert_eq!(c["severity"], severity_name(r.severity), "{}", r.id);
    assert_eq!(c["score"], r.severity.score(), "{}", r.id);
    let tags: Vec<&str> = c["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(tags, r.tags, "{}", r.id);
    let targets: Vec<&str> = c["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(targets, r.targets, "{}", r.id);
    for key in ["summary", "danger", "title"] {
        assert!(
            c[key].as_str().is_some_and(|s| !s.trim().is_empty()),
            "{}: {key}",
            r.id
        );
    }
    assert!(
        !c["snippets"].as_array().unwrap().is_empty(),
        "{}: snippets",
        r.id
    );
}

fn severity_name(s: fastwaf_ir::RuleSeverity) -> &'static str {
    match s {
        fastwaf_ir::RuleSeverity::Critical => "critical",
        fastwaf_ir::RuleSeverity::Error => "error",
        fastwaf_ir::RuleSeverity::Warning => "warning",
        fastwaf_ir::RuleSeverity::Notice => "notice",
    }
}

fn cve_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/cve")
}

#[test]
fn every_crs_rule_has_a_card() {
    let loaded = load_crs_v4_31_0().unwrap();
    for r in &loaded.rule_set.rules {
        check_rule(r, "crs");
        let c = card(&r.id);
        assert_eq!(c["family"], r.family.as_str(), "{}", r.id);
        assert_eq!(c["paranoia"], r.paranoia, "{}", r.id);
        assert_eq!(c["source"]["version"], CRS_V4_31_0_VERSION, "{}", r.id);
        let up = &c["source"]["upstream"];
        assert!(
            up["file"].as_str().unwrap().starts_with("REQUEST-"),
            "{}",
            r.id
        );
        assert!(up["line"].as_u64().unwrap() > 0, "{}", r.id);
        let status = c["source"]["translation"]["status"].as_str().unwrap();
        assert!(matches!(status, "exact" | "differs"), "{}", r.id);
    }
}

#[test]
fn every_builtin_rule_has_a_card() {
    let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default()).unwrap();
    for r in &loaded.rule_set.rules {
        check_rule(r, "builtin");
        assert_eq!(card(&r.id)["paranoia"], r.paranoia, "{}", r.id);
    }
}

#[test]
fn every_pack_rule_has_a_card() {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(cve_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    for path in paths {
        let loaded =
            load_virtual_patch_pack_yaml(&std::fs::read(&path).unwrap(), &LoadLimits::default())
                .unwrap();
        let pack = &loaded.pack;
        assert!(
            catalog()
                .rule_sets()
                .iter()
                .any(|s| s["name"] == format!("cve/{}", pack.name).as_str()
                    && s["version"] == pack.version.as_str()),
            "rule set entry for pack {}",
            pack.name
        );
        for r in &pack.rules {
            check_rule(&r.rule, "virtualPatch");
            let c = card(&r.rule.id);
            assert_eq!(c["curated"], "rule", "{}: curated text", r.rule.id);
            let cve = &c["cve"];
            assert_eq!(cve["pack"], pack.name.as_str());
            assert_eq!(cve["packVersion"], pack.version.as_str());
            assert_eq!(cve["product"], pack.product.as_str());
            let stage = match r.stage {
                PatchStage::Block => "block",
                PatchStage::Count => "count",
            };
            assert_eq!(cve["stage"], stage, "{}", r.rule.id);
            let review = format!(
                "{:04}-{:02}-{:02}",
                r.review_by.year, r.review_by.month, r.review_by.day
            );
            assert_eq!(cve["reviewBy"], review.as_str(), "{}", r.rule.id);
            let ids: Vec<&str> = cve["advisories"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["id"].as_str().unwrap())
                .collect();
            assert_eq!(ids, r.advisories, "{}", r.rule.id);
            assert_eq!(cve["scope"].is_object(), r.scope.is_some(), "{}", r.rule.id);
        }
    }
}

#[test]
fn no_card_for_a_rule_that_does_not_exist() {
    let mut shipped: BTreeSet<String> = load_crs_v4_31_0()
        .unwrap()
        .rule_set
        .rules
        .into_iter()
        .map(|r| r.id)
        .collect();
    shipped.extend(
        load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
            .unwrap()
            .rule_set
            .rules
            .into_iter()
            .map(|r| r.id),
    );
    for e in std::fs::read_dir(cve_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("yaml") {
            let loaded =
                load_virtual_patch_pack_yaml(&std::fs::read(&p).unwrap(), &LoadLimits::default())
                    .unwrap();
            shipped.extend(loaded.pack.rules.into_iter().map(|r| r.rule.id));
        }
    }
    for id in catalog().ids() {
        let kind = card(id)["kind"].as_str().unwrap();
        match kind {
            "crs" | "builtin" | "virtualPatch" => {
                assert!(shipped.contains(id), "card {id} has no rule")
            }
            "openapi" => assert!(id.starts_with("openapi:"), "{id}"),
            "hard" => assert!(
                [
                    "protocol.",
                    "limit.",
                    "bodyLimits.",
                    "rateLimits.",
                    "staticRules."
                ]
                .iter()
                .any(|p| id.starts_with(p)),
                "{id}"
            ),
            other => panic!("card {id} has kind {other}"),
        }
    }
}

fn urls(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if (k == "url" || k == "upstreamUrl") && x.is_string() {
                    out.push(x.as_str().unwrap().to_owned());
                } else {
                    urls(x, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| urls(x, out)),
        _ => {}
    }
}

#[test]
fn links_are_well_formed() {
    let doc: Value = serde_json::from_str(RULE_CATALOG_JSON).unwrap();
    let mut all = Vec::new();
    urls(&doc, &mut all);
    assert!(all.len() > 500);
    for u in &all {
        let rest = u.strip_prefix("https://").unwrap_or_else(|| panic!("{u}"));
        let host = rest.split('/').next().unwrap();
        assert!(host.contains('.') && !host.is_empty(), "{u}");
        assert!(
            !u.bytes()
                .any(|b| b.is_ascii_whitespace() || b"\"'<>\\`".contains(&b)),
            "{u}"
        );
        assert!(u.matches('#').count() <= 1, "{u}");
        if let Some((_, frag)) = u.split_once("#L") {
            assert!(frag.parse::<u32>().is_ok_and(|n| n > 0), "{u}");
        }
    }
    for id in catalog().ids() {
        let c = card(id);
        if let Some(advisories) = c["cve"]["advisories"].as_array() {
            for a in advisories {
                let (id, url) = (a["id"].as_str().unwrap(), a["url"].as_str().unwrap());
                assert!(
                    url.ends_with(&id.to_ascii_lowercase()) || url.ends_with(id),
                    "{url}"
                );
            }
        }
        if let Some(up) = c["source"]["upstreamUrl"].as_str() {
            assert!(
                up.starts_with(
                    "https://github.com/coreruleset/coreruleset/blob/v4.31.0/rules/REQUEST-"
                ),
                "{up}"
            );
        }
    }
}

#[test]
fn named_hard_rules_use_the_shared_card() {
    let c = catalog();
    assert_eq!(
        c.get("rateLimits.per-client").unwrap()["id"],
        "rateLimits.*"
    );
    assert_eq!(
        c.get("staticRules.block-range").unwrap()["id"],
        "staticRules.*"
    );
    assert!(c.get("rateLimits.").is_none());
    let (cards, unknown) = c.lookup(&["942100", "942100", "no-such-rule"]);
    assert_eq!(cards.len(), 1);
    assert_eq!(unknown, vec!["no-such-rule".to_owned()]);
}

#[test]
fn source_lines_point_at_the_rule() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for id in catalog().ids() {
        let c = card(id);
        let (Some(file), Some(line)) = (c["source"]["file"].as_str(), c["source"]["line"].as_u64())
        else {
            continue;
        };
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let l = text.lines().nth(line as usize - 1).unwrap();
        let got = l
            .trim_start()
            .strip_prefix("- id:")
            .unwrap_or_else(|| panic!("{file}:{line} is not a rule start"))
            .trim()
            .trim_matches('"');
        assert_eq!(got, id, "{file}:{line}");
    }
}
