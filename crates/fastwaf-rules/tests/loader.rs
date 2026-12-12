//! Loader tests: the base file, per-rule rejection with diagnostics, document limits.

mod common;

use common::doc;
use fastwaf_core::diag::codes;
use fastwaf_ir::{Family, MatchIr, Operator, RegexEngine, RuleSeverity};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

fn load(yaml: &str) -> fastwaf_rules::LoadedRuleSet {
    load_rule_set_yaml(yaml.as_bytes(), &LoadLimits::default()).expect("document loads")
}

fn load_err(yaml: &str, limits: &LoadLimits) -> &'static str {
    let e = load_rule_set_yaml(yaml.as_bytes(), limits).expect_err("document rejected");
    assert!(e.diagnostics[0].is_error());
    assert!(e.diagnostics[0].message.len() <= 256);
    e.diagnostics[0].code
}

const GOOD: &str = "  - id: \"ok-1\"\n    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {detect: sqli}\n";

#[test]
fn base_rule_file_loads_cleanly() {
    let loaded = load(BASE_RULES_YAML);
    assert!(loaded.diagnostics.is_empty(), "{:?}", loaded.diagnostics);
    let rs = &loaded.rule_set;
    assert_eq!(rs.name, "fastwaf-base");
    assert_eq!(rs.version, "0.1.0");
    assert_eq!(rs.rules.len(), 15);
    assert!(rs.validate().is_empty());
    let ops: Vec<&str> = rs
        .rules
        .iter()
        .map(|r| match &r.r#match.op {
            Operator::Rx(_) => "rx",
            Operator::Pm(_) => "pm",
            Operator::Contains(_) => "contains",
            Operator::BeginsWith(_) => "beginsWith",
            Operator::EndsWith(_) => "endsWith",
            Operator::Eq(_) => "eq",
            Operator::Detect(_) => "detect",
            Operator::IpMatch(_) => "ipMatch",
            Operator::LengthGt(_) => "lengthGt",
            Operator::AllOf(_) => "allOf",
        })
        .collect();
    for op in fastwaf_rules::OPERATORS {
        assert!(ops.contains(&op), "base file lacks a {op} rule");
    }
}

#[test]
fn full_rule_shape() {
    let y = doc(
        "  - id: 942100\n    description: \"numeric id, all fields\"\n    family: sqli\n    paranoia: 2\n    severity: warning\n    targets: [query.values, \"headers.values:Referer\"]\n    transforms: [utf8ToUnicode, urlDecodeUni]\n    match: {rx: \"union.+select\", prefilter: [union]}\n    tags: [a, b]\n    engine: backtrack\n",
    );
    let loaded = load(&y);
    assert!(loaded.diagnostics.is_empty(), "{:?}", loaded.diagnostics);
    let r = &loaded.rule_set.rules[0];
    assert_eq!(r.id, "942100");
    assert_eq!(r.family, Family::Sqli);
    assert_eq!(r.paranoia, 2);
    assert_eq!(r.severity, RuleSeverity::Warning);
    assert_eq!(r.targets, vec!["query.values", "headers.values:Referer"]);
    assert_eq!(r.transforms, vec!["utf8ToUnicode", "urlDecodeUni"]);
    assert_eq!(
        r.r#match,
        MatchIr {
            op: Operator::Rx("union.+select".into()),
            prefilter: vec!["union".into()]
        }
    );
    assert_eq!(r.tags, vec!["a", "b"]);
    assert_eq!(r.engine, RegexEngine::Backtrack);
}

#[test]
fn defaults() {
    let loaded = load(&doc(GOOD));
    let r = &loaded.rule_set.rules[0];
    assert_eq!(r.paranoia, 1);
    assert!(r.transforms.is_empty());
    assert!(r.tags.is_empty());
    assert_eq!(r.engine, RegexEngine::Linear);
}

#[test]
fn bad_rules_are_rejected_and_the_rest_loads() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values, args]\n    match: {detect: sqli}\n",
            codes::RULE_UNKNOWN_TARGET,
            "/rules/0/targets/1",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [headers.names:x]\n    match: {detect: sqli}\n",
            codes::RULE_UNKNOWN_TARGET,
            "/rules/0/targets/0",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    transforms: [lowercase, urldecode]\n    match: {detect: sqli}\n",
            codes::RULE_UNKNOWN_TRANSFORM,
            "/rules/0/transforms/1",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: []}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: {rx: a}}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{not: {rx: a}}]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}, {not: {not: {rx: b}}}]}\n",
            codes::RULE_UNKNOWN_OPERATOR,
            "/rules/0/match/allOf/1/not/not",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}, {contains: b}]}\n",
            codes::RULE_UNKNOWN_OPERATOR,
            "/rules/0/match/allOf/1/contains",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a, pm: [b]}]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf/0",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: \"\"}]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf/0/rx",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}, {pm: []}]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf/1/pm",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}, {rx: b}, {rx: c}, {rx: d}, {rx: e}, {rx: f}, {rx: g}, {rx: h}, {rx: i}, {rx: j}, {rx: k}, {rx: l}, {rx: m}, {rx: n}, {rx: o}, {rx: p}, {rx: q}]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}], prefilter: [a]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/prefilter",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {allOf: [{rx: a}]}\n    engine: backtrack\n",
            codes::RULE_INVALID,
            "/rules/0/engine",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {validateByteRange: \"1-255\"}\n",
            codes::RULE_UNKNOWN_OPERATOR,
            "/rules/0/match/validateByteRange",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {rx: a, pm: [b]}\n",
            codes::RULE_INVALID,
            "/rules/0/match",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {prefilter: [a]}\n",
            codes::RULE_INVALID,
            "/rules/0/match",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n",
            codes::RULE_INVALID,
            "/rules/0/match",
        ),
        (
            "    family: sqli\n    paranoia: 5\n    severity: critical\n    targets: [query.values]\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/paranoia",
        ),
        (
            "    family: nosql\n    severity: critical\n    targets: [query.values]\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/family",
        ),
        (
            "    family: sqli\n    severity: fatal\n    targets: [query.values]\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/severity",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: []\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/targets",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    transform: [lowercase]\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/transform",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {pm: [a], prefilter: [a]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/prefilter",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    transforms: [utf8ToUnicode, urlDecodeUni, utf8ToUnicode]\n    match: {detect: sqli}\n",
            codes::RULE_INVALID,
            "/rules/0/transforms",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {ipMatch: [\"203.0.113.0/24\", \"not-an-ip\"]}\n",
            codes::RULE_INVALID,
            "/rules/0/match/ipMatch/1",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {lengthGt: -1}\n",
            codes::RULE_INVALID,
            "/rules/0/match/lengthGt",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {pm: []}\n",
            codes::RULE_INVALID,
            "/rules/0/match/pm",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {contains: x}\n    engine: backtrack\n",
            codes::RULE_INVALID,
            "/rules/0/engine",
        ),
        (
            "    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {rx: x}\n    engine: pcre\n",
            codes::RULE_INVALID,
            "/rules/0/engine",
        ),
    ];
    for (body, code, pointer) in cases {
        let y = doc(&format!("  - id: \"bad-1\"\n{body}{GOOD}"));
        let loaded = load(&y);
        assert_eq!(
            loaded.rule_set.rules.len(),
            1,
            "case {code} {pointer}: {:?}",
            loaded.diagnostics
        );
        assert_eq!(loaded.rule_set.rules[0].id, "ok-1");
        assert!(
            loaded
                .diagnostics
                .iter()
                .any(|d| d.code == *code && d.pointer.as_deref() == Some(*pointer) && d.is_error()),
            "case {code} {pointer}: {:?}",
            loaded.diagnostics
        );
        for d in &loaded.diagnostics {
            assert_eq!(d.source.as_deref(), Some("rules:test"));
        }
    }
}

#[test]
fn bad_ids_and_duplicates() {
    let y = doc(&format!(
        "  - id: \"has space\"\n    family: sqli\n    severity: critical\n    targets: [query.values]\n    match: {{detect: sqli}}\n{GOOD}{GOOD}"
    ));
    let loaded = load(&y);
    assert_eq!(loaded.rule_set.rules.len(), 1);
    assert_eq!(loaded.diagnostics.len(), 2);
    assert_eq!(
        loaded.diagnostics[0].pointer.as_deref(),
        Some("/rules/0/id")
    );
    assert_eq!(
        loaded.diagnostics[1].pointer.as_deref(),
        Some("/rules/2/id")
    );
}

#[test]
fn not_a_mapping_rule() {
    let loaded = load(&doc(&format!("  - just a string\n{GOOD}")));
    assert_eq!(loaded.rule_set.rules.len(), 1);
    assert_eq!(loaded.diagnostics[0].pointer.as_deref(), Some("/rules/0"));
}

#[test]
fn document_level_rejections() {
    let l = LoadLimits::default();
    assert_eq!(
        load_err(&doc(GOOD).replace("/v1", "/v2"), &l),
        codes::RULES_INVALID
    );
    assert_eq!(
        load_err(&doc(GOOD).replace("kind: RuleSet", "kind: Policy"), &l),
        codes::RULES_INVALID
    );
    assert_eq!(
        load_err(&doc(GOOD).replace("name: test", "name: Test_Set"), &l),
        codes::RULES_INVALID
    );
    assert_eq!(load_err("- a\n- b\n", &l), codes::RULES_INVALID);
    assert_eq!(load_err("{unclosed: [", &l), codes::RULES_INVALID);
    assert_eq!(
        load_err(
            "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {name: a}\nrules: {a: 1}\n",
            &l
        ),
        codes::RULES_INVALID
    );
    assert_eq!(
        load_err(
            "apiVersion: rules.fastwaf.franshub.io/v1\napiVersion: x\nkind: RuleSet\nmetadata: {name: a}\n",
            &l
        ),
        codes::RULES_INVALID
    );
    let small = LoadLimits {
        max_bytes: 64,
        ..LoadLimits::default()
    };
    assert_eq!(load_err(&doc(GOOD), &small), codes::RULES_TOO_LARGE);
    let shallow = LoadLimits {
        max_depth: 3,
        ..LoadLimits::default()
    };
    let code = load_err(&doc(GOOD), &shallow);
    assert!(
        code == codes::RULES_DEPTH || code == codes::RULES_INVALID,
        "{code}"
    );
    let few = LoadLimits {
        max_rules: 1,
        ..LoadLimits::default()
    };
    assert_eq!(
        load_err(&doc(&format!("{GOOD}{GOOD}")), &few),
        codes::RULES_NODES
    );
    let short = LoadLimits {
        max_string_bytes: 8,
        ..LoadLimits::default()
    };
    let code = load_err(&doc(GOOD), &short);
    assert!(
        code == codes::RULES_TOO_LARGE || code == codes::RULES_INVALID,
        "{code}"
    );
}

#[test]
fn alias_bomb_is_rejected() {
    let mut y = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..10 {
        let prev = i - 1;
        y.push_str(&format!(
            "a{i}: &a{i} [*a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}]\n"
        ));
    }
    let code = load_err(&y, &LoadLimits::default());
    assert!(
        code == codes::RULES_INVALID || code == codes::RULES_NODES,
        "{code}"
    );
}

#[test]
fn unknown_top_level_and_metadata_fields_warn() {
    let y = doc(GOOD)
        .replace("version: \"1\"", "version: \"1\", owner: me")
        .replace("kind: RuleSet\n", "kind: RuleSet\nspec: {}\n");
    let loaded = load(&y);
    assert_eq!(loaded.rule_set.rules.len(), 1);
    assert_eq!(loaded.diagnostics.len(), 2);
    assert!(loaded.diagnostics.iter().all(|d| !d.is_error()));
}

#[test]
fn empty_rule_list_is_fine() {
    let loaded = load(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {name: empty}\nrules: []\n",
    );
    assert!(loaded.rule_set.rules.is_empty());
    assert_eq!(loaded.rule_set.version, "");
}
