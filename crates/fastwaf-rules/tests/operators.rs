//! Operator, target and finding-shape tests, and compile-time rejections.

mod common;

use std::collections::BTreeSet;

use common::{compile_yaml, compile_yaml_with, eval, eval_with, ids, rule};
use fastwaf_core::diag::codes;
use fastwaf_core::{FindingKind, Findings, Location};
use fastwaf_ir::Family;
use fastwaf_rules::{
    CompileLimits, CompiledRuleSet, Pair, RequestFields, RuleFilter, ScanBudget, ScanState,
};

fn q(value: &[u8]) -> Vec<Pair<'_>> {
    vec![Pair::new(b"p", value)]
}

fn hit(set: &CompiledRuleSet, value: &[u8]) -> bool {
    let query = q(value);
    !eval(
        set,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
    )
    .is_empty()
}

fn table(m: &str, transforms: &str, cases: &[(&[u8], bool)]) {
    let set = compile_yaml(&rule("r1", "[query.values]", transforms, m));
    for (value, want) in cases {
        assert_eq!(
            hit(&set, value),
            *want,
            "{m} {transforms} on {:?}",
            String::from_utf8_lossy(value)
        );
    }
}

#[test]
fn rx() {
    table(
        "{rx: \"union\\\\s+select\"}",
        "[]",
        &[
            (b"1 union select 2", true),
            (b"1 UNION SELECT 2", false),
            (b"union\tselect", true),
            (b"unionselect", false),
            (b"", false),
            (b"\xff\xfeunion select", true),
        ],
    );
    table(
        "{rx: \"(?i)union\\\\s+select\"}",
        "[]",
        &[(b"1 UNION SELECT 2", true), (b"x", false)],
    );
    table(
        "{rx: \"union\\\\s+select\"}",
        "[urlDecodeUni, lowercase]",
        &[(b"1%20UNION%09SeLeCt", true), (b"1%20UNION", false)],
    );
    table(
        "{rx: \"^[0-9]+$\"}",
        "[]",
        &[(b"12345", true), (b"12a45", false), (b"", false)],
    );
    table(
        "{rx: \"(?-u:\\\\xff)\"}",
        "[]",
        &[(b"a\xffb", true), (b"ab", false)],
    );
}

#[test]
fn pm_is_ascii_case_insensitive() {
    table(
        "{pm: [sqlmap, nikto, \"nmap scripting engine\"]}",
        "[]",
        &[
            (b"sqlmap/1.7", true),
            (b"Mozilla Nikto", true),
            (b"NMAP Scripting Engine", true),
            (b"nmap engine", false),
            (b"", false),
        ],
    );
}

#[test]
fn contains_begins_ends_eq_are_case_sensitive() {
    table(
        "{contains: \"../\"}",
        "[]",
        &[(b"a/../b", true), (b"a/./b", false), (b"", false)],
    );
    table("{contains: \"\"}", "[]", &[(b"", true), (b"x", true)]);
    table(
        "{beginsWith: \"() {\"}",
        "[]",
        &[
            (b"() { :; }; echo", true),
            (b" () {", false),
            (b"()", false),
        ],
    );
    table(
        "{endsWith: \"/etc/passwd\"}",
        "[]",
        &[
            (b"../../etc/passwd", true),
            (b"/etc/passwd.bak", false),
            (b"/ETC/PASSWD", false),
        ],
    );
    table(
        "{eq: TRACE}",
        "[]",
        &[
            (b"TRACE", true),
            (b"trace", false),
            (b"TRACEX", false),
            (b"", false),
        ],
    );
    table("{eq: \"\"}", "[]", &[(b"", true), (b"a", false)]);
    table(
        "{eq: trace}",
        "[lowercase]",
        &[(b"TRACE", true), (b"TrAcE", true)],
    );
}

#[test]
fn length_gt() {
    table(
        "{lengthGt: 3}",
        "[]",
        &[(b"abcd", true), (b"abc", false), (b"", false)],
    );
    table("{lengthGt: 0}", "[]", &[(b"a", true), (b"", false)]);
    table(
        "{lengthGt: 3}",
        "[removeNulls]",
        &[(b"ab\x00\x00", false), (b"abcd", true)],
    );
}

#[test]
fn ip_match() {
    table(
        "{ipMatch: [\"203.0.113.0/24\", \"198.51.100.7\", \"2001:db8::/32\"]}",
        "[]",
        &[
            (b"203.0.113.9", true),
            (b" 203.0.113.9 ", true),
            (b"198.51.100.7", true),
            (b"198.51.100.8", false),
            (b"2001:db8::1", true),
            (b"::ffff:203.0.113.1", true),
            (b"2001:db9::1", false),
            (b"203.0.113.0/24", false),
            (b"not an ip", false),
            (b"\xff", false),
            (b"", false),
        ],
    );
}

#[test]
fn detect() {
    table(
        "{detect: sqli}",
        "[urlDecodeUni]",
        &[
            (b"1' OR '1'='1", true),
            (b"1%27%20OR%20%271%27%3D%271", true),
            (b"shoes size 42", false),
        ],
    );
    table(
        "{detect: xss}",
        "[urlDecodeUni, htmlEntityDecode]",
        &[
            (b"<script>alert(1)</script>", true),
            (b"&lt;img src=x onerror=alert(1)&gt;", true),
            (b"see https://example.com for details", false),
        ],
    );
}

#[test]
fn finding_shape_and_targets() {
    let set = compile_yaml(&format!(
        "{}{}{}{}",
        rule(
            "h1",
            "[\"headers.values:x-attack\"]",
            "[lowercase]",
            "{contains: evil}"
        ),
        rule(
            "n1",
            "[query.names, cookies.names]",
            "[]",
            "{contains: evil}"
        ),
        rule("s1", "[path.segments]", "[]", "{eq: admin}"),
        rule(
            "b1",
            "[body.freeText, body.names]",
            "[urlDecode]",
            "{contains: evil}"
        ),
    ));
    let headers = [
        Pair::new(b"x-other", b"EVIL"),
        Pair::new(b"x-attack", b"EVIL"),
    ];
    let query = [Pair::new(b"fine", b"evil"), Pair::new(b"evilname", b"ok")];
    let segs: [&[u8]; 3] = [b"api", b"admin", b"x"];
    let body_names = [Pair::new(b"/a/~1b", b"key")];
    let body_text = [Pair::new(b"/comment", b"%65vil")];
    let fields = RequestFields {
        headers: &headers,
        query: &query,
        path_segments: &segs,
        body_names: &body_names,
        body_free_text: &body_text,
        ..RequestFields::default()
    };
    let f = eval(&set, &fields);
    assert_eq!(ids(&f), vec!["s1", "n1", "h1", "b1"]);
    let s1 = &f[0];
    assert_eq!(s1.location, Location::Path);
    assert_eq!(s1.field.as_deref(), Some("1"));
    let n1 = &f[1];
    assert_eq!(n1.location, Location::Query);
    assert_eq!(n1.field.as_deref(), Some("evilname"));
    let h1 = &f[2];
    assert_eq!(h1.kind, FindingKind::Signature);
    assert_eq!(h1.location, Location::Header);
    assert_eq!(h1.field.as_deref(), Some("x-attack"));
    assert_eq!(h1.transforms, vec!["lowercase"]);
    assert_eq!(h1.family.as_deref(), Some("custom"));
    assert_eq!(h1.paranoia, Some(1));
    assert_eq!(h1.score, 5);
    assert!(h1.counted);
    assert_eq!(h1.excluded_by, None);
    let b1 = &f[3];
    assert_eq!(b1.location, Location::Body);
    assert_eq!(b1.field.as_deref(), Some("/comment"));
}

#[test]
fn scalar_targets_have_no_field_path() {
    let set = compile_yaml(&format!(
        "{}{}{}{}",
        rule("m", "[method]", "[]", "{eq: TRACE}"),
        rule("pr", "[path.raw]", "[urlDecode]", "{contains: \"..\"}"),
        rule("pn", "[path.normalized]", "[]", "{endsWith: \"/passwd\"}"),
        rule("br", "[body.raw]", "[]", "{contains: \"<?php\"}"),
    ));
    let fields = RequestFields {
        method: Some(b"TRACE"),
        path_raw: Some(b"/a/%2e%2e/b"),
        path_normalized: Some(b"/etc/passwd"),
        body_raw: Some(b"x <?php y"),
        ..RequestFields::default()
    };
    let f = eval(&set, &fields);
    assert_eq!(ids(&f), vec!["m", "pr", "pn", "br"]);
    assert!(f.iter().all(|x| x.field.is_none()));
    assert_eq!(f[0].location, Location::Method);
    assert_eq!(f[3].location, Location::Body);
}

#[test]
fn multipart_targets() {
    let set = compile_yaml(&format!(
        "{}{}",
        rule(
            "mf",
            "[multipart.filenames]",
            "[lowercase]",
            "{endsWith: \".php\"}"
        ),
        rule(
            "mh",
            "[multipart.partHeaders]",
            "[]",
            "{contains: \"script\"}"
        ),
    ));
    let files = [Pair::new(b"upload", b"shell.PHP")];
    let hdrs = [Pair::new(b"upload", b"content-type: text/script")];
    let f = eval(
        &set,
        &RequestFields {
            multipart_filenames: &files,
            multipart_part_headers: &hdrs,
            ..RequestFields::default()
        },
    );
    assert_eq!(ids(&f), vec!["mf", "mh"]);
    assert!(f.iter().all(|x| x.field.as_deref() == Some("upload")));
}

#[test]
fn paranoia_families_and_disabled_rules() {
    let y = "  - id: \"p1\"\n    family: sqli\n    paranoia: 1\n    severity: critical\n    targets: [query.values]\n    match: {contains: x}\n  - id: \"p2\"\n    family: xss\n    paranoia: 2\n    severity: error\n    targets: [query.values]\n    match: {contains: x}\n  - id: \"p3\"\n    family: rce\n    paranoia: 3\n    severity: warning\n    targets: [query.values]\n    match: {contains: x}\n  - id: \"p4\"\n    family: lfi\n    paranoia: 4\n    severity: notice\n    targets: [query.values]\n    match: {contains: x}\n";
    let set = compile_yaml(y);
    let query = q(b"x");
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let f = eval_with(&set, &RuleFilter::paranoia(1, 1), &fields);
    assert_eq!(ids(&f), vec!["p1"]);
    let f = eval_with(&set, &RuleFilter::paranoia(3, 2), &fields);
    assert_eq!(ids(&f), vec!["p1", "p2", "p3"]);
    let scores: Vec<(u32, bool)> = f.iter().map(|x| (x.score, x.counted)).collect();
    assert_eq!(scores, vec![(5, true), (4, true), (3, false)]);
    let mut findings = Findings::new();
    findings.extend(f);
    assert_eq!(findings.score(), 9);
    let f = eval_with(&set, &RuleFilter::paranoia(4, 4), &fields);
    assert_eq!(f.last().map(|x| x.score), Some(2));
    let mut filter = RuleFilter::paranoia(4, 4);
    filter.disabled_families = BTreeSet::from([Family::Xss]);
    filter.disabled_rules = BTreeSet::from(["p4".to_owned(), "nope".to_owned()]);
    let sel = set.select(&filter);
    assert_eq!(sel.unknown_disabled(), ["nope".to_owned()]);
    assert_eq!(sel.active_count(), 2);
    assert_eq!(ids(&eval_with(&set, &filter, &fields)), vec!["p1", "p3"]);

    let mut sig = fastwaf_ir::SignatureIr::with_rule_set(fastwaf_core::Digest::sha256(b"x"));
    sig.detection_pl = 2;
    sig.blocking_pl = 1;
    sig.families.insert(Family::Sqli, false);
    sig.families.insert(Family::Xss, true);
    let filter = RuleFilter::from_signature_ir(&sig);
    let f = eval_with(&set, &filter, &fields);
    assert_eq!(ids(&f), vec!["p2"]);
    assert!(!f[0].counted);
}

#[test]
fn disabling_an_id_also_disables_its_split_rule() {
    let y = "  - id: \"930110\"\n    family: lfi\n    paranoia: 1\n    severity: critical\n    targets: [query.values]\n    match: {contains: x}\n  - id: \"930110.full\"\n    family: lfi\n    paranoia: 1\n    severity: critical\n    targets: [query.values]\n    match: {contains: x}\n  - id: \"930111\"\n    family: lfi\n    paranoia: 1\n    severity: critical\n    targets: [query.values]\n    match: {contains: x}\n";
    let set = compile_yaml(y);
    let query = q(b"x");
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut filter = RuleFilter::paranoia(1, 1);
    assert_eq!(
        ids(&eval_with(&set, &filter, &fields)),
        vec!["930110", "930110.full", "930111"]
    );
    filter.disabled_rules = BTreeSet::from(["930110".to_owned()]);
    let sel = set.select(&filter);
    assert!(sel.unknown_disabled().is_empty());
    assert_eq!(ids(&eval_with(&set, &filter, &fields)), vec!["930111"]);
    filter.disabled_rules = BTreeSet::from(["930110.full".to_owned()]);
    assert_eq!(
        ids(&eval_with(&set, &filter, &fields)),
        vec!["930110", "930111"]
    );
    filter.disabled_rules = BTreeSet::from(["93011".to_owned()]);
    assert_eq!(eval_with(&set, &filter, &fields).len(), 3);
    assert_eq!(fastwaf_rules::split_base("930110.full"), Some("930110"));
    assert_eq!(fastwaf_rules::split_base(".full"), None);
    assert_eq!(fastwaf_rules::split_base("930110"), None);
}

#[test]
fn a_rule_fires_once_per_state_across_calls() {
    let set = compile_yaml(&rule(
        "r1",
        "[query.values, body.freeText]",
        "[]",
        "{contains: x}",
    ));
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let mut state = ScanState::new();
    let mut budget = ScanBudget::unlimited();
    let mut out = Findings::new();
    let query = [Pair::new(b"a", b"x"), Pair::new(b"b", b"x")];
    let head = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    set.evaluate(&sel, &head, &mut state, &mut budget, &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out.iter().next().unwrap().field.as_deref(), Some("a"));
    let body = [Pair::new(b"/c", b"x")];
    let body_fields = RequestFields {
        body_free_text: &body,
        ..RequestFields::default()
    };
    set.evaluate(&sel, &body_fields, &mut state, &mut budget, &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    state.reset();
    set.evaluate(&sel, &body_fields, &mut state, &mut budget, &mut out)
        .unwrap();
    assert_eq!(out.len(), 2);
}

#[test]
fn foreign_selection_selects_nothing() {
    let a = compile_yaml(&rule("r1", "[query.values]", "[]", "{contains: x}"));
    let b = compile_yaml(&rule("r1", "[query.values]", "[]", "{contains: x}"));
    let sel = b.select(&RuleFilter::paranoia(1, 1));
    let query = q(b"x");
    let mut out = Findings::new();
    a.evaluate(
        &sel,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
        &mut out,
    )
    .unwrap();
    assert!(out.is_empty());
}

#[test]
fn chain_with_none_reset() {
    let set = compile_yaml(&rule(
        "r1",
        "[query.values]",
        "[lowercase, none, urlDecode]",
        "{contains: ABC}",
    ));
    assert!(hit(&set, b"%41BC"));
    assert_eq!(set.rule("r1").unwrap().transforms, ["urlDecode"]);
}

#[test]
fn compile_rejections() {
    let cases = [
        (
            rule("x", "[query.values]", "[]", "{rx: \"(?<=a)b\"}"),
            codes::RULE_REGEX_INVALID,
        ),
        (
            rule("x", "[query.values]", "[]", "{rx: \"(a)\\\\1\"}"),
            codes::RULE_REGEX_INVALID,
        ),
        (
            rule("x", "[query.values]", "[]", "{rx: \"(unclosed\"}"),
            codes::RULE_REGEX_INVALID,
        ),
        (
            rule(
                "x",
                "[query.values]",
                "[]",
                "{rx: \"\\\\w{1000}\\\\w{1000}\"}",
            ),
            codes::RULE_REGEX_TOO_LARGE,
        ),
        (
            rule("x", "[query.values]", "[]", "{detect: graphql-schema}"),
            codes::RULE_UNKNOWN_DETECTOR,
        ),
    ];
    for (y, code) in cases {
        let ok = rule("ok", "[query.values]", "[]", "{contains: z}");
        let (set, diags) = compile_yaml_with(&format!("{y}{ok}"), &CompileLimits::default());
        assert_eq!(set.len(), 1, "{code}: {diags:?}");
        assert!(set.rule("ok").is_some());
        assert!(
            diags.iter().any(|d| d.code == code
                && d.is_error()
                && d.pointer.as_deref()
                    == Some(if code == codes::RULE_UNKNOWN_DETECTOR {
                        "/rules/0/match/detect"
                    } else {
                        "/rules/0/match/rx"
                    })),
            "{code}: {diags:?}"
        );
    }
}

#[test]
fn a_pattern_for_the_other_engine_says_so() {
    for (pattern, says) in [("a(?=b)", true), ("(a)\\\\1", true), ("(a", false)] {
        let y = rule(
            "r",
            "[query.values]",
            "[]",
            &format!("{{rx: \"{pattern}\"}}"),
        );
        let (set, diags) = compile_yaml_with(&y, &CompileLimits::default());
        assert!(set.is_empty());
        assert_eq!(diags[0].code, codes::RULE_REGEX_INVALID);
        let said = diags[0].message.contains("engine: backtrack");
        assert_eq!(said, says, "{pattern}: {}", diags[0]);
    }
}

#[test]
fn backtrack_allow_list() {
    let y = format!(
        "{}    engine: backtrack\n",
        rule("bt-1", "[query.values]", "[]", "{rx: \"(a)\\\\1\"}")
    );
    let (set, diags) = compile_yaml_with(&y, &CompileLimits::default());
    assert_eq!(set.len(), 1, "{diags:?}");
    assert!(hit(&set, b"xaay"));
    assert!(!hit(&set, b"xay"));
    let deny = CompileLimits {
        backtrack_allow_list: Some(BTreeSet::new()),
        ..CompileLimits::default()
    };
    let (set, diags) = compile_yaml_with(&y, &deny);
    assert!(set.is_empty());
    assert_eq!(diags[0].code, codes::RULE_BACKTRACK_NOT_LISTED);
    let allow = CompileLimits {
        backtrack_allow_list: Some(BTreeSet::from(["bt-1".to_owned()])),
        ..CompileLimits::default()
    };
    let (set, _) = compile_yaml_with(&y, &allow);
    assert_eq!(set.len(), 1);
}

#[test]
fn compiled_size_limit_rejects_the_set() {
    let loaded = fastwaf_rules::load_rule_set_yaml(
        fastwaf_rules::BASE_RULES_YAML.as_bytes(),
        &fastwaf_rules::LoadLimits::default(),
    )
    .unwrap();
    let full = CompiledRuleSet::compile(
        &loaded.rule_set,
        &fastwaf_rules::builtin_detectors(),
        &CompileLimits::default(),
    )
    .unwrap();
    assert!(full.diagnostics.is_empty(), "{:?}", full.diagnostics);
    assert_eq!(full.rule_set.len(), 15);
    let used = full.rule_set.memory_usage();
    assert!(used > 0);
    let tight = CompileLimits {
        max_compiled_bytes: used / 2,
        ..CompileLimits::default()
    };
    let err = CompiledRuleSet::compile(
        &loaded.rule_set,
        &fastwaf_rules::builtin_detectors(),
        &tight,
    )
    .unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == codes::RULE_SET_TOO_LARGE)
    );
    let few = CompileLimits {
        max_rules: 3,
        ..CompileLimits::default()
    };
    assert!(
        CompiledRuleSet::compile(&loaded.rule_set, &fastwaf_rules::builtin_detectors(), &few)
            .is_err()
    );
}

#[test]
fn ir_with_unknown_names_is_rejected_per_rule_at_compile() {
    let mut rs = fastwaf_ir::RuleSet {
        name: "ir".into(),
        version: "1".into(),
        rules: Vec::new(),
    };
    let base = fastwaf_ir::RuleIr {
        id: "a".into(),
        family: Family::Custom,
        paranoia: 1,
        severity: fastwaf_ir::RuleSeverity::Critical,
        targets: vec!["query.values".into()],
        transforms: vec![],
        r#match: fastwaf_ir::MatchIr {
            op: fastwaf_ir::Operator::Contains("x".into()),
            prefilter: vec![],
        },
        tags: vec![],
        engine: fastwaf_ir::RegexEngine::Linear,
    };
    let mut t = base.clone();
    t.id = "t".into();
    t.targets = vec!["ARGS".into()];
    let mut tr = base.clone();
    tr.id = "tr".into();
    tr.transforms = vec!["t:lowercase".into()];
    let mut pl = base.clone();
    pl.id = "pl".into();
    pl.paranoia = 0;
    rs.rules = vec![t, tr, pl, base.clone(), base];
    let out = CompiledRuleSet::compile(&rs, &[], &CompileLimits::default()).unwrap();
    assert_eq!(out.rule_set.len(), 1);
    let codes_seen: Vec<&str> = out.diagnostics.iter().map(|d| d.code).collect();
    assert_eq!(
        codes_seen,
        vec![
            codes::RULE_UNKNOWN_TARGET,
            codes::RULE_UNKNOWN_TRANSFORM,
            codes::RULE_INVALID,
            codes::RULE_INVALID
        ]
    );
}
