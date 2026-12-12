//! The `allOf` operator: every element (`rx`, `pm`, `not`) must hold on the same transformed
//! value; linear engines only; prefilter from the first non-negated element; compile limits and
//! budget charging as for other operators. The property test checks `allOf([A, B])` against
//! "A matches and B matches" (and `allOf([A, not B])` against "A and not B") with A and B
//! compiled as separate rules, with and without prefilters.

mod common;

use common::{compile_yaml, compile_yaml_with, eval, ids, rule};
use fastwaf_core::Findings;
use fastwaf_core::diag::codes;
use fastwaf_ir::{
    AllOfItem, Family, MatchIr, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity,
};
use fastwaf_rules::{
    CompileLimits, CompiledRuleSet, Pair, RequestFields, RuleFilter, ScanBudget, ScanState,
    builtin_detectors,
};
use proptest::prelude::*;

fn sample_set() -> CompiledRuleSet {
    compile_yaml(
        &[
            rule(
                "rx-rx",
                "[query.values]",
                "[lowercase]",
                "{allOf: [{rx: \"union\\\\s+select\"}, {rx: \"from\\\\s+users\"}]}",
            ),
            rule(
                "rx-pm",
                "[query.values]",
                "[]",
                "{allOf: [{rx: \"\\\\$[0-9]\"}, {pm: [\"/\"]}, {rx: \"\\\\s\"}]}",
            ),
            rule(
                "neg",
                "[query.values]",
                "[]",
                "{allOf: [{rx: \"--\"}, {not: {rx: \"^[a-z0-9-]+$\"}}]}",
            ),
            rule(
                "neg-first",
                "[query.values]",
                "[]",
                "{allOf: [{not: {pm: [safe]}}, {pm: [EVIL]}]}",
            ),
            rule(
                "no-literal",
                "[query.values]",
                "[]",
                "{allOf: [{rx: \"[a-z]{3}[0-9]\"}, {rx: \"[x-z]\"}]}",
            ),
        ]
        .concat(),
    )
}

fn hits(set: &CompiledRuleSet, v: &[u8]) -> Vec<String> {
    let query = [Pair::new(b"q", v)];
    ids(&eval(
        set,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
    ))
}

#[test]
fn every_element_must_hold_on_the_same_value() {
    let set = sample_set();
    assert_eq!(hits(&set, b"1 UNION  SELECT name FROM users"), ["rx-rx"]);
    assert!(hits(&set, b"union select name").is_empty());
    assert!(hits(&set, b"from users").is_empty());
    let split = [
        Pair::new(b"a", b"union select x"),
        Pair::new(b"b", b"from users"),
    ];
    assert!(
        ids(&eval(
            &set,
            &RequestFields {
                query: &split,
                ..RequestFields::default()
            }
        ))
        .is_empty(),
        "elements matching different fields do not make a match"
    );
    assert_eq!(hits(&set, b"echo $1 /tmp"), ["rx-pm"]);
    assert!(hits(&set, b"echo$1/tmp").is_empty());
    assert!(hits(&set, b"echo $1 tmp").is_empty());
}

#[test]
fn negated_elements() {
    let set = sample_set();
    assert_eq!(hits(&set, b"1' --"), ["neg"]);
    assert!(
        hits(&set, b"my-slug--name").is_empty(),
        "the negated element suppresses the match"
    );
    assert_eq!(hits(&set, b"multi\nline--"), ["neg"]);
    assert_eq!(hits(&set, b"an evil value"), ["neg-first"]);
    assert!(
        hits(&set, b"a SAFE evil value").is_empty(),
        "pm is ASCII case-insensitive"
    );
}

#[test]
fn rules_without_a_required_literal_are_evaluated_directly() {
    let set = sample_set();
    assert_eq!(hits(&set, b"abc7 xyz"), ["no-literal"]);
    assert!(hits(&set, b"abc7").is_empty());
}

#[test]
fn elements_stop_at_the_first_failure_and_charge_the_budget() {
    let set = compile_yaml(&rule(
        "chain",
        "[query.values]",
        "[]",
        "{allOf: [{rx: \"b[0-9]\"}, {rx: \"x\"}, {pm: [yy]}, {rx: \"z\"}]}",
    ));
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let run = |v: &[u8]| {
        let query = [Pair::new(b"q", v)];
        let mut budget = ScanBudget::unlimited();
        let mut out = Findings::new();
        set.evaluate(
            &sel,
            &RequestFields {
                query: &query,
                ..RequestFields::default()
            },
            &mut ScanState::new(),
            &mut budget,
            &mut out,
        )
        .unwrap();
        (out.len(), budget.regex_calls())
    };
    assert_eq!(run(b"nothing"), (0, 0), "prefiltered out");
    assert_eq!(run(b"b only"), (0, 0), "prefiltered out");
    assert_eq!(run(b"b1 only"), (0, 2));
    assert_eq!(run(b"b1 x"), (0, 2), "pm elements are not regex calls");
    assert_eq!(run(b"b1 x yy"), (0, 3));
    assert_eq!(run(b"b1 x yy z"), (1, 3));
    let tight = |v: &[u8]| {
        let query = [Pair::new(b"q", v)];
        set.evaluate(
            &sel,
            &RequestFields {
                query: &query,
                ..RequestFields::default()
            },
            &mut ScanState::new(),
            &mut ScanBudget::new(u64::MAX, 1),
            &mut Findings::new(),
        )
    };
    assert!(tight(b"nothing").is_ok());
    assert_eq!(
        tight(b"b1 x"),
        Err(fastwaf_rules::EvalError::BudgetExceeded)
    );
}

#[test]
fn prefilter_comes_from_the_first_positive_element() {
    let y = rule(
        "pf",
        "[query.values]",
        "[]",
        "{allOf: [{not: {rx: \"^ok$\"}}, {rx: \"(?i)needle[0-9]\"}, {rx: \"[a-z]\"}]}",
    );
    let on = compile_yaml(&y);
    let (off, diags) = compile_yaml_with(
        &y,
        &CompileLimits {
            prefilter: false,
            ..CompileLimits::default()
        },
    );
    assert!(diags.is_empty());
    for v in [
        &b"NEEDLE7 a"[..],
        b"needle7",
        b"needle a",
        b"ok",
        b"x NeEdLe1",
    ] {
        assert_eq!(
            hits(&on, v),
            hits(&off, v),
            "{:?}",
            String::from_utf8_lossy(v)
        );
    }
    assert_eq!(hits(&on, b"x NeEdLe1"), ["pf"]);
}

fn ir_rule(id: &str, op: Operator) -> RuleIr {
    RuleIr {
        id: id.into(),
        family: Family::Custom,
        paranoia: 1,
        severity: RuleSeverity::Critical,
        targets: vec!["query.values".into()],
        transforms: vec![],
        r#match: MatchIr {
            op,
            prefilter: vec![],
        },
        tags: vec![],
        engine: RegexEngine::Linear,
    }
}

fn compile_ir(rules: Vec<RuleIr>, limits: &CompileLimits) -> fastwaf_rules::CompileOutput {
    CompiledRuleSet::compile(
        &RuleSet {
            name: "t".into(),
            version: "1".into(),
            rules,
        },
        &builtin_detectors(),
        limits,
    )
    .unwrap()
}

#[test]
fn compile_rejects_bad_all_of_lists() {
    let rx = |s: &str| AllOfItem::Rx(s.into());
    let not = |i: AllOfItem| AllOfItem::Not(Box::new(i));
    let cases: Vec<(Vec<AllOfItem>, &str, &str)> = vec![
        (vec![], codes::RULE_INVALID, "/rules/0/match/allOf"),
        (
            vec![not(rx("a"))],
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            vec![rx("a"), not(not(rx("b")))],
            codes::RULE_INVALID,
            "/rules/0/match/allOf/1/not",
        ),
        (
            vec![rx("a"), rx("(")],
            codes::RULE_REGEX_INVALID,
            "/rules/0/match/allOf/1/rx",
        ),
        (
            vec![rx("a"), rx("(?=x)")],
            codes::RULE_REGEX_INVALID,
            "/rules/0/match/allOf/1/rx",
        ),
        (
            vec![rx("a"), not(AllOfItem::Pm(vec![String::new()]))],
            codes::RULE_INVALID,
            "/rules/0/match/allOf/1/not/pm",
        ),
        (
            (0..17).map(|i| rx(&format!("a{i}"))).collect(),
            codes::RULE_INVALID,
            "/rules/0/match/allOf",
        ),
        (
            vec![rx("a"), rx("(?:\\w{100}){1000}")],
            codes::RULE_REGEX_TOO_LARGE,
            "/rules/0/match/allOf/1/rx",
        ),
        (
            vec![rx("a"), rx(&"a".repeat(64 * 1024 + 1))],
            codes::RULE_REGEX_TOO_LARGE,
            "/rules/0/match/allOf/1/rx",
        ),
    ];
    for (items, code, pointer) in cases {
        let out = compile_ir(
            vec![
                ir_rule("bad", Operator::AllOf(items)),
                ir_rule("good", Operator::Contains("x".into())),
            ],
            &CompileLimits::default(),
        );
        assert_eq!(out.rule_set.len(), 1, "{code} {pointer}");
        assert!(out.rule_set.rule("good").is_some());
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == code && d.pointer.as_deref() == Some(pointer)),
            "{code} {pointer}: {:?}",
            out.diagnostics
        );
    }
}

#[test]
fn compiled_memory_is_accounted() {
    let small = compile_ir(
        vec![ir_rule(
            "a",
            Operator::AllOf(vec![AllOfItem::Rx("a".into())]),
        )],
        &CompileLimits::default(),
    );
    let big = compile_ir(
        vec![ir_rule(
            "a",
            Operator::AllOf(vec![
                AllOfItem::Rx("a".into()),
                AllOfItem::Rx("[a-z]{50}[0-9]{20}".into()),
                AllOfItem::Pm((0..500).map(|i| format!("phrase{i}")).collect()),
            ]),
        )],
        &CompileLimits::default(),
    );
    assert!(big.diagnostics.is_empty(), "{:?}", big.diagnostics);
    assert!(
        big.rule_set.memory_usage() > small.rule_set.memory_usage() + 10_000,
        "{} vs {}",
        big.rule_set.memory_usage(),
        small.rule_set.memory_usage()
    );
    let tight = CompiledRuleSet::compile(
        &RuleSet {
            name: "t".into(),
            version: "1".into(),
            rules: vec![ir_rule(
                "a",
                Operator::AllOf(vec![
                    AllOfItem::Rx("a".into()),
                    AllOfItem::Rx("[a-z]{50}[0-9]{20}".into()),
                ]),
            )],
        },
        &builtin_detectors(),
        &CompileLimits {
            max_compiled_bytes: 1024,
            ..CompileLimits::default()
        },
    );
    assert!(
        tight.is_err(),
        "the whole-set size limit covers allOf matchers"
    );
}

const TOKENS: [&str; 8] = ["union", "select", "/", "$1", "--", "ab", "Or", "x"];

#[derive(Clone, Debug)]
enum Piece {
    Lit(usize, bool),
    Class,
    Space,
    Digit,
    AnyOpt,
    Anchor,
}

fn piece() -> impl Strategy<Value = Piece> {
    prop_oneof![
        4 => (0..TOKENS.len(), any::<bool>()).prop_map(|(i, ci)| Piece::Lit(i, ci)),
        1 => Just(Piece::Class),
        1 => Just(Piece::Space),
        1 => Just(Piece::Digit),
        1 => Just(Piece::AnyOpt),
        1 => Just(Piece::Anchor),
    ]
}

fn render(pieces: &[Piece]) -> String {
    pieces
        .iter()
        .map(|p| match p {
            Piece::Lit(i, false) => regex_syntax::escape(TOKENS[*i]),
            Piece::Lit(i, true) => format!("(?i:{})", regex_syntax::escape(TOKENS[*i])),
            Piece::Class => "[a-c]+".into(),
            Piece::Space => "\\s*".into(),
            Piece::Digit => "[0-9]".into(),
            Piece::AnyOpt => ".?".into(),
            Piece::Anchor => "(?m:^)".into(),
        })
        .collect()
}

#[derive(Clone, Debug)]
enum Elem {
    Rx(Vec<Piece>),
    Pm(Vec<usize>),
}

fn elem() -> impl Strategy<Value = Elem> {
    prop_oneof![
        3 => prop::collection::vec(piece(), 1..4).prop_map(Elem::Rx),
        1 => prop::collection::vec(0..TOKENS.len(), 1..3).prop_map(Elem::Pm),
    ]
}

fn item(e: &Elem) -> AllOfItem {
    match e {
        Elem::Rx(p) => AllOfItem::Rx(render(p)),
        Elem::Pm(l) => AllOfItem::Pm(l.iter().map(|i| TOKENS[*i].to_owned()).collect()),
    }
}

fn single(e: &Elem) -> Operator {
    match e {
        Elem::Rx(p) => Operator::Rx(render(p)),
        Elem::Pm(l) => Operator::Pm(l.iter().map(|i| TOKENS[*i].to_owned()).collect()),
    }
}

fn text() -> impl Strategy<Value = Vec<u8>> {
    let frag = prop_oneof![
        4 => (0..TOKENS.len()).prop_map(|i| TOKENS[i].as_bytes().to_vec()),
        2 => prop::sample::select(vec![
            b" ".to_vec(), b"\n".to_vec(), b"UNION".to_vec(), b"7".to_vec(), b"c".to_vec(),
            b"\xff".to_vec(), b"oR".to_vec(),
        ]),
        1 => prop::collection::vec(any::<u8>(), 0..3),
    ];
    prop::collection::vec(frag, 0..8).prop_map(|v| v.concat())
}

fn fired(set: &CompiledRuleSet, values: &[Vec<u8>]) -> Vec<Vec<String>> {
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    values
        .iter()
        .map(|v| {
            let query = [Pair::new(b"q", v)];
            let mut out = Findings::new();
            set.evaluate(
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
            let mut ids: Vec<String> = out.iter().filter_map(|f| f.rule.clone()).collect();
            ids.sort();
            ids
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn all_of_equals_the_conjunction(
        a in elem(),
        b in elem(),
        values in prop::collection::vec(text(), 1..6),
        prefilter in any::<bool>(),
    ) {
        let limits = CompileLimits { prefilter, ..CompileLimits::default() };
        let out = compile_ir(
            vec![
                ir_rule("a", single(&a)),
                ir_rule("b", single(&b)),
                ir_rule("ab", Operator::AllOf(vec![item(&a), item(&b)])),
                ir_rule("a-not-b", Operator::AllOf(vec![item(&a), AllOfItem::Not(Box::new(item(&b)))])),
                ir_rule("not-b-a", Operator::AllOf(vec![AllOfItem::Not(Box::new(item(&b))), item(&a)])),
            ],
            &limits,
        );
        prop_assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        for (v, ids) in values.iter().zip(fired(&out.rule_set, &values)) {
            let has = |id: &str| ids.iter().any(|i| i == id);
            let (ma, mb) = (has("a"), has("b"));
            prop_assert_eq!(has("ab"), ma && mb, "value {:?}", String::from_utf8_lossy(v));
            prop_assert_eq!(has("a-not-b"), ma && !mb, "value {:?}", String::from_utf8_lossy(v));
            prop_assert_eq!(has("not-b-a"), ma && !mb, "value {:?}", String::from_utf8_lossy(v));
        }
    }
}
