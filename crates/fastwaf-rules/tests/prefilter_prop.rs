//! Property: evaluation with Aho-Corasick prefilters equals evaluation of every rule through
//! the group `RegexSet` (prefilter off), over generated rule sets and generated requests.

use fastwaf_core::Findings;
use fastwaf_ir::{Family, MatchIr, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity};
use fastwaf_rules::{
    CompileLimits, CompiledRuleSet, Pair, RequestFields, RuleFilter, ScanBudget, ScanState,
    builtin_detectors,
};
use proptest::prelude::*;

const TOKENS: [&str; 10] = [
    "union", "select", "<script", "../", "cat", "abc", "xy", "%41", "Or", "1=1",
];
const TARGETS: [&str; 6] = [
    "query.values",
    "query.names",
    "headers.values",
    "headers.values:x-a",
    "body.freeText",
    "cookies.values",
];
const CHAINS: [&[&str]; 5] = [
    &[],
    &["lowercase"],
    &["urlDecode"],
    &["urlDecodeUni", "lowercase"],
    &["htmlEntityDecode", "compressWhitespace"],
];

#[derive(Clone, Debug)]
enum Piece {
    Lit(usize, bool),
    Class,
    Space,
    Digit,
    Alt(usize, usize),
    AnyOpt,
}

fn piece() -> impl Strategy<Value = Piece> {
    prop_oneof![
        3 => (0..TOKENS.len(), any::<bool>()).prop_map(|(i, ci)| Piece::Lit(i, ci)),
        1 => Just(Piece::Class),
        1 => Just(Piece::Space),
        1 => Just(Piece::Digit),
        1 => (0..TOKENS.len(), 0..TOKENS.len()).prop_map(|(a, b)| Piece::Alt(a, b)),
        1 => Just(Piece::AnyOpt),
    ]
}

fn render(p: &Piece) -> String {
    match p {
        Piece::Lit(i, false) => regex_syntax::escape(TOKENS[*i]),
        Piece::Lit(i, true) => format!("(?i:{})", regex_syntax::escape(TOKENS[*i])),
        Piece::Class => "[a-c]+".into(),
        Piece::Space => "\\s*".into(),
        Piece::Digit => "\\d".into(),
        Piece::Alt(a, b) => format!(
            "(?:{}|{})",
            regex_syntax::escape(TOKENS[*a]),
            regex_syntax::escape(TOKENS[*b])
        ),
        Piece::AnyOpt => ".?".into(),
    }
}

#[derive(Clone, Debug)]
struct GenRule {
    targets: Vec<usize>,
    chain: usize,
    op: GenOp,
}

#[derive(Clone, Debug)]
enum GenOp {
    Rx(Vec<Piece>, bool),
    Pm(Vec<usize>),
    Contains(usize),
}

fn gen_rule() -> impl Strategy<Value = GenRule> {
    let op = prop_oneof![
        6 => (prop::collection::vec(piece(), 1..4), any::<bool>()).prop_map(|(p, e)| GenOp::Rx(p, e)),
        1 => prop::collection::vec(0..TOKENS.len(), 1..3).prop_map(GenOp::Pm),
        1 => (0..TOKENS.len()).prop_map(GenOp::Contains),
    ];
    (
        prop::collection::vec(0..TARGETS.len(), 1..3),
        0..CHAINS.len(),
        op,
    )
        .prop_map(|(targets, chain, op)| GenRule { targets, chain, op })
}

fn to_ir(rules: &[GenRule]) -> RuleSet {
    let rules = rules
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let r#match = match &g.op {
                GenOp::Rx(pieces, explicit) => {
                    let pattern: String = pieces.iter().map(render).collect();
                    let prefilter = match (explicit, pieces.first()) {
                        (true, Some(Piece::Lit(t, _))) => vec![TOKENS[*t].to_owned()],
                        _ => Vec::new(),
                    };
                    MatchIr {
                        op: Operator::Rx(pattern),
                        prefilter,
                    }
                }
                GenOp::Pm(list) => MatchIr {
                    op: Operator::Pm(list.iter().map(|t| TOKENS[*t].to_owned()).collect()),
                    prefilter: Vec::new(),
                },
                GenOp::Contains(t) => MatchIr {
                    op: Operator::Contains(TOKENS[*t].to_owned()),
                    prefilter: Vec::new(),
                },
            };
            RuleIr {
                id: format!("g{i}"),
                family: Family::Custom,
                paranoia: 1,
                severity: RuleSeverity::Critical,
                targets: g.targets.iter().map(|t| TARGETS[*t].to_owned()).collect(),
                transforms: CHAINS[g.chain].iter().map(|s| (*s).to_owned()).collect(),
                r#match,
                tags: Vec::new(),
                engine: RegexEngine::Linear,
            }
        })
        .collect();
    RuleSet {
        name: "prop".into(),
        version: "1".into(),
        rules,
    }
}

fn text() -> impl Strategy<Value = Vec<u8>> {
    let frag = prop_oneof![
        4 => (0..TOKENS.len()).prop_map(|i| TOKENS[i].as_bytes().to_vec()),
        2 => prop::sample::select(vec![
            b" ".to_vec(), b"  ".to_vec(), b"\t".to_vec(), b"+".to_vec(), b"%20".to_vec(),
            b"&lt;".to_vec(), b"UNION".to_vec(), b"SeLeCt".to_vec(), b"7".to_vec(), b"b".to_vec(),
            b"%3Cscript".to_vec(), b"\xff".to_vec(), b"\xc3\xa9".to_vec(),
        ]),
        2 => prop::collection::vec(any::<u8>(), 0..3),
    ];
    prop::collection::vec(frag, 0..6).prop_map(|v| v.concat())
}

fn pairs() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
    prop::collection::vec((text(), text()), 0..4)
}

fn compile(rs: &RuleSet, prefilter: bool) -> CompiledRuleSet {
    let limits = CompileLimits {
        prefilter,
        ..CompileLimits::default()
    };
    let out = CompiledRuleSet::compile(rs, &builtin_detectors(), &limits).expect("compile");
    assert!(
        out.diagnostics.iter().all(|d| d
            .pointer
            .as_deref()
            .is_some_and(|p| p.ends_with("/match/prefilter"))
            && d.severity == fastwaf_core::Severity::Warning),
        "{:?}",
        out.diagnostics
    );
    out.rule_set
}

fn run(set: &CompiledRuleSet, fields: &RequestFields<'_>) -> Vec<fastwaf_core::Finding> {
    let sel = set.select(&RuleFilter::paranoia(4, 4));
    let mut out = Findings::new();
    set.evaluate(
        &sel,
        fields,
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
        &mut out,
    )
    .expect("evaluate");
    out.into_vec()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn prefiltered_equals_unfiltered(
        rules in prop::collection::vec(gen_rule(), 1..10),
        query in pairs(),
        headers in pairs(),
        cookies in pairs(),
        body in pairs(),
    ) {
        let rs = to_ir(&rules);
        let with = compile(&rs, true);
        let without = compile(&rs, false);
        let conv = |v: &[(Vec<u8>, Vec<u8>)]| -> Vec<(Vec<u8>, Vec<u8>)> { v.to_vec() };
        let mut headers = conv(&headers);
        if let Some(h) = headers.first_mut() {
            h.0 = b"x-a".to_vec();
        }
        let q: Vec<Pair<'_>> = query.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let h: Vec<Pair<'_>> = headers.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let c: Vec<Pair<'_>> = cookies.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let b: Vec<Pair<'_>> = body.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let fields = RequestFields {
            query: &q,
            headers: &h,
            cookies: &c,
            body_free_text: &b,
            ..RequestFields::default()
        };
        prop_assert_eq!(run(&with, &fields), run(&without, &fields));
    }
}

#[test]
fn prefilter_is_actually_used() {
    let rs = to_ir(&[
        GenRule {
            targets: vec![0],
            chain: 0,
            op: GenOp::Rx(vec![Piece::Lit(0, false), Piece::Space], false),
        },
        GenRule {
            targets: vec![0],
            chain: 0,
            op: GenOp::Rx(vec![Piece::Space, Piece::Digit], false),
        },
    ]);
    let with = compile(&rs, true);
    let q = [Pair::new(b"a", b"nothing here")];
    let fields = RequestFields {
        query: &q,
        ..RequestFields::default()
    };
    let sel = with.select(&RuleFilter::paranoia(1, 1));
    let mut budget = ScanBudget::unlimited();
    let mut out = Findings::new();
    with.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out)
        .unwrap();
    assert_eq!(
        budget.regex_calls(),
        1,
        "only the RegexSet for the literal-free rule runs"
    );
    let without = compile(&rs, false);
    let mut budget2 = ScanBudget::unlimited();
    without
        .evaluate(
            &without.select(&RuleFilter::paranoia(1, 1)),
            &fields,
            &mut ScanState::new(),
            &mut budget2,
            &mut out,
        )
        .unwrap();
    assert_eq!(budget2.regex_calls(), 1);
    let q = [Pair::new(b"a", b"union x")];
    let fields = RequestFields {
        query: &q,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::unlimited();
    let mut out = Findings::new();
    with.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out)
        .unwrap();
    assert_eq!(budget.regex_calls(), 2);
    assert_eq!(out.len(), 1);
}

#[test]
fn generated_cases_do_match() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let strat = (prop::collection::vec(gen_rule(), 1..10), pairs());
    let mut with_findings = 0;
    let mut prefiltered_rules = 0;
    for _ in 0..200 {
        let (rules, query) = strat.new_tree(&mut runner).unwrap().current();
        prefiltered_rules += rules
            .iter()
            .filter(
                |r| matches!(&r.op, GenOp::Rx(p, _) if matches!(p.first(), Some(Piece::Lit(..)))),
            )
            .count();
        let rs = to_ir(&rules);
        let set = compile(&rs, true);
        let q: Vec<Pair<'_>> = query.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let fields = RequestFields {
            query: &q,
            body_free_text: &q,
            cookies: &q,
            ..RequestFields::default()
        };
        if !run(&set, &fields).is_empty() {
            with_findings += 1;
        }
    }
    assert!(
        with_findings > 40,
        "only {with_findings}/200 generated cases matched"
    );
    assert!(prefiltered_rules > 100);
}
