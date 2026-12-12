//! ReDoS: a classic catastrophic pattern stays linear under `engine: linear`; under
//! `engine: backtrack` it hits the backtrack limit, which counts as "no match" for that rule and
//! field and is recorded in the scan state; it never fails the evaluation.

mod common;

use std::time::{Duration, Instant};

use common::{compile_yaml, rule};
use fastwaf_core::Findings;
use fastwaf_rules::{EvalError, Pair, RequestFields, RuleFilter, ScanBudget, ScanState};

fn eval_one(
    set: &fastwaf_rules::CompiledRuleSet,
    value: &[u8],
) -> (Result<(), EvalError>, Findings, Duration) {
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let query = [Pair::new(b"q", value)];
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut out = Findings::new();
    let start = Instant::now();
    let r = set.evaluate(
        &sel,
        &fields,
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
        &mut out,
    );
    (r, out, start.elapsed())
}

fn attack(n: usize) -> Vec<u8> {
    let mut v = vec![b'a'; n];
    v.push(b'!');
    v
}

#[test]
fn catastrophic_pattern_is_linear_under_the_linear_engine() {
    for pattern in ["^(a+)+$", "^(a|a)+$", "^(a|aa)+$", "^(\\\\w+\\\\s?)*$"] {
        let set = compile_yaml(&rule(
            "lin",
            "[query.values]",
            "[]",
            &format!("{{rx: \"{pattern}\"}}"),
        ));
        let (r, out, _) = eval_one(&set, &attack(30));
        assert!(r.is_ok() && out.is_empty(), "{pattern}");
        let (_, _, small) = eval_one(&set, &attack(20_000));
        let (r, out, big) = eval_one(&set, &attack(200_000));
        assert!(r.is_ok() && out.is_empty());
        let (_, ok, _) = eval_one(&set, &vec![b'a'; 1000]);
        assert_eq!(ok.len(), 1, "{pattern} matches a benign run");
        println!("{pattern}: 20k {small:?}, 200k {big:?}");
        assert!(
            big < small * 40 + Duration::from_millis(50),
            "{pattern}: 10x input took {big:?} vs {small:?}"
        );
        assert!(big < Duration::from_secs(2), "{pattern}: {big:?}");
    }
}

#[test]
fn catastrophic_pattern_hits_the_backtrack_limit_under_backtrack() {
    let y = format!(
        "{}    engine: backtrack\n",
        rule(
            "bt-redos",
            "[query.values]",
            "[]",
            "{rx: \"^(a|a)+\\\\1?$\"}"
        )
    );
    let set = compile_yaml(&y);
    let (r, out, _) = eval_one(&set, b"aaaa");
    assert!(r.is_ok());
    assert_eq!(out.len(), 1, "small benign input still matches");
    let (r, out, took) = eval_one(&set, &attack(40));
    assert_eq!(
        r,
        Ok(()),
        "a backtrack-limit hit is not an evaluation error"
    );
    assert!(out.is_empty());
    assert!(
        took < Duration::from_secs(2),
        "limit stops the search: {took:?}"
    );
    println!("backtrack limit hit after {took:?}");

    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let long = attack(40);
    let query = [Pair::new(b"a", &long), Pair::new(b"b", b"aaaa")];
    let mut state = ScanState::new();
    let mut out = Findings::new();
    set.evaluate(
        &sel,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
        &mut state,
        &mut ScanBudget::unlimited(),
        &mut out,
    )
    .unwrap();
    assert_eq!(state.backtrack_limited(), ["bt-redos".to_owned()]);
    assert_eq!(out.len(), 1, "the rule still fires on the next field");
    assert_eq!(out.iter().next().unwrap().field.as_deref(), Some("b"));
    state.reset();
    assert!(state.backtrack_limited().is_empty());
}

#[test]
fn backtrack_engine_still_charges_the_budget() {
    let y = format!(
        "{}    engine: backtrack\n",
        rule("bt", "[query.values]", "[]", "{rx: \"(a)\\\\1\"}")
    );
    let set = compile_yaml(&y);
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let query = [Pair::new(b"q", b"xyz"), Pair::new(b"q", b"xyz")];
    let mut budget = ScanBudget::new(u64::MAX, 1);
    let r = set.evaluate(
        &sel,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
        &mut ScanState::new(),
        &mut budget,
        &mut Findings::new(),
    );
    assert_eq!(r, Err(EvalError::BudgetExceeded));
}
