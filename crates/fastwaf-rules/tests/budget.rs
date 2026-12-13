//! Budget accounting and exhaustion.

mod common;

use std::time::{Duration, Instant};

use common::{compile_yaml, rule};
use fastwaf_core::{Findings, InspectError, Reason};
use fastwaf_rules::{EvalError, Pair, RequestFields, RuleFilter, ScanBudget, ScanState};

fn rules() -> fastwaf_rules::CompiledRuleSet {
    compile_yaml(&format!(
        "{}{}{}",
        rule("c1", "[query.values]", "[lowercase]", "{contains: evil}"),
        rule("r1", "[query.values]", "[]", "{rx: \"\\\\d{3}\"}"),
        rule("r2", "[query.values]", "[]", "{rx: \"union\\\\s+select\"}"),
    ))
}

#[test]
fn charges_bytes_and_regex_calls() {
    let set = rules();
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let query = [Pair::new(b"a", b"ABCDEFGH"), Pair::new(b"b", b"1x2")];
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::unlimited();
    let mut out = Findings::new();
    set.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out)
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(
        budget.regex_calls(),
        2,
        "one RegexSet call per field, r2 prefiltered away"
    );
    assert!(
        budget.bytes_scanned() >= 2 * (8 + 3),
        "{}",
        budget.bytes_scanned()
    );
    assert!(!budget.is_exhausted());

    // A value shorter than every rule of a group can match (`\d{3}`: 3 bytes) is not
    // scanned by that group, so it costs no regex call.
    let query = [Pair::new(b"a", b"ABCDEFGH"), Pair::new(b"b", b"12")];
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::unlimited();
    set.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out)
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(budget.regex_calls(), 1);
}

#[test]
fn byte_budget_exhaustion_stops_and_keeps_findings() {
    let set = rules();
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let big = vec![b'x'; 10_000];
    let query = [Pair::new(b"a", b"evil"), Pair::new(b"b", &big)];
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::new(1_000, u64::MAX);
    let mut out = Findings::new();
    let err = set
        .evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out)
        .unwrap_err();
    assert_eq!(err, EvalError::BudgetExceeded);
    assert_eq!(err.reason(), Reason::BudgetExceeded);
    assert_eq!(err.to_inspect_error(), InspectError::BudgetExceeded);
    assert_eq!(out.len(), 1, "finding from the first field is kept");
    assert!(budget.is_exhausted());
    assert_eq!(budget.charge(0, 0), Err(EvalError::BudgetExceeded));
}

#[test]
fn regex_call_budget_exhaustion() {
    let set = rules();
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let values: Vec<Vec<u8>> = (0..100).map(|i| format!("v{i}").into_bytes()).collect();
    let query: Vec<Pair<'_>> = values.iter().map(|v| Pair::new(b"k", v)).collect();
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::new(u64::MAX, 10);
    let mut out = Findings::new();
    assert_eq!(
        set.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out),
        Err(EvalError::BudgetExceeded)
    );
    assert_eq!(budget.regex_calls(), 11);
}

#[test]
fn deadline_exhaustion() {
    let set = rules();
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let values: Vec<Vec<u8>> = (0..200).map(|i| format!("v{i}").into_bytes()).collect();
    let query: Vec<Pair<'_>> = values.iter().map(|v| Pair::new(b"k", v)).collect();
    let fields = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let past = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let mut budget = ScanBudget::unlimited().with_deadline(past);
    let mut out = Findings::new();
    assert_eq!(
        set.evaluate(&sel, &fields, &mut ScanState::new(), &mut budget, &mut out),
        Err(EvalError::BudgetExceeded)
    );
}

#[test]
fn budget_is_shared_across_steps() {
    let set = rules();
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let v = vec![b'a'; 400];
    let query = [Pair::new(b"a", &v)];
    let head = RequestFields {
        query: &query,
        ..RequestFields::default()
    };
    let mut budget = ScanBudget::new(2_000, u64::MAX);
    let mut state = ScanState::new();
    let mut out = Findings::new();
    set.evaluate(&sel, &head, &mut state, &mut budget, &mut out)
        .unwrap();
    assert!(
        set.evaluate(&sel, &head, &mut state, &mut budget, &mut out)
            .is_err()
    );
}

#[test]
fn cpu_budget_mapping() {
    let mut b = ScanBudget::from_cpu_budget_ms(50);
    assert!(b.charge(50 * ScanBudget::BYTES_PER_MS, 0).is_ok());
    assert!(b.charge(1, 0).is_err());
    let mut b = ScanBudget::from_cpu_budget_ms(1);
    assert!(b.charge(0, ScanBudget::REGEX_CALLS_PER_MS).is_ok());
    assert!(b.charge(0, 1).is_err());
}
