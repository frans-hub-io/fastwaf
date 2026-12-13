//! Budget accounting and exhaustion.

mod common;

use std::time::{Duration, Instant};

use common::{compile_yaml, rule};
use fastwaf_core::{Findings, InspectError, Reason};
use fastwaf_rules::{
    BudgetLimit, EvalError, Pair, RequestFields, RuleFilter, ScanBudget, ScanState,
};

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

fn spin(d: Duration) {
    let start = Instant::now();
    let mut x = 0u64;
    while start.elapsed() < d {
        x = std::hint::black_box(x.wrapping_add(1));
    }
}

/// A segment of `cpu_left` CPU time and `wall_left` wall time that starts now on this thread.
fn segment(cpu_left: Duration, wall_left: Duration) -> ScanBudget {
    ScanBudget::unlimited().with_segment(
        Instant::now(),
        fastwaf_rules::clock::thread_cpu_time(),
        cpu_left,
        wall_left,
    )
}

#[test]
fn segment_charges_cpu_time_not_time_spent_descheduled() {
    if fastwaf_rules::clock::thread_cpu_time().is_none() {
        return;
    }
    let mut b = segment(Duration::from_millis(20), Duration::from_secs(10));
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(80) {
        std::thread::sleep(Duration::from_millis(2));
        for _ in 0..16 {
            assert!(
                b.charge(1, 0).is_ok(),
                "a thread waiting for the CPU uses no budget"
            );
        }
    }
    assert!(b.check_time().is_ok());
    assert_eq!(b.exhausted_by(), None);
    let used = b.segment_cpu().expect("segment");
    assert!(
        used < Duration::from_millis(20),
        "charged the CPU time, not the time asleep: {used:?}"
    );
}

#[test]
fn short_segments_are_charged_their_wall_time() {
    let b = segment(Duration::from_millis(20), Duration::from_secs(10));
    let used = b.segment_cpu().expect("segment");
    assert!(used < ScanBudget::CPU_CLOCK_AFTER, "{used:?}");
    std::thread::sleep(Duration::from_millis(5));
    let used = b.segment_cpu().expect("segment");
    if fastwaf_rules::clock::thread_cpu_time().is_some() {
        assert!(
            used < Duration::from_millis(3),
            "asleep is not CPU: {used:?}"
        );
    }
    assert_eq!(ScanBudget::unlimited().segment_cpu(), None);
}

#[test]
fn segment_stops_cpu_expensive_work() {
    let mut b = segment(Duration::from_millis(20), Duration::from_secs(10));
    let start = Instant::now();
    let mut stopped = false;
    while start.elapsed() < Duration::from_secs(5) {
        spin(Duration::from_millis(1));
        if b.charge(1, 0).is_err() {
            stopped = true;
            break;
        }
    }
    assert!(stopped, "CPU-bound work hits the CPU limit");
    assert_eq!(b.exhausted_by(), Some(BudgetLimit::CpuTime));
    assert!(start.elapsed() < Duration::from_millis(500));
    assert!(b.charge(0, 0).is_err(), "stays exhausted");
}

#[test]
fn segment_wall_ceiling_is_the_safety_net() {
    let mut b = segment(Duration::from_secs(10), Duration::from_millis(30));
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(b.check_time(), Err(EvalError::BudgetExceeded));
    assert_eq!(b.exhausted_by(), Some(BudgetLimit::WallClock));
}

#[test]
fn byte_and_regex_limits_name_their_cause() {
    let mut b = ScanBudget::new(10, 10);
    assert!(b.charge(11, 0).is_err());
    assert_eq!(b.exhausted_by(), Some(BudgetLimit::Bytes));
    let mut b = ScanBudget::new(10, 10);
    assert!(b.charge(0, 11).is_err());
    assert_eq!(b.exhausted_by(), Some(BudgetLimit::RegexCalls));
}
