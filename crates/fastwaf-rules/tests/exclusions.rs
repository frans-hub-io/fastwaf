//! Exclusions asked while the rules run.

mod common;

use common::{compile_yaml, rule};
use fastwaf_core::{Finding, Findings};
use fastwaf_rules::{
    BudgetLimit, CompiledRuleSet, EvalError, FieldExclusions, FieldHit, Pair, RequestFields,
    RuleFilter, ScanBudget, ScanState, Suppressed,
};

/// Suppresses matches in the fields whose name starts with `note`.
struct Notes {
    everywhere: bool,
}

impl FieldExclusions for Notes {
    fn suppressed(&self, hit: &FieldHit<'_>) -> Option<Suppressed<'_>> {
        hit.field
            .is_some_and(|f| f.starts_with("note"))
            .then_some(Suppressed {
                label: "notes",
                everywhere: self.everywhere,
            })
    }
}

fn rules() -> CompiledRuleSet {
    compile_yaml(&format!(
        "{}{}",
        rule("c1", "[query.values]", "[lowercase]", "{contains: evil}"),
        rule("r1", "[query.values]", "[]", "{rx: \"[0-9]{3}\"}"),
    ))
}

fn run(
    set: &CompiledRuleSet,
    query: &[Pair<'_>],
    exclusions: Option<&dyn FieldExclusions>,
    state: &mut ScanState,
    budget: &mut ScanBudget,
) -> (Vec<Finding>, Result<(), EvalError>) {
    let sel = set.select(&RuleFilter::paranoia(1, 1));
    let fields = RequestFields {
        query,
        ..RequestFields::default()
    };
    let mut out = Findings::new();
    let r = set.evaluate_with(&sel, &fields, exclusions, state, budget, &mut out);
    (out.into_vec(), r)
}

fn list(found: &[Finding]) -> Vec<(&str, &str, bool)> {
    found
        .iter()
        .map(|f| {
            (
                f.rule.as_deref().unwrap_or_default(),
                f.field.as_deref().unwrap_or_default(),
                f.excluded_by.is_some(),
            )
        })
        .collect()
}

#[test]
fn a_suppressed_match_does_not_end_the_rule() {
    let set = rules();
    let q = [
        Pair::new(b"note", b"evil"),
        Pair::new(b"note2", b"evil"),
        Pair::new(b"a", b"evil"),
        Pair::new(b"b", b"evil 123"),
    ];
    let (found, r) = run(
        &set,
        &q,
        Some(&Notes { everywhere: false }),
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
    );
    r.unwrap();
    assert_eq!(
        list(&found),
        [("c1", "note", true), ("c1", "a", false), ("r1", "b", false)]
    );
    let (found, _) = run(
        &set,
        &q,
        Some(&Notes { everywhere: true }),
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
    );
    assert_eq!(list(&found), [("c1", "note", true), ("r1", "b", false)]);
    let (found, _) = run(
        &set,
        &q,
        None,
        &mut ScanState::new(),
        &mut ScanBudget::unlimited(),
    );
    assert_eq!(list(&found), [("c1", "note", false), ("r1", "b", false)]);
}

#[test]
fn a_rule_reports_one_suppressed_match_over_several_calls() {
    let set = rules();
    let mut state = ScanState::new();
    let x = Notes { everywhere: false };
    let mut all = Vec::new();
    for q in [
        [Pair::new(b"note", b"evil")],
        [Pair::new(b"note", b"evil")],
        [Pair::new(b"a", b"evil")],
        [Pair::new(b"b", b"evil")],
    ] {
        all.extend(run(&set, &q, Some(&x), &mut state, &mut ScanBudget::unlimited()).0);
    }
    assert_eq!(list(&all), [("c1", "note", true), ("c1", "a", false)]);
    state.unfire(&set, "c1");
    let q = [Pair::new(b"b", b"evil")];
    let (found, _) = run(&set, &q, Some(&x), &mut state, &mut ScanBudget::unlimited());
    assert_eq!(list(&found), [("c1", "b", false)]);
}

#[test]
fn suppressed_matches_are_charged() {
    let set = rules();
    let q: Vec<Pair<'_>> = (0..1000).map(|_| Pair::new(b"note", b"evil")).collect();
    let x = Notes { everywhere: false };
    let mut plain = ScanBudget::unlimited();
    run(&set, &q, None, &mut ScanState::new(), &mut plain)
        .1
        .unwrap();
    let mut asked = ScanBudget::unlimited();
    run(&set, &q, Some(&x), &mut ScanState::new(), &mut asked)
        .1
        .unwrap();
    assert!(
        asked.bytes_scanned() >= plain.bytes_scanned() + 64 * 1000,
        "{} {}",
        asked.bytes_scanned(),
        plain.bytes_scanned()
    );
    let mut small = ScanBudget::new(20_000, u64::MAX);
    let (_, r) = run(&set, &q, Some(&x), &mut ScanState::new(), &mut small);
    assert_eq!(r, Err(EvalError::BudgetExceeded));
    assert_eq!(small.exhausted_by(), Some(BudgetLimit::Bytes));
}
