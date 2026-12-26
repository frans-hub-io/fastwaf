//! A policy that arrives in a later snapshot shares the compiled rule set and positive model of
//! the policies that are already served.

mod common;

use std::sync::Arc;

use common::*;
use fastwaf_core::PluginRegistry;
use fastwaf_engine::{CompileLimits, CompiledPolicy};
use fastwaf_ir::{ApiModel, PolicyIr, RuleSet};
use fastwaf_snapshot::apply::build_snapshot;
use fastwaf_snapshot::{EngineSnapshot, ObjectKind};

fn snap(sequence: u64, max_headers: u32, version: &str) -> Snap {
    let (rules_d, rules_b) = bytes_of(&RuleSet {
        name: "crs".into(),
        version: version.into(),
        rules: vec![],
    });
    let (api_d, api_b) = bytes_of(&ApiModel::default());
    let policy = |max_headers| {
        let mut p = PolicyIr::with_defaults(rules_d);
        p.api = Some(api_d);
        p.limits.max_headers = max_headers;
        p
    };
    snapshot_from(
        1,
        sequence,
        policy(max_headers),
        policy(40),
        vec![
            (rules_d, ObjectKind::Ruleset, rules_b),
            (api_d, ObjectKind::ApiModel, api_b),
        ],
    )
}

fn build(s: &Snap, current: Option<&EngineSnapshot>, limits: &CompileLimits) -> EngineSnapshot {
    build_snapshot(
        &s.manifest,
        &s.objects,
        current,
        &PluginRegistry::new(),
        limits,
    )
    .unwrap()
}

fn shares(a: &CompiledPolicy, b: &CompiledPolicy) -> (bool, bool) {
    (
        Arc::ptr_eq(
            a.signatures.rule_set().unwrap(),
            b.signatures.rule_set().unwrap(),
        ),
        Arc::ptr_eq(a.api.as_ref().unwrap(), b.api.as_ref().unwrap()),
    )
}

#[test]
fn later_policies_share_what_is_compiled() {
    let limits = CompileLimits::default();
    let (a, b) = (snap(1, 50, "1"), snap(2, 51, "1"));
    assert_ne!(a.route, b.route);
    let first = build(&a, None, &limits);
    let second = build(&b, Some(&first), &limits);
    let (old, new) = (
        first.policy(&a.route).unwrap(),
        second.policy(&b.route).unwrap(),
    );
    assert_eq!(shares(old, new), (true, true));
    assert_eq!(
        new.warnings,
        build(&b, None, &limits).policy(&b.route).unwrap().warnings
    );
}

#[test]
fn another_rule_set_or_other_limits_are_compiled() {
    let limits = CompileLimits::default();
    let first = build(&snap(1, 50, "1"), None, &limits);
    let old = first.unmapped.clone();

    let changed = snap(2, 51, "2");
    let second = build(&changed, Some(&first), &limits);
    assert_eq!(
        shares(&old, second.policy(&changed.route).unwrap()),
        (false, true)
    );

    let other = CompileLimits {
        pattern_size_limit: limits.pattern_size_limit / 2,
        ..limits
    };
    let same = snap(2, 51, "1");
    let third = build(&same, Some(&first), &other);
    assert_eq!(
        shares(&old, third.policy(&same.route).unwrap()),
        (false, false)
    );
}

#[test]
fn a_rule_set_missing_from_the_manifest_is_still_an_error() {
    let limits = CompileLimits::default();
    let first = build(&snap(1, 50, "1"), None, &limits);
    let mut next = snap(2, 51, "1");
    next.manifest.objects.retain(|o| o.digest != next.rule_set);
    let manifest = next.manifest.clone().seal().unwrap();
    assert!(
        build_snapshot(
            &manifest,
            &next.objects,
            Some(&first),
            &PluginRegistry::new(),
            &limits
        )
        .is_err()
    );
}
