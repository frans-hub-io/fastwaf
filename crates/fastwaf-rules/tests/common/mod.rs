#![allow(dead_code)]

use fastwaf_core::{Diagnostic, Finding, Findings};
use fastwaf_rules::{
    CompileLimits, CompiledRuleSet, LoadLimits, RequestFields, RuleFilter, ScanBudget, ScanState,
    builtin_detectors, load_rule_set_yaml,
};

pub fn doc(rules: &str) -> String {
    format!(
        "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {{name: test, version: \"1\"}}\nrules:\n{rules}"
    )
}

pub fn compile_yaml_with(
    rules: &str,
    limits: &CompileLimits,
) -> (CompiledRuleSet, Vec<Diagnostic>) {
    let loaded = load_rule_set_yaml(doc(rules).as_bytes(), &LoadLimits::default()).expect("load");
    let mut diags = loaded.diagnostics;
    let out =
        CompiledRuleSet::compile(&loaded.rule_set, &builtin_detectors(), limits).expect("compile");
    diags.extend(out.diagnostics);
    (out.rule_set, diags)
}

pub fn compile_yaml(rules: &str) -> CompiledRuleSet {
    let (set, diags) = compile_yaml_with(rules, &CompileLimits::default());
    assert!(diags.is_empty(), "{diags:?}");
    set
}

pub fn eval_with(
    set: &CompiledRuleSet,
    filter: &RuleFilter,
    fields: &RequestFields<'_>,
) -> Vec<Finding> {
    let sel = set.select(filter);
    let mut state = ScanState::new();
    let mut budget = ScanBudget::unlimited();
    let mut out = Findings::new();
    set.evaluate(&sel, fields, &mut state, &mut budget, &mut out)
        .expect("evaluate");
    out.into_vec()
}

pub fn eval(set: &CompiledRuleSet, fields: &RequestFields<'_>) -> Vec<Finding> {
    eval_with(set, &RuleFilter::paranoia(4, 4), fields)
}

pub fn ids(findings: &[Finding]) -> Vec<String> {
    findings.iter().filter_map(|f| f.rule.clone()).collect()
}

pub fn rule(id: &str, targets: &str, transforms: &str, m: &str) -> String {
    format!(
        "  - id: \"{id}\"\n    family: custom\n    severity: critical\n    targets: {targets}\n    transforms: {transforms}\n    match: {m}\n"
    )
}
