//! No panic on arbitrary input (FW-R92): the fuzz target's body as a property test.

use fastwaf_core::Findings;
use fastwaf_rules::{
    BASE_RULES_YAML, CompileLimits, CompiledRuleSet, LoadLimits, Pair, RequestFields, RuleFilter,
    ScanBudget, ScanState, builtin_detectors, load_rule_set_yaml,
};
use proptest::prelude::*;

fn base() -> CompiledRuleSet {
    let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default()).unwrap();
    CompiledRuleSet::compile(
        &loaded.rule_set,
        &builtin_detectors(),
        &CompileLimits::default(),
    )
    .unwrap()
    .rule_set
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_fields_never_panic(data in prop::collection::vec(any::<u8>(), 0..2048), budget in 0u64..20_000) {
        let set = base();
        let sel = set.select(&RuleFilter::paranoia(4, 2));
        let chunks: Vec<&[u8]> = data.split(|b| *b == 0xFF).take(64).collect();
        let pairs: Vec<Pair<'_>> = chunks
            .chunks(2)
            .map(|c| Pair::new(c[0], c.get(1).copied().unwrap_or(b"")))
            .collect();
        let fields = RequestFields {
            method: chunks.first().copied(),
            path_raw: chunks.get(1).copied(),
            path_normalized: chunks.get(2).copied(),
            path_segments: &chunks,
            query: &pairs,
            headers: &pairs,
            cookies: &pairs,
            body_raw: Some(&data),
            body_names: &pairs,
            body_free_text: &pairs,
            multipart_filenames: &pairs,
            multipart_part_headers: &pairs,
            client_ip: chunks.get(3).copied(),
            query_raw: chunks.get(4).copied(),
            uri_raw: chunks.get(5).copied(),
        };
        let mut out = Findings::new();
        let mut b = ScanBudget::new(budget, budget / 10);
        let r = set.evaluate(&sel, &fields, &mut ScanState::new(), &mut b, &mut out);
        prop_assert!(out.len() <= set.len());
        if r.is_err() {
            prop_assert!(b.is_exhausted());
        }
        let _ = load_rule_set_yaml(&data, &LoadLimits::default());
    }
}
