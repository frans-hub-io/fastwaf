//! cargo-fuzz target: `cargo fuzz run rules_eval` from `crates/fastwaf-rules`.
//!
//! Splits arbitrary bytes into request fields and evaluates the base rule set on them under a
//! budget; also runs every transform and the YAML loader on the raw bytes. Any panic is a bug
//! (FW-R92); the checked invariants are the hot-path bounds: findings ≤ rules, transform
//! output ≤ its stated bound, field paths bounded.

#![no_main]

use std::sync::OnceLock;

use fastwaf_core::Findings;
use fastwaf_rules::{
    BASE_RULES_YAML, CompileLimits, CompiledRuleSet, LoadLimits, MAX_FIELD_PATH_BYTES, Pair,
    RequestFields, RuleFilter, RuleSelection, ScanBudget, ScanState, Transform,
    builtin_detectors, load_rule_set_yaml,
};
use libfuzzer_sys::fuzz_target;

fn compiled() -> &'static (CompiledRuleSet, RuleSelection) {
    static SET: OnceLock<(CompiledRuleSet, RuleSelection)> = OnceLock::new();
    SET.get_or_init(|| {
        let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
            .expect("base rules load");
        let set = CompiledRuleSet::compile(
            &loaded.rule_set,
            &builtin_detectors(),
            &CompileLimits::default(),
        )
        .expect("base rules compile")
        .rule_set;
        let sel = set.select(&RuleFilter::paranoia(4, 2));
        (set, sel)
    })
}

fuzz_target!(|data: &[u8]| {
    let (set, sel) = compiled();
    let chunks: Vec<&[u8]> = data.split(|b| *b == 0xFF).take(64).collect();
    let pairs: Vec<Pair<'_>> = chunks
        .chunks(2)
        .map(|c| Pair::new(c[0], c.get(1).copied().unwrap_or(b"")))
        .collect();
    let part = |k: usize| -> Vec<Pair<'_>> {
        pairs.iter().skip(k).step_by(6).copied().collect()
    };
    let (query, headers, cookies, names, text, files) =
        (part(0), part(1), part(2), part(3), part(4), part(5));
    let segments: Vec<&[u8]> = chunks.iter().take(8).copied().collect();
    let fields = RequestFields {
        method: chunks.first().copied(),
        path_raw: chunks.get(1).copied(),
        path_normalized: chunks.get(2).copied(),
        path_segments: &segments,
        query: &query,
        headers: &headers,
        cookies: &cookies,
        body_raw: Some(data),
        body_names: &names,
        body_free_text: &text,
        multipart_filenames: &files,
        multipart_part_headers: &files,
        client_ip: chunks.get(3).copied(),
        query_raw: chunks.get(4).copied(),
        uri_raw: chunks.get(5).copied(),
    };
    let mut state = ScanState::new();
    let mut budget = ScanBudget::new(1 << 24, 100_000);
    let mut out = Findings::new();
    let _ = set.evaluate(sel, &fields, &mut state, &mut budget, &mut out);
    assert!(out.len() <= set.len());
    for f in out.iter() {
        if let Some(p) = &f.field {
            assert!(p.len() <= 3 * MAX_FIELD_PATH_BYTES);
        }
    }

    for t in Transform::ALL {
        let mut o = Vec::new();
        if t.apply(data, &mut o) {
            assert!(o.len() <= t.max_output_len(data.len()), "{}", t.name());
        }
    }

    let _ = load_rule_set_yaml(data, &LoadLimits::default());
});
