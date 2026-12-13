//! Throughput of the base rule file on 1 MiB of mixed benign fields.
//!
//! Run with `cargo test --release -p fastwaf-rules --test throughput -- --nocapture` to see
//! MB/s. The bound is generous so the test stays stable in debug builds and on busy machines;
//! it catches quadratic behaviour, not small regressions.

use std::time::{Duration, Instant};

use fastwaf_core::Findings;
use fastwaf_rules::{
    BASE_RULES_YAML, CompileLimits, CompiledRuleSet, LoadLimits, Pair, RequestFields, RuleFilter,
    ScanBudget, ScanState, builtin_detectors, load_rule_set_yaml,
};

const MIB: usize = 1024 * 1024;

fn fragments() -> Vec<&'static [u8]> {
    vec![
        b"John Smith",
        b"Springfield, 742 Evergreen Terrace",
        b"Great service, thanks! Will order again.",
        b"https://example.com/search?q=rust+waf&page=2",
        b"The quick brown fox jumps over the lazy dog.",
        b"<p>Hello <b>world</b></p>",
        b"price-asc",
        b"2026-12-12T10:00:00Z",
        b"caf\xc3\xa9 cr\xc3\xa8me br\xc3\xbbl\xc3\xa9e",
        b"%E2%82%AC%2050%20off",
        b"someone@example.com",
        b"k3vq7m2h5xw4n6p7r2t5y7z3ab",
    ]
}

struct Mixed {
    query: Vec<(Vec<u8>, Vec<u8>)>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    cookies: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<(Vec<u8>, Vec<u8>)>,
    total: usize,
}

fn mixed(len: usize) -> Mixed {
    let frags = fragments();
    let mut seed: u32 = 0x9e37_79b9;
    let mut next = move || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) as usize
    };
    let mut m = Mixed {
        query: Vec::new(),
        headers: vec![
            (
                b"user-agent".to_vec(),
                b"Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0".to_vec(),
            ),
            (
                b"referer".to_vec(),
                b"https://www.example.com/products?id=42".to_vec(),
            ),
            (
                b"accept".to_vec(),
                b"text/html,application/xhtml+xml;q=0.9".to_vec(),
            ),
            (b"x-real-ip".to_vec(), b"198.51.100.20".to_vec()),
        ],
        cookies: Vec::new(),
        body: Vec::new(),
        total: 0,
    };
    m.total = m.headers.iter().map(|(n, v)| n.len() + v.len()).sum();
    let mut i = 0usize;
    while m.total < len {
        let mut value = Vec::new();
        let parts = 1 + next() % 8;
        for _ in 0..parts {
            value.extend_from_slice(frags[next() % frags.len()]);
            value.push(b' ');
        }
        let name = format!("field{i}").into_bytes();
        m.total += name.len() + value.len();
        match next() % 4 {
            0 => m.query.push((name, value)),
            1 => m.cookies.push((name, value)),
            _ => m
                .body
                .push((format!("/items/{i}/note").into_bytes(), value)),
        }
        i += 1;
    }
    m
}

#[test]
fn base_rules_on_one_mib_of_mixed_fields() {
    let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default()).unwrap();
    let set = CompiledRuleSet::compile(
        &loaded.rule_set,
        &builtin_detectors(),
        &CompileLimits::default(),
    )
    .unwrap()
    .rule_set;
    let sel = set.select(&RuleFilter::paranoia(2, 1));
    let m = mixed(MIB);
    let conv = |v: &[(Vec<u8>, Vec<u8>)]| -> Vec<(Vec<u8>, Vec<u8>)> { v.to_vec() };
    let (q, h, c, b) = (
        conv(&m.query),
        conv(&m.headers),
        conv(&m.cookies),
        conv(&m.body),
    );
    let q: Vec<Pair<'_>> = q.iter().map(|(n, v)| Pair::new(n, v)).collect();
    let h: Vec<Pair<'_>> = h.iter().map(|(n, v)| Pair::new(n, v)).collect();
    let c: Vec<Pair<'_>> = c.iter().map(|(n, v)| Pair::new(n, v)).collect();
    let b: Vec<Pair<'_>> = b.iter().map(|(n, v)| Pair::new(n, v)).collect();
    let fields = RequestFields {
        method: Some(b"POST"),
        path_raw: Some(b"/api/orders"),
        path_normalized: Some(b"/api/orders"),
        query: &q,
        headers: &h,
        cookies: &c,
        body_free_text: &b,
        ..RequestFields::default()
    };
    let measure = |sel: &fastwaf_rules::RuleSelection| {
        let mut best = Duration::MAX;
        let mut state = ScanState::new();
        let mut scanned = 0;
        for _ in 0..3 {
            state.reset();
            let mut budget = ScanBudget::unlimited();
            let mut out = Findings::new();
            let start = Instant::now();
            set.evaluate(sel, &fields, &mut state, &mut budget, &mut out)
                .unwrap();
            best = best.min(start.elapsed());
            scanned = budget.bytes_scanned();
            assert!(out.is_empty(), "benign input matched: {:?}", out.into_vec());
        }
        (best, scanned)
    };
    let (best, scanned) = measure(&sel);
    let mut no_detectors = RuleFilter::paranoia(2, 1);
    no_detectors.disabled_rules = ["fw-100".to_owned(), "fw-110".to_owned()].into();
    let (best_nd, _) = measure(&set.select(&no_detectors));
    let mib = m.total as f64 / MIB as f64;
    println!(
        "fastwaf-base ({} rules, {} groups, {} KiB compiled): {} fields, {:.2} MiB in {:?} = {:.1} MiB/s; {} MiB charged to the budget",
        set.len(),
        set.group_count(),
        set.memory_usage() / 1024,
        q.len() + h.len() + c.len() + b.len(),
        mib,
        best,
        mib / best.as_secs_f64(),
        scanned / MIB as u64
    );
    println!(
        "without the libinjection rules fw-100/fw-110: {:?} = {:.1} MiB/s",
        best_nd,
        mib / best_nd.as_secs_f64()
    );
    assert!(best < Duration::from_secs(30), "{best:?}");
}
