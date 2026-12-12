//! The hand-written base rule file: each rule fires on its attack, nothing fires on benign
//! traffic.

mod common;

use fastwaf_core::Findings;
use fastwaf_rules::{
    BASE_RULES_YAML, CompileLimits, CompiledRuleSet, LoadLimits, Pair, RequestFields, RuleFilter,
    ScanBudget, ScanState, builtin_detectors, load_rule_set_yaml,
};

fn base() -> CompiledRuleSet {
    let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default()).unwrap();
    let out = CompiledRuleSet::compile(
        &loaded.rule_set,
        &builtin_detectors(),
        &CompileLimits::default(),
    )
    .unwrap();
    assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    out.rule_set
}

fn run(set: &CompiledRuleSet, fields: &RequestFields<'_>) -> Vec<String> {
    let mut out = Findings::new();
    set.evaluate(
        &set.select(&RuleFilter::paranoia(2, 1)),
        fields,
        &mut ScanState::new(),
        &mut ScanBudget::from_cpu_budget_ms(50),
        &mut out,
    )
    .unwrap();
    let mut ids: Vec<String> = out.iter().filter_map(|f| f.rule.clone()).collect();
    ids.sort();
    ids
}

type Fields<'a> = Vec<(&'a [u8], &'a [u8])>;
type Case<'a> = (&'a str, Fields<'a>, Fields<'a>, Option<&'a [u8]>);

#[test]
fn each_rule_fires_on_its_attack() {
    let set = base();
    let long = "a".repeat(5000);
    let cases: Vec<Case<'_>> = vec![
        (
            "fw-100",
            vec![(b"id", b"1%27%20OR%20%271%27%3D%271")],
            vec![],
            None,
        ),
        (
            "fw-110",
            vec![(b"q", b"%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E")],
            vec![],
            None,
        ),
        ("fw-120", vec![(b"q", b"&lt;SCRIPT&gt;")], vec![], None),
        (
            "fw-130",
            vec![(b"q", b"x%20UNION/**/ALL%20SELECT%20pw")],
            vec![],
            None,
        ),
        (
            "fw-140",
            vec![],
            vec![(b"user-agent", b"sqlmap/1.7.2#stable")],
            None,
        ),
        ("fw-150", vec![(b"file", b"..%2f..%2fwww")], vec![], None),
        (
            "fw-160",
            vec![],
            vec![(b"x-anything", b"() { :; }; /bin/id")],
            None,
        ),
        ("fw-170", vec![(b"f", b"%2Fetc%2FPASSWD")], vec![], None),
        ("fw-180", vec![], vec![], Some(b"TRACE")),
        (
            "fw-190",
            vec![],
            vec![(b"x-real-ip", b"203.0.113.77")],
            None,
        ),
        ("fw-200", vec![(b"blob", long.as_bytes())], vec![], None),
        ("fw-210", vec![(b"q", b"a%01b")], vec![], None),
        (
            "fw-220",
            vec![(b"host", b"example.com;cat /etc/hosts")],
            vec![],
            None,
        ),
        ("fw-230", vec![(b"__PROTO__[admin]", b"1")], vec![], None),
    ];
    for (id, query, headers, method) in cases {
        let q: Vec<Pair<'_>> = query.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let h: Vec<Pair<'_>> = headers.iter().map(|(n, v)| Pair::new(n, v)).collect();
        let fields = RequestFields {
            method,
            query: &q,
            headers: &h,
            ..RequestFields::default()
        };
        let ids = run(&set, &fields);
        assert!(ids.contains(&id.to_owned()), "{id}: got {ids:?}");
    }
}

#[test]
fn benign_request_is_clean() {
    let set = base();
    let q = [
        Pair::new(b"q", b"rust web application firewall"),
        Pair::new(b"page", b"2"),
        Pair::new(b"sort", b"price-asc"),
        Pair::new(b"email", b"someone@example.com"),
    ];
    let h = [
        Pair::new(
            b"user-agent",
            b"Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
        ),
        Pair::new(b"referer", b"https://www.example.com/products?id=42"),
        Pair::new(
            b"accept",
            b"text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        ),
        Pair::new(b"x-real-ip", b"198.51.100.20"),
    ];
    let c = [Pair::new(b"session", b"k3vq7m2h5xw4n6p8r2t5y7z3ab")];
    let body = [
        Pair::new(b"/name", b"Jane O'Neil"),
        Pair::new(b"/comment", b"Great service, will order again. 5/5"),
    ];
    let segs: [&[u8]; 2] = [b"api", b"orders"];
    let fields = RequestFields {
        method: Some(b"POST"),
        path_raw: Some(b"/api/orders"),
        path_normalized: Some(b"/api/orders"),
        path_segments: &segs,
        query: &q,
        headers: &h,
        cookies: &c,
        body_free_text: &body,
        ..RequestFields::default()
    };
    assert_eq!(run(&set, &fields), Vec::<String>::new());
}
