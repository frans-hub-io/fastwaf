//! An evaluation ends soon after its time is over or it is cancelled, whatever part of the
//! engine is at work, and no field makes a pass cost more than its length explains. The limits
//! on time are wide: a slow machine must pass.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::{
    AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, Reason, RequestHead,
    RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::json::{JsonErrorKind, JsonLimits, JsonTokenizer};
use fastwaf_engine::schema::{
    CompiledSchemas, PatternLimits, PointerWriter, ValidatorConfig, ValidatorLimit, ValidatorState,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{
    PathMatchIr, PathMatchType, PatternId, PolicyIr, Schema, SchemaNode, StaticAction,
    StaticMatchIr, StaticRuleIr, StringC,
};
use fastwaf_rules::ScanBudget;

const MIB: usize = 1024 * 1024;
const JSON: &str = "application/json";
/// Far below what the inputs below would cost without a limit, far above what they need.
const SOON: Duration = Duration::from_secs(4);

fn policy(yaml: &str, tune: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let set = if yaml.is_empty() {
        fastwaf_rules::crs::load_crs_v4_31_0()
            .expect("crs")
            .rule_set
    } else {
        let doc = format!(
            "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {{name: test, version: \"1\"}}\nrules:\n{yaml}"
        );
        fastwaf_rules::load_rule_set_yaml(doc.as_bytes(), &fastwaf_rules::LoadLimits::default())
            .expect("rules")
            .rule_set
    };
    let mut store = ObjectStore::new();
    let rules = store.add_rule_set(set).unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    tune(&mut ir);
    let limits = CompileLimits::default();
    Arc::new(
        compile_policy(&ir, &store, &PluginRegistry::new(), &limits)
            .unwrap_or_else(|d| panic!("{d:?}")),
    )
}

fn wide_rule() -> String {
    "  - id: \"wide\"\n    family: custom\n    severity: critical\n    targets: [body.freeText]\n    transforms: []\n    match: {rx: \"[ab][a-z]{3000}[0-9]\"}\n".to_owned()
}

fn run(
    policy: &Arc<CompiledPolicy>,
    path: &str,
    media: &str,
    body: &[u8],
    cancel: Option<Arc<AtomicBool>>,
) -> (Verdict, Transaction, Duration) {
    run_with(policy, path, &[("content-type", media)], body, |tx| {
        if let Some(c) = cancel {
            tx.set_cancel(c);
        }
    })
}

fn run_with(
    policy: &Arc<CompiledPolicy>,
    path: &str,
    fields: &[(&str, &str)],
    body: &[u8],
    prepare: impl FnOnce(&mut Transaction),
) -> (Verdict, Transaction, Duration) {
    let mut headers = HeaderList::new();
    for (name, value) in fields {
        headers.push((*name).to_owned(), value.as_bytes().to_vec());
    }
    let head = RequestHead {
        method: b"POST",
        path_and_query: path.as_bytes(),
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    let mut tx = Transaction::new(
        Arc::clone(policy),
        TxMeta {
            request_id: RequestId::parse(b"req-1").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    prepare(&mut tx);
    let start = Instant::now();
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let took = start.elapsed();
    let Step::Done(v) = step else {
        panic!("no verdict");
    };
    (v, tx, took)
}

fn value(unit: &str) -> Vec<u8> {
    let v = unit.repeat((MIB - 1024) / unit.len());
    serde_json::to_vec(&serde_json::json!({ "c": v })).unwrap()
}

/// Text of `a` and `z` without a pattern in it, on which a wide regex keeps a different set of
/// positions alive at every byte. The digit is where the pattern cannot use it.
fn mixed(len: usize) -> String {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let letter = |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x & 1 == 0 { 'a' } else { 'z' }
    };
    std::iter::once('9').chain((1..len).map(letter)).collect()
}

#[test]
fn an_evaluation_ends_at_its_cpu_budget() {
    let crs = policy("", |_| {});
    let wide = policy(&wide_rule(), |_| {});
    let mixed = mixed(MIB - 1024);
    for (p, unit) in [
        (&crs, "or."),
        (&crs, "is or`"),
        (&crs, "<a "),
        (&crs, "1+"),
        (&wide, mixed.as_str()),
    ] {
        let (v, tx, took) = run(p, "/", JSON, &value(unit), None);
        let unit = &unit[..unit.len().min(8)];
        println!("{unit:?}: {took:?} {:?} {:?}", v.reason, tx.detail());
        assert!(took < SOON, "{unit:?}: {took:?}");
    }
    let (v, tx, _) = run(&wide, "/", JSON, &value(&mixed), None);
    assert_eq!(v.reason, Reason::BudgetExceeded);
    assert_eq!(tx.detail(), Some("budget.exceeded"));
}

#[test]
fn a_cancelled_evaluation_ends() {
    let p = policy(&wide_rule(), |ir| {
        ir.timeouts.request_cpu_budget_ms = 600_000;
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel);
    let body = value(&mixed(MIB - 1024));
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        flag.store(true, Ordering::Relaxed);
    });
    let (v, tx, took) = run(&p, "/", JSON, &body, Some(cancel));
    setter.join().unwrap();
    println!("cancelled after {took:?}");
    assert_eq!(v.reason, Reason::BudgetExceeded);
    assert_eq!(tx.detail(), Some("budget.wallClock"));
    assert!(took >= Duration::from_millis(40) && took < SOON, "{took:?}");
}

/// Every element below a long key has that key in its pointer.
#[test]
fn a_long_parent_key_costs_no_more_than_its_length() {
    let p = policy("", |ir| ir.timeouts.request_cpu_budget_ms = 600_000);
    let mut body = format!("{{\"{}\":[", "k".repeat(MIB / 2));
    body.push_str(&"\"a\",".repeat(9_000));
    body.push_str("\"b\"]}");
    let (v, _, took) = run(&p, "/", JSON, body.as_bytes(), None);
    println!("long parent: {took:?} {:?}", v.reason);
    assert_ne!(v.reason, Reason::BudgetExceeded);
    assert!(took < Duration::from_secs(60), "{took:?}");
}

#[test]
fn long_pointers_are_cut_only_after_the_full_ones() {
    let key = "k\u{44f}".repeat(100_000);
    let mut body = format!("{{\"{key}\":[");
    body.push_str(&"\"a\",".repeat(200));
    body.push_str("{\"x\":\"b\"}],\"short\":\"c\"}");
    let schemas = CompiledSchemas::default();
    let config = ValidatorConfig {
        collect_free_text: true,
        ..ValidatorConfig::default()
    };
    let mut state = ValidatorState::new(None, config);
    let mut tok = JsonTokenizer::new(JsonLimits::default());
    tok.feed(body.as_bytes(), &mut state.sink(&schemas))
        .and_then(|()| tok.finish(&mut state.sink(&schemas)))
        .unwrap();
    let mut writer = PointerWriter::default();
    let (mut total, mut cut, mut long) = (0, 0, 0);
    let mut last = Vec::new();
    for f in state.free_text().iter() {
        let mut out = String::new();
        writer.push(f, &mut out);
        let whole = f.pointer();
        if out != whole {
            cut += 1;
            assert!(whole.len() > PointerWriter::SHORT);
            let (start, end) = out.split_once('…').unwrap();
            assert!(whole.starts_with(start) && whole.ends_with(end), "{out}");
            long += usize::from(out.len() > PointerWriter::SHORT + 3);
        }
        total += out.len();
        last.push(out);
    }
    assert!(cut > 100, "{cut}");
    assert!(long <= 1, "only the pointer at the limit is longer: {long}");
    assert!(total < 2 * PointerWriter::FULL_BYTES, "{total}");
    assert!(last.iter().any(|p| p == "/short"));
    assert!(last.iter().any(|p| p.ends_with("/200/x")));
}

#[test]
fn a_schema_pattern_stops_at_the_budget() {
    let arena = [SchemaNode::Schema(Box::new(Schema {
        string: Some(StringC {
            pattern: Some(PatternId(0)),
            ..StringC::default()
        }),
        ..Schema::default()
    }))];
    let mut diags = Vec::new();
    let limits = PatternLimits {
        size_limit: 1 << 20,
        dfa_size_limit: 2 << 20,
    };
    let schemas = CompiledSchemas::compile(
        &arena,
        &["[ab][a-z]{3000}[0-9]".into()],
        limits,
        "t",
        &mut diags,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let mut state = ValidatorState::new(Some(0), ValidatorConfig::default());
    let mut tok = JsonTokenizer::new(JsonLimits::default());
    let budget = ScanBudget::unlimited().with_deadline(Instant::now() + Duration::from_millis(30));
    let doc = format!("\"{}\"", mixed(MIB / 2));
    let start = Instant::now();
    let r = tok.feed(
        doc.as_bytes(),
        &mut state.sink(&schemas).with_budget(&budget),
    );
    assert_eq!(r.unwrap_err().kind, JsonErrorKind::Stopped);
    assert_eq!(state.limit(), Some(ValidatorLimit::Time));
    assert!(start.elapsed() < SOON, "{:?}", start.elapsed());
}

#[test]
fn a_static_rule_pattern_stops_at_the_budget() {
    let p = policy(&wide_rule(), |ir| {
        ir.static_rules.push(StaticRuleIr {
            name: "wide".into(),
            action: StaticAction::Deny,
            comment: "test".into(),
            tags: vec![],
            r#match: StaticMatchIr {
                paths: vec![PathMatchIr {
                    r#type: PathMatchType::RegularExpression,
                    value: "/.*[ab][a-z]{3000}[0-9]".into(),
                }],
                ..StaticMatchIr::default()
            },
        });
    });
    let path = format!("/{}", mixed(MIB));
    let (v, _, took) = run(&p, &path, JSON, b"{}", None);
    println!("static: {took:?} {:?}", v.reason);
    assert_eq!(v.reason, Reason::BudgetExceeded);
    assert!(took < SOON, "{took:?}");
}

/// The names of the fields are built only while there is time.
#[test]
fn the_names_below_a_long_key_end_at_the_budget() {
    let p = policy("", |_| {});
    let mut body = format!("{{\"{}\":[", "k".repeat(100_000));
    body.push_str(&"\"a\",".repeat(900));
    body.push_str("\"b\"]}");
    let (v, tx, took) = run(&p, "/", JSON, body.as_bytes(), None);
    println!("names: {took:?} {:?} {:?}", v.reason, tx.detail());
    assert!(took < SOON, "{took:?}");
}

/// A cancelled evaluation ends although a large body has more time.
#[test]
fn a_large_body_keeps_to_the_deadline_of_its_message() {
    let p = policy(&wide_rule(), |ir| ir.timeouts.request_cpu_budget_ms = 50);
    let cancel = Arc::new(AtomicBool::new(true));
    let body = value(&mixed(MIB - 1024));
    let (v, _, took) = run(&p, "/", JSON, &body, Some(cancel));
    assert_eq!(v.reason, Reason::BudgetExceeded);
    assert!(took < SOON, "{took:?}");
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut e, data).unwrap();
    e.finish().unwrap()
}

/// The engine looks at the clock itself: no one has to stop it.
#[test]
fn an_evaluation_ends_at_its_deadline() {
    let p = policy(&wide_rule(), |ir| {
        ir.timeouts.request_cpu_budget_ms = 600_000;
    });
    let plain = value(&mixed(MIB - 1024));
    let small = gzip(&plain);
    let soon = Duration::from_millis(50);
    for (coding, body) in [("identity", &plain), ("gzip", &small)] {
        for (window, reason) in [
            (soon, Reason::BudgetExceeded),
            (Duration::from_secs(700), Reason::Overloaded),
        ] {
            let fields = [("content-type", JSON), ("content-encoding", coding)];
            let (v, tx, took) = run_with(&p, "/", &fields, body, |tx| {
                tx.set_deadline(Instant::now() + soon, window);
            });
            println!("{coding}: {took:?} {:?}", v.reason);
            assert_eq!(v.reason, reason);
            assert_eq!(tx.detail(), Some("budget.wallClock"));
            assert!(took < SOON, "{took:?}");
        }
    }
}

/// The text inside a file of an undeclared type gets a part of the time to the deadline, so that
/// the request is still decided before it.
#[test]
fn an_undeclared_file_leaves_time_before_the_deadline() {
    let p = policy(&wide_rule(), |ir| {
        ir.timeouts.request_cpu_budget_ms = 600_000;
    });
    let pdf = format!("%PDF-1.7\n\x01\n{}\n", mixed(MIB / 2));
    let end = format!("xref\n0 0\ntrailer\nstartxref\n{}\n%%EOF\n", pdf.len());
    let soon = Duration::from_secs(3);
    let (v, tx, took) = run_with(&p, "/", &[], (pdf + &end).as_bytes(), |tx| {
        tx.set_deadline(Instant::now() + soon, soon);
    });
    assert_eq!(v.reason, Reason::Allowed, "{:?} {took:?}", tx.detail());
    let unfinished =
        |f: &fastwaf_core::Finding| f.rule.as_deref() == Some("body.undeclaredFileUnfinished");
    assert!(tx.findings().iter().any(unfinished), "{:?}", tx.findings());
    assert!(took < soon, "{took:?}");
}

/// What a body adds to the budget follows what was received, not only what it became.
#[test]
fn the_budget_grows_with_the_received_bytes() {
    const BASE: u64 = 10_000;
    let p = policy(
        "  - id: \"one\"\n    family: custom\n    severity: critical\n    targets: [body.freeText]\n    transforms: []\n    match: {rx: \"never here\"}\n",
        |ir| ir.timeouts.request_cpu_budget_ms = BASE,
    );
    let steps = |coding: &str, body: &[u8]| {
        let fields = [("content-type", JSON), ("content-encoding", coding)];
        let (v, tx, _) = run_with(&p, "/", &fields, body, |_| {});
        assert_eq!(v.reason, Reason::Allowed);
        (tx.cpu_budget().as_millis() as u64 - BASE) / (BASE / 5)
    };
    let counted = |sent: usize, body: &[u8]| ((sent * 4).min(body.len()) / (64 * 1024)) as u64;
    let varied = value(&mixed(MIB - 1024));
    let uniform = value(&(mixed(8 * 1024) + &"hello ".repeat(10_000)));
    for (body, at_least, at_most) in [(varied, 5, 14), (uniform, 0, 2)] {
        let packed = gzip(&body);
        let expected = counted(packed.len(), &body);
        assert!((at_least..=at_most).contains(&expected), "{expected}");
        assert_eq!(steps("gzip", &packed), expected);
        assert_eq!(steps("identity", &body), counted(body.len(), &body));
    }
}
