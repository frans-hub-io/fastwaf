//! Throughput of the whole request pipeline on a 1 MiB JSON body with the built-in base rules
//! at detection paranoia 2. Ignored by default; run in release:
//!
//! `cargo test --release -p fastwaf-engine --test throughput -- --ignored --nocapture`

use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, RequestHead,
    RequestId, Step, TxMeta,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::PolicyIr;
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

fn body(target: usize) -> Vec<u8> {
    let words = [
        "order", "delivery", "please", "leave", "the", "parcel", "at", "front", "door", "thanks",
        "customer", "notes", "weekend", "address", "second", "floor", "ring", "bell", "twice",
    ];
    let mut out = b"{\"items\":[".to_vec();
    let mut i = 0usize;
    while out.len() < target {
        if i > 0 {
            out.push(b',');
        }
        let comment: Vec<&str> = (0..24)
            .map(|k| words[(i * 7 + k * 3) % words.len()])
            .collect();
        out.extend_from_slice(
            format!(
                "{{\"id\":{i},\"sku\":\"SKU-{i:06}\",\"name\":\"item {i} {}\",\"comment\":\"{}\",\"qty\":{},\"gift\":{}}}",
                words[i % words.len()],
                comment.join(" "),
                i % 9 + 1,
                i.is_multiple_of(2)
            )
            .as_bytes(),
        );
        i += 1;
    }
    out.extend_from_slice(b"]}");
    out
}

fn policy(budget_ms: u64) -> Arc<CompiledPolicy> {
    policy_with(budget_ms, |_| {})
}

fn policy_with(budget_ms: u64, f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let mut store = ObjectStore::new();
    let rules = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .unwrap()
        .rule_set;
    let digest = store.add_rule_set(rules).unwrap();
    let mut ir = PolicyIr::with_defaults(digest);
    ir.signatures.detection_pl = 2;
    ir.body.max_body_bytes = 2 * 1024 * 1024;
    ir.timeouts.request_cpu_budget_ms = budget_ms;
    f(&mut ir);
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .unwrap(),
    )
}

fn run(p: &Arc<CompiledPolicy>, body: &[u8]) -> fastwaf_core::Verdict {
    let mut headers = HeaderList::new();
    headers.push("content-type", "application/json");
    headers.push("content-length", body.len().to_string());
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/api/orders",
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.7".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"bench").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    assert!(matches!(tx.on_request_headers(&head), Step::NeedBody));
    match tx.on_request_body(BodyChunk {
        data: body,
        end_of_stream: true,
        last_delivery: true,
    }) {
        Step::Done(v) => v,
        _ => panic!("no verdict"),
    }
}

#[test]
#[ignore]
fn one_mib_json_with_base_rules_at_pl2() {
    let body = body(1024 * 1024);
    let p = policy(60_000);
    let v = run(&p, &body);
    assert_eq!(v.action, Action::Allow, "{v:?}");
    let measure = |label: &str, p: &Arc<CompiledPolicy>| {
        let iterations = 30;
        let start = Instant::now();
        for _ in 0..iterations {
            run(p, &body);
        }
        let secs = start.elapsed().as_secs_f64();
        let mb = (body.len() * iterations) as f64 / (1024.0 * 1024.0);
        println!(
            "{label}: {:.1} MiB/s ({} bytes body, {:.2} ms per request, {} rules active)",
            mb / secs,
            body.len(),
            secs * 1000.0 / iterations as f64,
            p.signatures.len()
        );
    };
    measure("throughput base rules PL2", &p);
    let ids: Vec<String> = p
        .signatures
        .rule_set()
        .unwrap()
        .rules()
        .map(|r| r.id.to_owned())
        .collect();
    let detectors_off = policy_with(60_000, |ir| {
        ir.signatures.disabled_rules = ["fw-100", "fw-110"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    });
    measure("throughput without the libinjection rules", &detectors_off);
    let none = policy_with(60_000, |ir| {
        ir.signatures.disabled_rules = ids.into_iter().collect()
    });
    measure("throughput parse and validate only", &none);
    let v = run(&policy(50), &body);
    println!("default 50 ms budget: {:?} {:?}", v.action, v.reason);
}
