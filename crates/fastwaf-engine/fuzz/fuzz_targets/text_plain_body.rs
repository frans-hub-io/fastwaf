//! Fuzzes `text/plain` request bodies through the pipeline with the CRS at paranoia level 1:
//! no panics, a `text/plain` body never ends in a parse or limit error of its own (a body that
//! is not one clean JSON document is free text), and a JSON object or array the same policy
//! blocks on signatures as `application/json` is also blocked as `text/plain`.

#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, Reason,
    RequestHead, RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::PolicyIr;
use fastwaf_rules::crs::load_crs_v4_31_0;
use libfuzzer_sys::fuzz_target;

fn policy() -> &'static Arc<CompiledPolicy> {
    static P: OnceLock<Arc<CompiledPolicy>> = OnceLock::new();
    P.get_or_init(|| {
        let mut store = ObjectStore::new();
        let rules = store
            .add_rule_set(load_crs_v4_31_0().expect("crs").rule_set)
            .expect("rule set");
        let mut ir = PolicyIr::with_defaults(rules);
        ir.signatures.detection_pl = 1;
        ir.signatures.blocking_pl = 1;
        ir.limits.json.max_depth = 8;
        ir.limits.json.max_keys_per_object = 16;
        ir.limits.json.max_array_length = 16;
        ir.limits.json.max_string_bytes = 256;
        ir.timeouts.request_cpu_budget_ms = 60_000;
        Arc::new(
            compile_policy(
                &ir,
                &store,
                &PluginRegistry::new(),
                &CompileLimits::default(),
            )
            .expect("policy"),
        )
    })
}

fn run(content_type: &str, body: &[u8]) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    headers.push(b"content-type".to_vec(), content_type.as_bytes().to_vec());
    headers.push(
        b"content-length".to_vec(),
        body.len().to_string().into_bytes(),
    );
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/beacon",
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_empty(),
    };
    let mut tx = Transaction::new(
        policy().clone(),
        TxMeta {
            request_id: RequestId::parse(b"fuzz-text-plain").expect("id"),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict")
    };
    (v, tx)
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    let ct = match sel % 3 {
        0 => "text/plain",
        1 => "text/plain; charset=utf-8",
        _ => "text/plain; charset=iso-8859-1",
    };
    let (v, tx) = run(ct, body);
    assert!(
        !matches!(v.reason, Reason::ParseError | Reason::LimitExceeded),
        "{ct}: {:?}",
        v.reason
    );
    assert!(
        tx.findings()
            .iter()
            .all(|f| !f.rule.as_deref().is_some_and(|r| r.starts_with("json."))),
        "{ct}"
    );
    let structured = body
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .is_some_and(|b| matches!(b, b'{' | b'['));
    if sel % 3 == 2 || !structured {
        return;
    }
    let (jv, jtx) = run("application/json", body);
    let json_clean = jtx.findings().iter().all(|f| {
        !f.rule
            .as_deref()
            .is_some_and(|r| r.starts_with("json.") || r.starts_with("body."))
    });
    if jv.action == Action::Block && jv.reason == Reason::SignatureScore && json_clean {
        assert_eq!(
            v.action,
            Action::Block,
            "blocked as JSON, not as text/plain"
        );
    }
});
