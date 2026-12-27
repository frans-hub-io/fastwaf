//! Token budgets through the engine.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastwaf_core::usage::{SharedUsage, UsageKey};
use fastwaf_core::{BodyChunk, Phases, PluginRegistry, Reason, ResponseHead, Verdict};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::ids;
use fastwaf_ir::{ResponseBodyMode, ResponseIr};
use fastwaf_testkit::{headers, object, policy, request};
use serde_json::{Value, json};

const PATH: &str = "/v1/chat/completions";

fn waf(r: &PluginRegistry, name: &str, budget: &Value) -> Arc<CompiledPolicy> {
    let mut b = json!({"name": name, "key": {"header": "x-api-key"}, "tokens": 100,
        "periodMs": 3_600_000_000_u64, "block": true});
    for (k, v) in budget.as_object().expect("budget") {
        b[k] = v.clone();
    }
    let ir = json!({"paths": [PATH], "budgets": [b]});
    policy(
        r,
        vec![object(ids::LLM_BUDGET, &ir), object(ids::LLM_USAGE, &ir)],
        |p| p.response = Some(ResponseIr::new(ResponseBodyMode::Streamed)),
    )
}

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::register(&mut r);
    r
}

/// Asks, and answers in parts when the request is let through.
fn ask(p: &Arc<CompiledPolicy>, key: &str, kind: &str, parts: &[&str], finish: bool) -> Verdict {
    let head = [("x-api-key", key), ("content-type", "application/json")];
    let (mut tx, v) = request(p, "POST", PATH, &head, Some(b"{}"));
    if v.reason != Reason::Allowed {
        return v;
    }
    let h = headers(&[("content-type", kind)]);
    tx.on_response_headers(&ResponseHead {
        status: 200,
        headers: &h,
    });
    for (i, part) in parts.iter().enumerate() {
        let end = finish && i + 1 == parts.len();
        tx.on_response_body(BodyChunk {
            data: part.as_bytes(),
            end_of_stream: end,
            last_delivery: end,
        });
    }
    v
}

#[test]
fn a_caller_without_budget_waits_for_the_next_period() {
    let p = waf(&registry(), "wait", &json!({}));
    let answer = r#"{"usage":{"prompt_tokens":40,"completion_tokens":20,"total_tokens":60}}"#;
    for expected in [Reason::Allowed, Reason::Allowed, Reason::RateLimited] {
        let v = ask(&p, "a", "application/json", &[answer], true);
        assert_eq!(v.reason, expected);
        if expected == Reason::RateLimited {
            assert_eq!(v.status, 429);
            let block = v.block.expect("block");
            assert!(block.headers.iter().any(|h| h.name == "retry-after"));
        }
    }
    assert_eq!(
        ask(&p, "b", "application/json", &[answer], true).reason,
        Reason::Allowed
    );
    let (_, other) = request(&p, "GET", "/v1/models", &[("x-api-key", "a")], None);
    assert_eq!(other.reason, Reason::Allowed);
}

#[test]
fn a_stream_that_the_client_leaves_counts() {
    let p = waf(&registry(), "stream", &json!({}));
    let event = "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n".repeat(120);
    let half = event.len() / 2 + 7;
    let parts = [&event[..half], &event[half..]];
    assert_eq!(
        ask(&p, "a", "text/event-stream", &parts, false).reason,
        Reason::Allowed
    );
    assert_eq!(
        ask(&p, "a", "text/event-stream", &parts, false).reason,
        Reason::RateLimited
    );
}

#[test]
fn a_log_budget_lets_through() {
    let p = waf(&registry(), "log", &json!({"block": false, "tokens": 1}));
    let answer = r#"{"usage":{"total_tokens":60}}"#;
    for _ in 0..3 {
        let v = ask(&p, "a", "application/json", &[answer], true);
        assert_ne!(v.status, 429);
    }
}

#[derive(Default)]
struct Store(Mutex<HashMap<UsageKey, u64>>);

impl SharedUsage for Store {
    fn add(&self, key: &UsageKey, amount: u64) {
        *self.0.lock().unwrap().entry(key.clone()).or_default() += amount;
    }
    fn total(&self, key: &UsageKey) -> Option<u64> {
        self.0.lock().unwrap().get(key).copied()
    }
}

#[test]
fn shared_counters_see_other_pods() {
    let store = Arc::new(Store::default());
    let mut r = registry();
    r.usage = Some(store.clone());
    let p = waf(&r, "shared", &json!({"shared": true}));
    let answer = r#"{"usage":{"total_tokens":60}}"#;
    assert_eq!(
        ask(&p, "a", "application/json", &[answer], true).reason,
        Reason::Allowed
    );
    for v in store.0.lock().unwrap().values_mut() {
        assert_eq!(*v, 60);
        *v += 60;
    }
    assert_eq!(
        ask(&p, "a", "application/json", &[answer], true).reason,
        Reason::RateLimited
    );
}
