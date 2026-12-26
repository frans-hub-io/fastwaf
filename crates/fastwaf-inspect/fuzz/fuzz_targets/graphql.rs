//! GraphQL requests through the engine: documents, batches and URL parameters, without panics
//! or unbounded work.

#![no_main]

use std::sync::{Arc, LazyLock};

use fastwaf_core::PluginRegistry;
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{GraphQlIr, ids};
use fastwaf_testkit::{object, policy, post_json, request};
use libfuzzer_sys::fuzz_target;

static POLICY: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::graphql::register(&mut r);
    let ir = GraphQlIr::new(vec!["/graphql".into()]);
    policy(&r, vec![object(ids::GRAPHQL, &ir)], |_| {})
});

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => {
            let query = String::from_utf8_lossy(rest);
            let body = serde_json::json!({ "query": query }).to_string();
            let _ = post_json(&POLICY, "/graphql", &body);
        }
        1 => {
            let head = [("content-type", "application/json")];
            let _ = request(&POLICY, "POST", "/graphql", &head, Some(rest));
        }
        _ => {
            let query: String = rest.iter().map(|b| format!("%{b:02x}")).collect();
            let _ = request(
                &POLICY,
                "GET",
                &format!("/graphql?query={query}"),
                &[],
                None,
            );
        }
    }
});
