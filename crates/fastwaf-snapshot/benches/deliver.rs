//! Time to deliver a ~7 MB `API_MODEL` object to one data-plane pod over mTLS on 127.0.0.1:
//! publish (compression), transfer and apply (decode and compile), printed per phase.
//! Run with `cargo bench -p fastwaf-snapshot --bench deliver`.

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::Instant;

use common::*;
use fastwaf_ir::{ApiModel, PolicyIr};
use fastwaf_openapi::{ImportOptions, import};
use fastwaf_snapshot::{ObjectKind, PodEndpoint};
use serde_json::{Value, json};

fn spec(paths: usize) -> Vec<u8> {
    let mut map = serde_json::Map::new();
    for i in 0..paths {
        let mut props = serde_json::Map::new();
        for p in 0..12 {
            props.insert(
                format!("field_{p}_of_resource_{i}"),
                json!({"type": "string", "maxLength": 64 + p, "pattern": "^[a-z0-9-]+$"}),
            );
        }
        map.insert(
            format!("/v1/resources{i}/{{id}}/items"),
            json!({
                "post": {
                    "operationId": format!("createItem{i}"),
                    "parameters": [
                        {"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}},
                        {"name": "dryRun", "in": "query", "schema": {"type": "boolean"}}
                    ],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {
                        "type": "object", "additionalProperties": false,
                        "required": [format!("field_0_of_resource_{i}")],
                        "properties": Value::Object(props)
                    }}}},
                    "responses": {"201": {"description": "created"}}
                }
            }),
        );
    }
    serde_json::to_vec(&json!({
        "openapi": "3.0.3",
        "info": {"title": "bench", "version": "1"},
        "servers": [{"url": "https://api.example.com/"}],
        "paths": Value::Object(map)
    }))
    .unwrap_or_default()
}

fn api_model(target: usize) -> ApiModel {
    let mut paths = 512;
    loop {
        let mut options = ImportOptions::new("bench");
        options.limits.max_document_bytes = 64 << 20;
        let imported = import(&spec(paths), &options).expect("import");
        let model = ApiModel {
            specs: vec![imported.spec],
        };
        let size = bytes_of(&model).1.len();
        if size >= target || paths >= 8192 {
            return model;
        }
        paths = paths * target / size + 16;
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let model = api_model(7_000_000);
        let (api, api_bytes) = bytes_of(&model);
        let base = snapshot(1, 1, 0);
        let rules = base.objects[&base.rule_set].clone();
        let mut route = PolicyIr::with_defaults(base.rule_set);
        route.api = Some(api);
        let mut baseline = PolicyIr::with_defaults(base.rule_set);
        baseline.limits.max_headers = 40;
        let snap = snapshot_from(
            1,
            1,
            route,
            baseline,
            vec![
                (base.rule_set, ObjectKind::Ruleset, rules),
                (api, ObjectKind::ApiModel, api_bytes.clone()),
            ],
        );

        let pod = start_pod("bench-pod").await;
        let pusher = pusher(1);
        pusher.set_pods([PodEndpoint {
            name: "bench-pod".into(),
            addr: pod.addr,
        }]);
        eventually("stream", || pusher.pods()[0].connected).await;

        let t0 = Instant::now();
        pusher
            .publish(snap.manifest.clone(), &snap.objects)
            .await
            .expect("publish");
        let published = t0.elapsed();
        let t1 = Instant::now();
        eventually("delivered", || pusher.programmed(&snap.route)).await;
        let delivered = t1.elapsed();
        let compressed = pod.service.stats().chunk_bytes;
        println!(
            "API_MODEL {} bytes ({} bytes gzip): publish/compress {:?}, transfer+apply {:?}, total {:?}",
            api_bytes.len(),
            compressed,
            published,
            delivered,
            t0.elapsed()
        );

        let raw_only = snapshot_from(
            1,
            2,
            PolicyIr::with_defaults(base.rule_set),
            {
                let mut b = PolicyIr::with_defaults(base.rule_set);
                b.limits.max_headers = 41;
                b
            },
            vec![
                (base.rule_set, ObjectKind::Ruleset, base.objects[&base.rule_set].clone()),
                (api, ObjectKind::ApiModel, api_bytes.clone()),
            ],
        );
        let fresh = start_pod("bench-pod-2").await;
        let mut c = raw(fresh.addr, 1).await;
        let t2 = Instant::now();
        let (need, applied) = c.push(&raw_only).await;
        println!(
            "same object unreferenced by any policy (gzip in the test client + transfer + verify, no compile; {} objects, ok={}): {:?}",
            need.len(),
            applied.ok,
            t2.elapsed()
        );
    });
}
