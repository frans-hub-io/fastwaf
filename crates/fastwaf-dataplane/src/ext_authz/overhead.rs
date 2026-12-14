//! Per-request cost of the ext_authz path in process (no network): the request, the engine,
//! the exchange, metrics and the audit event. Run by hand in release:
//! `cargo test --release -p fastwaf-dataplane --lib ext_authz::overhead -- --ignored --nocapture --test-threads=1`.
//! `FASTWAF_OVERHEAD_ITERATIONS` (default 50000) and `FASTWAF_OVERHEAD_ROUNDS` (default 5) set
//! the size; the median round is printed. With `FASTWAF_OVERHEAD_OTLP=1` the standard
//! `OTEL_*` variables start OTLP export first, to compare with export off.

use std::collections::HashMap;
use std::time::Instant;

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::auth::v3::attribute_context::{
    HttpRequest, Request as AttrRequest,
};
use envoy_types::pb::envoy::service::auth::v3::{AttributeContext, CheckRequest};
use fastwaf_ir::{FailureMode, UnmappedAction};

use super::*;
use crate::config::DataPlaneConfig;
use crate::mapping::EXT_AUTHZ_BINDING_KEY;
use crate::testutil::{shared, snapshot_with};

fn request(path: &str, body: &[u8], traceparent: &str) -> CheckRequest {
    let mut ctx = HashMap::new();
    ctx.insert(EXT_AUTHZ_BINDING_KEY.to_owned(), "demo/orders".to_owned());
    let headers = [
        ("traceparent", traceparent),
        ("user-agent", "overhead/1.0"),
        ("content-type", "application/json"),
        ("authorization", "Bearer not-a-secret"),
    ];
    CheckRequest {
        attributes: Some(AttributeContext {
            request: Some(AttrRequest {
                http: Some(HttpRequest {
                    method: if body.is_empty() { "GET" } else { "POST" }.into(),
                    path: path.into(),
                    host: "shop.example.com".into(),
                    scheme: "https".into(),
                    header_map: Some(HeaderMap {
                        headers: headers
                            .iter()
                            .map(|(k, v)| HeaderValue {
                                key: (*k).into(),
                                raw_value: v.as_bytes().to_vec(),
                                ..Default::default()
                            })
                            .collect(),
                    }),
                    raw_body: body.to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            context_extensions: ctx,
            ..Default::default()
        }),
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "measurement, run by hand in release"]
async fn overhead() {
    let telemetry = if std::env::var("FASTWAF_OVERHEAD_OTLP").as_deref() == Ok("1") {
        Some(
            fastwaf_observe::init(fastwaf_observe::LogFormat::Json, "fastwaf-dataplane")
                .expect("OTLP settings"),
        )
    } else {
        None
    };
    let iterations = env_usize("FASTWAF_OVERHEAD_ITERATIONS", 50_000);
    let rounds = env_usize("FASTWAF_OVERHEAD_ROUNDS", 5).max(1);
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, _) = shared(DataPlaneConfig::default(), Some(snap));
    let svc = ExtAuthzService { shared };
    let json: Vec<u8> = format!(
        "{{\"item\":\"{}\",\"qty\":3,\"note\":\"{}\"}}",
        "a".repeat(64),
        "plain text ".repeat(80)
    )
    .into_bytes();
    let sampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let cases: [(&str, CheckRequest); 4] = [
        (
            "get, sampled traceparent",
            request("/api/orders/1?q=hello", b"", sampled),
        ),
        (
            "get, unsampled traceparent",
            request("/api/orders/1?q=hello", b"", unsampled),
        ),
        ("post 1 KiB json", request("/api/orders", &json, sampled)),
        (
            "blocked get (audited)",
            request("/api/orders/1?q=1%27%20or%201%3D1--", b"", sampled),
        ),
    ];
    println!(
        "ext_authz in process, {iterations} requests x {rounds} rounds, OTLP export {}",
        if telemetry.is_some() { "on" } else { "off" }
    );
    for (name, req) in &cases {
        for _ in 0..2_000 {
            let _ = svc.check(tonic::Request::new(req.clone())).await;
        }
        let mut per_round: Vec<f64> = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let started = Instant::now();
            for _ in 0..iterations {
                let r = svc.check(tonic::Request::new(req.clone())).await;
                std::hint::black_box(r.is_ok());
            }
            per_round.push(started.elapsed().as_nanos() as f64 / iterations as f64);
        }
        per_round.sort_by(f64::total_cmp);
        let median = per_round[per_round.len() / 2];
        println!(
            "{name:<28} median {median:>9.0} ns/request  min {:>9.0}  max {:>9.0}",
            per_round[0],
            per_round[per_round.len() - 1]
        );
    }
    if let Some(t) = telemetry {
        t.shutdown();
    }
}
