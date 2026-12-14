//! OTLP export of the `fastwaf dataplane` binary (FW-R81) against an in-process OTLP receiver
//! (gRPC and HTTP/protobuf): the request span is a child of the incoming `traceparent`, carries
//! the decision attributes and no request payload or secret, audit events and `tracing` logs
//! arrive as log records with trace ids, and an unreachable collector only shows in
//! `fastwaf_otlp_dropped_total` while requests and readiness are unaffected.

mod common;

use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message;

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_SPAN: &str = "00f067aa0ba902b7";
const UNSAMPLED_TRACE: &str = "5bf92f3577b34da6a3ce929d0e0e4737";
const BEARER: &str = "client-secret-token-456";
const COOKIE: &str = "cookie-secret-789";
const COLLECTOR_TOKEN: &str = "collector-header-secret-321";
const ATTACK_MARK: &str = "union";

#[derive(Default)]
struct Received {
    traces: Mutex<Vec<ExportTraceServiceRequest>>,
    logs: Mutex<Vec<ExportLogsServiceRequest>>,
    tokens: Mutex<Vec<String>>,
}

impl Received {
    fn spans(&self) -> Vec<(Vec<KeyValue>, Span)> {
        let mut out = Vec::new();
        for r in self.traces.lock().unwrap().iter() {
            for rs in &r.resource_spans {
                let res = rs
                    .resource
                    .clone()
                    .map(|r| r.attributes)
                    .unwrap_or_default();
                for ss in &rs.scope_spans {
                    for s in &ss.spans {
                        out.push((res.clone(), s.clone()));
                    }
                }
            }
        }
        out
    }

    fn log_records(&self) -> Vec<LogRecord> {
        let mut out = Vec::new();
        for r in self.logs.lock().unwrap().iter() {
            for rl in &r.resource_logs {
                for sl in &rl.scope_logs {
                    out.extend(sl.log_records.iter().cloned());
                }
            }
        }
        out
    }

    fn everything(&self) -> String {
        format!(
            "{:?}{:?}",
            self.traces.lock().unwrap(),
            self.logs.lock().unwrap()
        )
    }
}

#[derive(Clone)]
struct Grpc(Arc<Received>);

fn token(meta: &tonic::metadata::MetadataMap) -> Option<String> {
    meta.get("x-collector-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

#[tonic::async_trait]
impl TraceService for Grpc {
    async fn export(
        &self,
        request: tonic::Request<ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
        if let Some(t) = token(request.metadata()) {
            self.0.tokens.lock().unwrap().push(t);
        }
        self.0.traces.lock().unwrap().push(request.into_inner());
        Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
    }
}

#[tonic::async_trait]
impl LogsService for Grpc {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        if let Some(t) = token(request.metadata()) {
            self.0.tokens.lock().unwrap().push(t);
        }
        self.0.logs.lock().unwrap().push(request.into_inner());
        Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
    }
}

async fn grpc_receiver() -> (SocketAddr, Arc<Received>) {
    let received = Arc::new(Received::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let svc = Grpc(Arc::clone(&received));
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(TraceServiceServer::new(svc.clone()))
            .add_service(LogsServiceServer::new(svc))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await;
    });
    (addr, received)
}

async fn http_receiver() -> (SocketAddr, Arc<Received>) {
    use axum::body::Bytes;
    use axum::routing::post;
    let received = Arc::new(Received::default());
    let t = Arc::clone(&received);
    let l = Arc::clone(&received);
    let app = axum::Router::new()
        .route(
            "/v1/traces",
            post(move |body: Bytes| {
                let t = Arc::clone(&t);
                async move {
                    let req = ExportTraceServiceRequest::decode(body).expect("protobuf traces");
                    t.traces.lock().unwrap().push(req);
                    ExportTraceServiceResponse::default().encode_to_vec()
                }
            }),
        )
        .route(
            "/v1/logs",
            post(move |body: Bytes| {
                let l = Arc::clone(&l);
                async move {
                    let req = ExportLogsServiceRequest::decode(body).expect("protobuf logs");
                    l.logs.lock().unwrap().push(req);
                    ExportLogsServiceResponse::default().encode_to_vec()
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, received)
}

struct Running {
    guard: ChildGuard,
    http: SocketAddr,
    admin: SocketAddr,
}

async fn start(name: &str, otel: &[(&str, String)]) -> Running {
    let dir = scratch(name);
    let snapshot = build_snapshot(&dir);
    let http = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let admin = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let grpc = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fastwaf"));
    cmd.args([
        "dataplane",
        "--config",
        dir.join("absent.yaml").to_str().unwrap(),
    ]);
    std::fs::write(dir.join("absent.yaml"), "{}\n").unwrap();
    cmd.arg("--snapshot-dir")
        .arg(&snapshot)
        .args(["--snapshot-poll-millis", "50", "--drain-seconds", "0"])
        .arg("--listen-grpc")
        .arg(grpc.to_string())
        .arg("--listen-http")
        .arg(http.to_string())
        .arg("--listen-admin")
        .arg(admin.to_string())
        .env_remove("FASTWAF_CONFIG")
        .env_remove("RUST_LOG")
        .env("OTEL_BSP_SCHEDULE_DELAY", "100")
        .env("OTEL_BLRP_SCHEDULE_DELAY", "100");
    for (k, _) in std::env::vars() {
        if k.starts_with("OTEL_") && !k.starts_with("OTEL_BSP") && !k.starts_with("OTEL_BLRP") {
            cmd.env_remove(k);
        }
    }
    for (k, v) in otel {
        cmd.env(k, v);
    }
    let guard = ChildGuard::spawn("fastwaf", &mut cmd, dir.join("dataplane.log"));
    wait_http_ok(admin, "/readyz", "data plane").await;
    Running { guard, http, admin }
}

async fn check(dp: &Running, uri: &str, traceparent: &str) -> HttpResponse {
    http(
        dp.http,
        "GET",
        "/v1/check/demo/fastwaf-traefik",
        &[
            ("x-forwarded-method", "GET"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "shop.example.com"),
            ("x-forwarded-uri", uri),
            ("x-forwarded-for", "203.0.113.9"),
            ("traceparent", traceparent),
            ("authorization", &format!("Bearer {BEARER}")),
            ("cookie", &format!("session={COOKIE}")),
        ],
        b"",
    )
    .await
}

const ATTACK_URI: &str = "/api/orders/1?q=1%27%20union%20select%20password%20from%20users--";

async fn wait_until(what: &str, dp: &Running, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(
            Instant::now() < until,
            "{what} not received; data plane log:\n{}",
            dp.guard.log_text()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a any_value::Value> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v: &AnyValue| v.value.as_ref())
}

fn attr_str(attrs: &[KeyValue], key: &str) -> Option<String> {
    match attr(attrs, key)? {
        any_value::Value::StringValue(s) => Some(s.clone()),
        any_value::Value::IntValue(i) => Some(i.to_string()),
        other => Some(format!("{other:?}")),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn waf_span(received: &Received, trace: &str) -> Option<(Vec<KeyValue>, Span)> {
    received
        .spans()
        .into_iter()
        .find(|(_, s)| s.name == "fastwaf.inspect" && hex(&s.trace_id) == trace)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_export_parents_the_request_span_and_carries_no_secrets() {
    let (collector, received) = grpc_receiver().await;
    let dp = start(
        "otlp-grpc",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{collector}")),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc".into()),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                format!("x-collector-token={COLLECTOR_TOKEN}"),
            ),
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "deployment.environment=test".into(),
            ),
        ],
    )
    .await;

    let r = check(&dp, ATTACK_URI, &format!("00-{TRACE_ID}-{PARENT_SPAN}-01")).await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    let rid = problem_request_id(&r);
    let r = check(
        &dp,
        "/api/orders/2?q=hello",
        &format!("00-{UNSAMPLED_TRACE}-{PARENT_SPAN}-00"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body_text());

    wait_until("request span", &dp, || {
        waf_span(&received, TRACE_ID).is_some()
    })
    .await;
    let (resource, span) = waf_span(&received, TRACE_ID).unwrap();
    assert_eq!(hex(&span.parent_span_id), PARENT_SPAN);
    assert_eq!(span.kind, 2, "SPAN_KIND_SERVER");
    assert_eq!(
        attr_str(&resource, "service.name").as_deref(),
        Some("fastwaf-dataplane")
    );
    assert_eq!(
        attr_str(&resource, "deployment.environment").as_deref(),
        Some("test")
    );
    let a = &span.attributes;
    assert_eq!(
        attr_str(a, "fastwaf.decision.action").as_deref(),
        Some("block")
    );
    assert_eq!(
        attr_str(a, "fastwaf.decision.status").as_deref(),
        Some("403")
    );
    assert_eq!(
        attr_str(a, "fastwaf.policy").as_deref(),
        Some("demo/orders-api")
    );
    assert_eq!(
        attr_str(a, "fastwaf.adapter").as_deref(),
        Some("forward_auth")
    );
    assert_eq!(
        attr_str(a, "fastwaf.request_id").as_deref(),
        Some(rid.as_str())
    );
    assert_eq!(
        attr_str(a, "server.address").as_deref(),
        Some("shop.example.com")
    );
    assert_eq!(
        attr_str(a, "http.route").as_deref(),
        Some("/api/orders/{id}")
    );
    assert!(attr_str(a, "fastwaf.decided_by").is_some(), "{a:?}");
    assert!(attr_str(a, "fastwaf.waf_time_us").is_some(), "{a:?}");
    match attr(a, "fastwaf.rule_ids") {
        Some(any_value::Value::ArrayValue(ids)) => assert!(!ids.values.is_empty()),
        other => panic!("rule ids: {other:?}"),
    }

    let span_id = hex(&span.span_id);
    wait_until("audit log record", &dp, || {
        received
            .log_records()
            .iter()
            .any(|l| l.event_name == "fastwaf.audit")
    })
    .await;
    let logs = received.log_records();
    let audit = logs
        .iter()
        .find(|l| l.event_name == "fastwaf.audit")
        .unwrap();
    assert_eq!(hex(&audit.trace_id), TRACE_ID);
    assert_eq!(hex(&audit.span_id), span_id);
    match audit.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(any_value::Value::StringValue(body)) => {
            let v: serde_json::Value = serde_json::from_str(body).expect("audit JSON");
            assert_eq!(v["requestId"], rid.as_str());
            assert_eq!(v["traceId"], TRACE_ID);
        }
        other => panic!("audit body: {other:?}"),
    }
    assert!(
        logs.iter()
            .any(|l| l.event_name != "fastwaf.audit" && l.severity_text == "INFO"),
        "tracing events arrive as log records"
    );

    assert!(
        waf_span(&received, UNSAMPLED_TRACE).is_none(),
        "the gateway's unsampled flag is followed"
    );
    let everything = received.everything();
    for secret in [BEARER, COOKIE, COLLECTOR_TOKEN, ATTACK_MARK, "password"] {
        assert!(!everything.contains(secret), "{secret} was exported");
    }
    assert!(
        received
            .tokens
            .lock()
            .unwrap()
            .iter()
            .all(|t| t == COLLECTOR_TOKEN)
            && !received.tokens.lock().unwrap().is_empty(),
        "OTEL_EXPORTER_OTLP_HEADERS reach the collector"
    );
    assert!(!dp.guard.log_text().contains(COLLECTOR_TOKEN));

    let m = http(dp.admin, "GET", "/metrics", &[], b"").await;
    let text = m.body_text();
    assert!(
        text.contains("fastwaf_otlp_dropped_total{signal=\"traces\",reason=\"queue_full\"} 0"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_protobuf_export_with_the_default_protocol() {
    let (collector, received) = http_receiver().await;
    let dp = start(
        "otlp-http",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{collector}")),
            ("OTEL_SERVICE_NAME", "waf-edge".into()),
        ],
    )
    .await;
    let r = check(&dp, ATTACK_URI, &format!("00-{TRACE_ID}-{PARENT_SPAN}-01")).await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    wait_until("request span", &dp, || {
        waf_span(&received, TRACE_ID).is_some()
    })
    .await;
    let (resource, span) = waf_span(&received, TRACE_ID).unwrap();
    assert_eq!(hex(&span.parent_span_id), PARENT_SPAN);
    assert_eq!(
        attr_str(&resource, "service.name").as_deref(),
        Some("waf-edge")
    );
    wait_until("audit log record", &dp, || {
        received
            .log_records()
            .iter()
            .any(|l| l.event_name == "fastwaf.audit" && hex(&l.trace_id) == TRACE_ID)
    })
    .await;
    let everything = received.everything();
    for secret in [BEARER, COOKIE, ATTACK_MARK] {
        assert!(!everything.contains(secret), "{secret} was exported");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_collector_only_counts_drops() {
    let closed = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let dp = start(
        "otlp-down",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{closed}")),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "300".into()),
        ],
    )
    .await;
    for i in 0..20 {
        let started = Instant::now();
        let r = check(
            &dp,
            "/api/orders/3?q=hello",
            &format!("00-{TRACE_ID}-{PARENT_SPAN}-01"),
        )
        .await;
        assert_eq!(r.status, 200, "request {i}: {}", r.body_text());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "request {i} waited for the collector"
        );
    }
    let failed = "fastwaf_otlp_dropped_total{signal=\"traces\",reason=\"export_failed\"}";
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let text = http(dp.admin, "GET", "/metrics", &[], b"")
            .await
            .body_text();
        if text
            .lines()
            .any(|l| l.starts_with(failed) && !l.ends_with(" 0"))
        {
            break;
        }
        assert!(
            Instant::now() < until,
            "no export failure counted: {text}\n{}",
            dp.guard.log_text()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = http(dp.admin, "GET", "/readyz", &[], b"").await;
    assert_eq!(r.status, 200, "readiness does not depend on the collector");
}
