//! HTTP through the core with the real WAF engine and a loopback backend.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_core::{Digest, PluginRegistry, RouteKind};
use fastwaf_dataplane::embedded::EmbeddedWaf;
use fastwaf_dataplane::{DataPlaneConfig, source::SnapshotBuilder};
use fastwaf_gw_proxy::http::RouteContext;
use fastwaf_gw_proxy::waf::{WafInspector, route_id};
use fastwaf_http_core::{
    Backend, BackendProtocol, BodyMode, ConnectionInfo, Listener, ListenerOptions, MemoryBudget,
    Protocol, Proxy, Reservation, RouteSpec, RouteTable, RuleSpec, RuleTimeouts, TcpConnector,
    UpstreamOptions, WeightedBackend,
};
use fastwaf_ir::{
    BindingTableIr, PolicyIr, RouteBindingIr, SettingsIr, TestModeIr, UnmappedAction,
    UnmappedBindingIr,
};
use fastwaf_snapshot::EngineSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct Unlimited;

impl MemoryBudget for Unlimited {
    fn try_reserve(&self, _bytes: u64) -> Option<Reservation> {
        Some(Box::new(()))
    }
}

fn apply(waf: &EmbeddedWaf) -> Arc<EngineSnapshot> {
    let mut b = SnapshotBuilder::new();
    let rules = fastwaf_rules::load_rule_set_yaml(
        fastwaf_rules::BASE_RULES_YAML.as_bytes(),
        &fastwaf_rules::LoadLimits::default(),
    )
    .expect("rules")
    .rule_set;
    let rules: Digest = b.add_rule_set(&rules).expect("rule set");
    let mut ir = PolicyIr::with_defaults(rules);
    ir.body.max_body_bytes = 4096;
    let policy = b.add_policy(&ir).expect("policy");
    b.set_bindings(&BindingTableIr {
        routes: vec![RouteBindingIr {
            kind: RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: "orders".into(),
            rule: None,
            policy,
        }],
        glue: Vec::new(),
        unmapped: UnmappedBindingIr {
            action: UnmappedAction::FailClosed,
            policy: None,
        },
    })
    .expect("bindings");
    b.set_settings(&SettingsIr {
        unmapped_action: UnmappedAction::FailClosed,
        baseline_policy: policy,
        allow_sample_permille: 0,
        test_mode: TestModeIr::default(),
    })
    .expect("settings");
    let snapshot = b.build(1, 1, &PluginRegistry::new()).expect("snapshot");
    waf.applier().apply(|_| Ok(snapshot)).expect("apply")
}

struct Env {
    proxy: Proxy,
    listener: Arc<Listener>,
    seen: Arc<Mutex<Vec<String>>>,
}

/// A backend that records each request until its `Content-Length` is there, and answers `ok`.
async fn backend(seen: Arc<Mutex<Vec<String>>>) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
                    let Some(end) = text.find("\r\n\r\n") else {
                        continue;
                    };
                    let length = text
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + length {
                        break;
                    }
                }
                seen.lock()
                    .expect("lock")
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    addr
}

async fn env(route: &str, with_policy: bool) -> Env {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let waf = Arc::new(EmbeddedWaf::new(PluginRegistry::new(), cfg).expect("waf"));
    let policies = with_policy.then(|| apply(&waf));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let addr = backend(Arc::clone(&seen)).await;
    let mut routes = RouteTable::compile(&[RouteSpec {
        id: route_id(RouteKind::HttpRoute, "shop", route),
        created: 0,
        hostnames: Vec::new(),
        rules: vec![RuleSpec {
            index: None,
            matches: Vec::new(),
            filters: Vec::new(),
            backends: vec![WeightedBackend::new(Backend::new(
                BackendProtocol::Http1,
                None,
                vec![addr],
            ))],
            timeouts: RuleTimeouts::default(),
            connect_attempts: None,
            body: BodyMode::Inspect {
                max_bytes: 1024 * 1024,
            },
            index: None,
            connect_attempts: None,
        }],
    }])
    .expect("routes");
    if let Some(p) = policies {
        routes = routes.with_context(Arc::new(RouteContext::enforcing(p)));
    }
    Env {
        proxy: Proxy::new(
            Arc::new(WafInspector::new(waf)),
            Arc::new(Unlimited),
            Arc::new(TcpConnector),
            UpstreamOptions::default(),
        ),
        listener: Listener::new(ListenerOptions::default(), routes),
        seen,
    }
}

impl Env {
    async fn send(&self, request: &str) -> (u16, String) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = self.proxy.clone();
        let listener = Arc::clone(&self.listener);
        let info = ConnectionInfo {
            peer: "203.0.113.5:41000".parse().expect("peer"),
            local_port: 80,
            tls: false,
            tls_scope: None,
        };
        let task = tokio::spawn(async move {
            proxy
                .serve(
                    server,
                    info,
                    Protocol::Http1,
                    listener,
                    CancellationToken::new(),
                )
                .await
        });
        client.write_all(request.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut raw))
            .await
            .expect("answer in time")
            .expect("read");
        let _ = task.await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, text)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n{extra}\r\n")
}

fn post(body: &str) -> String {
    format!(
        "POST /orders HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn a_clean_request_reaches_the_backend_with_the_proxys_headers() {
    let e = env("orders", true).await;
    let (status, text) = e
        .send(&get(
            "/a//orders?id=1",
            "X-Request-Id: forged\r\nX-FastWAF-Tags: forged\r\n",
        ))
        .await;
    assert_eq!(status, 200, "{text}");
    let seen = e.seen();
    assert_eq!(seen.len(), 1);
    let head = seen[0].to_ascii_lowercase();
    assert!(
        head.starts_with("get /a/orders?id=1 http/1.1\r\n"),
        "{head}"
    );
    assert!(!head.contains("forged"), "{head}");
    assert!(head.contains("x-request-id: "), "{head}");
}

#[tokio::test]
async fn attacks_in_the_query_and_the_body_never_reach_the_backend() {
    let e = env("orders", true).await;
    let (status, text) = e
        .send(&get(
            "/orders?id=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            "",
        ))
        .await;
    assert_eq!(status, 403, "{text}");
    let (status, text) = e
        .send(&post(r#"{"q":"1' UNION SELECT password FROM users--"}"#))
        .await;
    assert_eq!(status, 403, "{text}");
    assert!(e.seen().is_empty(), "{:?}", e.seen());
}

#[tokio::test]
async fn a_clean_body_is_forwarded_whole_and_a_large_one_is_refused() {
    let e = env("orders", true).await;
    let (status, text) = e.send(&post(r#"{"q":"shoes"}"#)).await;
    assert_eq!(status, 200, "{text}");
    assert!(e.seen()[0].ends_with(r#"{"q":"shoes"}"#));
    let (status, text) = e
        .send(&post(&format!(r#"{{"q":"{}"}}"#, "a".repeat(5000))))
        .await;
    assert_eq!(status, 413, "{text}");
    assert_eq!(e.seen().len(), 1);
}

#[tokio::test]
async fn without_a_policy_nothing_is_forwarded() {
    for e in [env("orders", false).await, env("other", true).await] {
        let (status, text) = e.send(&get("/orders", "")).await;
        assert_eq!(status, 503, "{text}");
        assert!(e.seen().is_empty());
    }
}
