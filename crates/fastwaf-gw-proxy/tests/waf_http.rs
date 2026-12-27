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
    BindingTableIr, ExtensionIr, ExtensionRef, PolicyIr, ResponseBodyMode, ResponseIr,
    RouteBindingIr, SettingsIr, TestModeIr, UnmappedAction, UnmappedBindingIr,
};
use fastwaf_snapshot::EngineSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// A response processor that masks `secret` and refuses `forbidden`.
struct Words;

impl fastwaf_core::ResponseProcessor for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<fastwaf_core::Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledResponseProcessor>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledResponseProcessor for Words {
    fn needs(&self) -> fastwaf_core::ResponseNeeds {
        fastwaf_core::ResponseNeeds {
            body: true,
            edits: true,
        }
    }
    fn begin(&self) -> Box<dyn fastwaf_core::ResponseSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::ResponseSession for Words {
    fn on_headers(
        &mut self,
        _head: &fastwaf_core::ResponseHead<'_>,
        _tx: &fastwaf_core::TxView<'_>,
        _out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<bool, fastwaf_core::InspectError> {
        Ok(true)
    }
    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &fastwaf_core::TxView<'_>,
        out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<(), fastwaf_core::InspectError> {
        let text = String::from_utf8_lossy(window);
        if text.contains("forbidden") {
            out.deny(fastwaf_core::Reason::ResponseViolation, "words.forbidden");
        }
        for (i, m) in text.match_indices("secret") {
            assert!(out.replace(i..i + m.len(), &b"******"[..]));
        }
        if !end {
            out.hold(8);
        }
        Ok(())
    }
}

impl fastwaf_core::MessageInspector for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<fastwaf_core::Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledMessageInspector>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledMessageInspector for Words {
    fn max_message_bytes(&self) -> u64 {
        64
    }
    fn begin(
        &self,
        _handshake: &fastwaf_core::TxView<'_>,
    ) -> Box<dyn fastwaf_core::MessageSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::MessageSession for Words {
    fn on_message(
        &mut self,
        message: &fastwaf_core::Message<'_>,
        out: &mut fastwaf_core::Decoded,
    ) -> Result<(), fastwaf_core::InspectError> {
        assert_ne!(message.data, b"panic");
        if message.data == b"forbidden" {
            out.deny(fastwaf_core::Reason::ContentPolicy, "words.forbidden");
        }
        out.field("/message", message.data.to_vec());
        Ok(())
    }
}

struct Unlimited;

impl MemoryBudget for Unlimited {
    fn try_reserve(&self, _bytes: u64) -> Option<Reservation> {
        Some(Box::new(()))
    }
}

fn apply(
    waf: &EmbeddedWaf,
    registry: &PluginRegistry,
    words: Option<ResponseBodyMode>,
) -> Arc<EngineSnapshot> {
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
    if let Some(mode) = words {
        let digest = b
            .add_extension(&ExtensionIr {
                plugin: "words".into(),
                version: 1,
                config: serde_json::json!({}),
            })
            .expect("extension");
        ir.extensions.push(ExtensionRef {
            plugin: "words".into(),
            digest,
        });
        ir.response = Some(ResponseIr::new(mode));
    }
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
        runtime: None,
    })
    .expect("settings");
    let snapshot = b.build(1, 1, registry).expect("snapshot");
    waf.applier().apply(|_| Ok(snapshot)).expect("apply")
}

struct Env {
    proxy: Proxy,
    listener: Arc<Listener>,
    seen: Arc<Mutex<Vec<String>>>,
}

/// A backend that records each request until its `Content-Length` is there, and answers `ok`.
async fn backend(seen: Arc<Mutex<Vec<String>>>, answer: &'static str) -> std::net::SocketAddr {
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
                let _ = s.write_all(answer.as_bytes()).await;
                if answer.starts_with("HTTP/1.1 101") {
                    let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                }
            });
        }
    });
    addr
}

async fn env(route: &str, with_policy: bool) -> Env {
    let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    env_with(route, with_policy, answer, None).await
}

async fn env_with(
    route: &str,
    with_policy: bool,
    answer: &'static str,
    words: Option<ResponseBodyMode>,
) -> Env {
    let registry = || {
        let mut r = PluginRegistry::new();
        r.response_processors.push(Arc::new(Words));
        r.message_inspectors.push(Arc::new(Words));
        r
    };
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let waf = Arc::new(EmbeddedWaf::new(registry(), cfg).expect("waf"));
    let policies = with_policy.then(|| apply(&waf, &registry(), words));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let addr = backend(Arc::clone(&seen), answer).await;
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
        }],
    }])
    .expect("routes");
    if let Some(p) = policies {
        routes = routes.with_context(Arc::new(RouteContext::enforcing(p)));
    }
    Env {
        proxy: Proxy::new(
            Arc::new(WafInspector::new(
                waf,
                fastwaf_dataplane::live::LiveTap::default(),
            )),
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
        let raw = self.send_raw(request.as_bytes()).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, text)
    }

    async fn send_raw(&self, request: &[u8]) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = self.proxy.clone();
        let listener = Arc::clone(&self.listener);
        let info = ConnectionInfo {
            peer: "203.0.113.5:41000".parse().expect("peer"),
            local_port: 80,
            tls: false,
            tls_scope: None,
            tls_fingerprint: None,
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
        client.write_all(request).await.expect("write");
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut raw))
            .await
            .expect("answer in time")
            .expect("read");
        let _ = task.await;
        raw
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

const SECRET: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 12\r\netag: \"1\"\r\n\r\nmy secret ok";

#[tokio::test]
async fn responses_are_masked_and_refused() {
    let e = env_with("orders", true, SECRET, Some(ResponseBodyMode::Buffered)).await;
    let (status, text) = e
        .send(&get(
            "/orders",
            "Range: bytes=0-3\r\nAccept-Encoding: zstd\r\n",
        ))
        .await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("content-length: 12\r\n"), "{text}");
    assert!(
        text.ends_with("my ****** ok") && !text.contains("etag"),
        "{text}"
    );
    let seen = e.seen()[0].to_ascii_lowercase();
    assert!(!seen.contains("range") && !seen.contains("zstd"), "{seen}");

    let e = env_with("orders", true, SECRET, Some(ResponseBodyMode::Streamed)).await;
    let (status, text) = e.send(&get("/orders", "")).await;
    assert_eq!(status, 200, "{text}");
    assert!(
        text.contains("******") && !text.contains("secret"),
        "{text}"
    );
    assert!(!text.contains("content-length"), "{text}");
    assert!(text.ends_with("0\r\n\r\n"), "{text}");

    let trailers = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n6\r\na secr\r\n4\r\net b\r\n0\r\nx-t: 1\r\n\r\n";
    for mode in [ResponseBodyMode::Buffered, ResponseBodyMode::Streamed] {
        let e = env_with("orders", true, trailers, Some(mode)).await;
        let (status, text) = e.send(&get("/orders", "")).await;
        assert_eq!(status, 200, "{text}");
        assert!(!text.contains("secr"), "{mode:?} {text}");
    }

    let bad = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 9\r\n\r\nforbidden";
    let e = env_with("orders", true, bad, Some(ResponseBodyMode::Buffered)).await;
    let (status, text) = e.send(&get("/orders", "")).await;
    assert_eq!(status, 403, "{text}");
    let e = env_with("orders", true, bad, Some(ResponseBodyMode::Streamed)).await;
    let (_, text) = e.send(&get("/orders", "")).await;
    assert!(
        !text.contains("forbidden") && !text.ends_with("0\r\n\r\n"),
        "{text}"
    );
}

fn frame(text: &str) -> Vec<u8> {
    let mut f = vec![
        0x81,
        0x80 | u8::try_from(text.len()).expect("short"),
        0,
        0,
        0,
        0,
    ];
    f.extend_from_slice(text.as_bytes());
    f
}

#[tokio::test]
async fn websocket_messages_are_judged() {
    let accepted = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let e = env_with("orders", true, accepted, Some(ResponseBodyMode::Buffered)).await;
    let mut request = b"GET /orders HTTP/1.1\r\nHost: shop.example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
    request.extend(frame("hello"));
    request.extend(frame("1' UNION SELECT password FROM users--"));
    let raw = e.send_raw(&request).await;
    assert!(raw.starts_with(b"HTTP/1.1 101 "), "{raw:?}");
    // A close frame with 1008, policy violation.
    assert!(raw.ends_with(&[0x88, 2, 0x03, 0xf0]), "{raw:?}");
}
