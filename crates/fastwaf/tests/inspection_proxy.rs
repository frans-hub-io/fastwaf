//! The inspection fields of a `FastWafPolicy` on FastWAF's own gateway proxy: the
//! controller compiles the policy, the proxy serves a route with it.

use std::sync::Arc;
use std::time::Duration;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::offline::{self, OfflineInput};
use fastwaf_core::RouteKind;
use fastwaf_dataplane::DataPlaneConfig;
use fastwaf_dataplane::embedded::EmbeddedWaf;
use fastwaf_gw_proxy::http::RouteContext;
use fastwaf_gw_proxy::waf::{WafInspector, route_id};
use fastwaf_http_core::{
    Backend, BackendProtocol, BodyMode, ConnectionInfo, Listener, ListenerOptions, MemoryBudget,
    Protocol, Proxy, Reservation, RouteSpec, RouteTable, RuleSpec, RuleTimeouts, TcpConnector,
    UpstreamOptions, WeightedBackend,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct Unlimited;

impl MemoryBudget for Unlimited {
    fn try_reserve(&self, _bytes: u64) -> Option<Reservation> {
        Some(Box::new(()))
    }
}

const CARD: &str = r#"{"card":"4111111111111111"}"#;

/// Answers `/ws` with 101 and echoes; every other request with a card number, or with the secret
/// its path asks for.
async fn backend() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&raw).into_owned();
                if head.starts_with("GET /ws") {
                    let accept = "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    let _ = s.write_all(accept.as_bytes()).await;
                    let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                    return;
                }
                let body = if head.starts_with("GET /key") {
                    "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"
                } else {
                    CARD
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
    addr
}

struct Gateway {
    proxy: Proxy,
    listener: Arc<Listener>,
}

async fn gateway(defaults: &str) -> Gateway {
    let text = format!(
        "apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: orders, namespace: shop}}
spec:
  targetRefs:
    - {{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}}
  defaults: {defaults}
"
    );
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let plugins = fastwaf::community_registry();

    let mut input = OfflineInput::new(offline::read_documents(&text).unwrap());
    let no_rules = fastwaf_ir::RuleSet {
        name: "test".into(),
        version: "0".into(),
        rules: Vec::new(),
    };
    input.builtin = Some(BuiltinRules::from_rule_set(no_rules).unwrap());
    input.plugins = plugins.clone();
    let r = offline::run(input).await.unwrap();
    assert!(r.failures().is_empty(), "{:?}", r.failures());

    let waf = Arc::new(EmbeddedWaf::new(plugins.clone(), cfg).unwrap());
    let policies = waf
        .applier()
        .apply(|current| {
            fastwaf_snapshot::apply::build_snapshot(
                &r.manifest,
                &r.objects,
                current,
                &plugins,
                &fastwaf_engine::CompileLimits::default(),
            )
            .map_err(|e| e[0].clone())
        })
        .unwrap();
    let routes = RouteTable::compile(&[RouteSpec {
        id: route_id(RouteKind::HttpRoute, "shop", "orders"),
        created: 0,
        hostnames: Vec::new(),
        rules: vec![RuleSpec {
            index: None,
            matches: Vec::new(),
            filters: Vec::new(),
            backends: vec![WeightedBackend::new(Backend::new(
                BackendProtocol::Http1,
                None,
                vec![backend().await],
            ))],
            timeouts: RuleTimeouts::default(),
            connect_attempts: None,
            body: BodyMode::Inspect {
                max_bytes: 1024 * 1024,
            },
        }],
    }])
    .unwrap()
    .with_context(Arc::new(RouteContext::enforcing(policies)));
    Gateway {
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
    }
}

impl Gateway {
    /// Sends `request`, then `more` after the first answer, and returns everything received.
    async fn send(&self, request: &str, more: &[u8]) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (proxy, listener) = (self.proxy.clone(), Arc::clone(&self.listener));
        let info = ConnectionInfo {
            peer: "203.0.113.5:41000".parse().unwrap(),
            local_port: 80,
            tls: false,
            tls_scope: None,
            tls_fingerprint: None,
        };
        let stop = CancellationToken::new();
        let task = tokio::spawn(async move {
            proxy
                .serve(server, info, Protocol::Http1, listener, stop)
                .await
        });
        client.write_all(request.as_bytes()).await.unwrap();
        let mut out = vec![0; 4096];
        let n = client.read(&mut out).await.unwrap();
        out.truncate(n);
        if !more.is_empty() {
            client.write_all(more).await.unwrap();
        }
        let rest = client.read_to_end(&mut out);
        tokio::time::timeout(Duration::from_secs(10), rest)
            .await
            .expect("the connection ends")
            .unwrap();
        drop(client);
        let _ = task.await;
        out
    }

    async fn get(&self, path: &str) -> String {
        let request =
            format!("GET {path} HTTP/1.1\r\nhost: shop.example.com\r\nconnection: close\r\n\r\n");
        String::from_utf8_lossy(&self.send(&request, &[]).await).into_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responses_are_masked_and_blocked() {
    for mode in ["buffered", "streamed"] {
        let g = gateway(&format!(
            "{{responseInspection: {{bodyMode: {mode}, dlp: {{rules: [{{name: cards, detect: cardNumber, action: mask, keepLast: 4}}, {{name: keys, detect: secrets, action: block}}]}}}}}}"
        ))
        .await;
        let masked = g.get("/orders").await;
        assert!(masked.starts_with("HTTP/1.1 200"), "{mode}: {masked}");
        assert!(!masked.contains("411111111111"), "{mode}: {masked}");
        assert!(masked.contains("1111\"}"), "{mode}: {masked}");
        let blocked = g.get("/key").await;
        assert!(!blocked.contains("MIGHAgEA"), "{mode}: {blocked}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_queries_that_are_too_deep_are_refused() {
    let g = gateway("{protocols: {graphql: {paths: [/graphql], maxDepth: 2}}}").await;
    let post = async |query: &str| {
        let body = serde_json::json!({ "query": query }).to_string();
        let request = format!(
            "POST /graphql HTTP/1.1\r\nhost: shop.example.com\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        String::from_utf8_lossy(&g.send(&request, &[]).await).into_owned()
    };
    let ok = post("{ order { id } }").await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let deep = post("{ order { items { product { id } } } }").await;
    assert!(deep.starts_with("HTTP/1.1 400"), "{deep}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_messages_are_inspected() {
    let g = gateway("{protocols: {websocket: {requireJson: true}}}").await;
    let handshake = "GET /ws HTTP/1.1\r\nhost: shop.example.com\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    // A masked text frame that says `hello`, with the key 0.
    let frame = [&[0x81, 0x85, 0, 0, 0, 0][..], b"hello"].concat();
    let out = g.send(handshake, &frame).await;
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(out.starts_with(b"HTTP/1.1 101"), "{out:?}");
    assert_eq!(&out[end..end + 1], &[0x88], "a close frame");
    assert_eq!(u16::from_be_bytes([out[end + 2], out[end + 3]]), 1007);
}
