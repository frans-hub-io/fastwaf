//! WebSocket frames between a client and a backend.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{WAIT, manual_backend, read_until, rule, table};
use fastwaf_http_core::{BodyDecision, BodyDelivery};
use fastwaf_http_core::{
    BodyMode, ConnectionInfo, Filter, HeadDecision, HeaderChanges, HookFuture, Http2Options,
    Inspection, Inspector, Listener, ListenerOptions, MessageDecision, MessageInspection,
    OnFailure, Protocol, Proxy, RequestEnd, RequestHead, TcpConnector, UpstreamOptions,
    WebSocketMessage, WebSocketOptions,
};
use http::{HeaderMap, Method, Request, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const HANDSHAKE: &str = "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

struct Hook {
    mode: Option<OnFailure>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Inspector for Hook {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        assert_eq!(head.method, Method::GET);
        assert!(head.websocket);
        Box::new(Hook {
            mode: self.mode,
            log: self.log.clone(),
        })
    }
}

impl Inspection for Hook {
    fn head(&mut self) -> HookFuture<'_, HeadDecision> {
        Box::pin(async { Ok(HeadDecision::Allow(HeaderChanges::default())) })
    }

    fn body(&mut self, _: Bytes, _: bool) -> HookFuture<'_, BodyDecision> {
        unreachable!("{:?}", BodyDelivery::Streamed)
    }

    fn trailers(&mut self, _: HeaderMap) -> HookFuture<'_, BodyDecision> {
        unreachable!()
    }

    fn websocket(&self) -> Option<MessageInspection> {
        self.mode.map(|on_failure| MessageInspection {
            on_failure,
            max_message_bytes: 0,
        })
    }

    fn websocket_message(&mut self, m: WebSocketMessage) -> HookFuture<'_, MessageDecision> {
        let text = String::from_utf8_lossy(&m.data).into_owned();
        let line = format!("{} {} {text}", m.from_client, m.text);
        self.log.lock().unwrap().push(line);
        Box::pin(async move {
            match text.as_str() {
                "fail" => Err("scripted".into()),
                "attack" => Ok(MessageDecision::Close {
                    code: 4000,
                    reason: "no".into(),
                }),
                _ => Ok(MessageDecision::Forward),
            }
        })
    }

    fn finish(self: Box<Self>, end: RequestEnd) {
        self.log.lock().unwrap().push(format!("end {end:?}"));
    }
}

struct Env {
    client: DuplexStream,
    socket: TcpListener,
    log: Arc<Mutex<Vec<String>>>,
    drain: CancellationToken,
    used: Arc<std::sync::atomic::AtomicU64>,
}

async fn start(
    mode: Option<OnFailure>,
    limits: Option<WebSocketOptions>,
    protocol: Protocol,
) -> Env {
    let (backend, socket) = manual_backend().await;
    let log = Arc::<Mutex<Vec<String>>>::default();
    let hook = Hook {
        mode,
        log: log.clone(),
    };
    let budget = Arc::new(common::Budget {
        limit: 1_000_000.into(),
        used: Arc::default(),
    });
    let used = budget.used.clone();
    let proxy = Proxy::new(
        Arc::new(hook),
        budget,
        Arc::new(TcpConnector),
        UpstreamOptions::default(),
    );
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    r.filters = limits.map(Filter::WebSocket).into_iter().collect();
    let options = ListenerOptions {
        http2: Http2Options {
            websocket: true,
            ..Http2Options::default()
        },
        timeouts: fastwaf_http_core::Timeouts {
            drain: Duration::from_millis(200),
            ..Default::default()
        },
        ..ListenerOptions::default()
    };
    let listener = Listener::new(options, table(vec![r]));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let conn = ConnectionInfo {
        peer: "198.51.100.1:9".parse().unwrap(),
        local_port: 80,
        tls: false,
        tls_scope: None,
        tls_fingerprint: None,
    };
    let drain = CancellationToken::new();
    let token = drain.clone();
    tokio::spawn(async move { proxy.serve(server, conn, protocol, listener, token).await });
    Env {
        client,
        socket,
        log,
        drain,
        used,
    }
}

async fn head(c: &mut (impl AsyncRead + Unpin)) -> String {
    let mut out = Vec::new();
    while !out.ends_with(b"\r\n\r\n") {
        out.push(c.read_u8().await.unwrap());
    }
    String::from_utf8(out).unwrap()
}

impl Env {
    async fn open(&mut self, extra: &str) -> (TcpStream, String) {
        self.client.write_all(HANDSHAKE.as_bytes()).await.unwrap();
        self.accept(ACCEPT, extra).await
    }

    async fn accept(&mut self, accept: &str, extra: &str) -> (TcpStream, String) {
        let (mut b, _) = self.socket.accept().await.unwrap();
        let request = read_until(&mut b, "\r\n\r\n").await;
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n{extra}\r\n"
        );
        b.write_all(response.as_bytes()).await.unwrap();
        (b, request)
    }

    fn log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

fn frame(first: u8, masked: bool, data: &[u8]) -> Vec<u8> {
    let mut out = vec![first, u8::try_from(data.len()).unwrap()];
    if masked {
        out[1] |= 0x80;
        out.extend([1, 2, 3, 4]);
    }
    let key = if masked { [1, 2, 3, 4] } else { [0; 4] };
    out.extend(data.iter().zip(key.iter().cycle()).map(|(a, b)| a ^ b));
    out
}

/// A short frame: the first byte, whether it is masked, and the payload.
async fn get(io: &mut (impl AsyncRead + Unpin)) -> Option<(u8, bool, Vec<u8>)> {
    let read = async {
        let first = io.read_u8().await.ok()?;
        let second = io.read_u8().await.ok()?;
        let mut key = [0; 4];
        if second & 0x80 != 0 {
            io.read_exact(&mut key).await.ok()?;
        }
        let mut data = vec![0; usize::from(second & 0x7f)];
        io.read_exact(&mut data).await.ok()?;
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
        Some((first, second & 0x80 != 0, data))
    };
    tokio::time::timeout(WAIT, read).await.unwrap()
}

fn close(code: u16, reason: &str) -> Vec<u8> {
    [&code.to_be_bytes()[..], reason.as_bytes()].concat()
}

#[tokio::test]
async fn complete_messages_are_inspected_and_forwarded() {
    let mut e = start(Some(OnFailure::Close), None, Protocol::Http1).await;
    let (mut b, request) = e.open("").await;
    assert!(!request.contains("sec-websocket-extensions"), "{request}");
    assert!(head(&mut e.client).await.starts_with("HTTP/1.1 101"));

    e.client.write_all(&frame(0x01, true, b"he")).await.unwrap();
    e.client.write_all(&frame(0x89, true, b"p")).await.unwrap();
    assert_eq!(get(&mut b).await, Some((0x89, true, b"p".to_vec())));
    e.client
        .write_all(&frame(0x80, true, b"llo"))
        .await
        .unwrap();
    assert_eq!(get(&mut b).await, Some((0x81, true, b"hello".to_vec())));
    b.write_all(&frame(0x82, false, b"bin")).await.unwrap();
    assert_eq!(
        get(&mut e.client).await,
        Some((0x82, false, b"bin".to_vec()))
    );
    assert_eq!(e.log(), ["true true hello", "false false bin"]);

    e.client
        .write_all(&frame(0x88, true, &close(1000, "x")))
        .await
        .unwrap();
    assert_eq!(get(&mut b).await, Some((0x88, true, close(1000, "x"))));
    b.write_all(&frame(0x81, false, b"late")).await.unwrap();
    assert_eq!(
        get(&mut e.client).await,
        Some((0x81, false, b"late".to_vec()))
    );
    b.write_all(&frame(0x88, false, &close(1000, "")))
        .await
        .unwrap();
    assert_eq!(
        get(&mut e.client).await,
        Some((0x88, false, close(1000, "")))
    );
    assert_eq!(get(&mut e.client).await, None);
    assert_eq!(get(&mut b).await, None);
    assert_eq!(e.log(), ["false true late", "end Completed"]);
    assert_eq!(e.used.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refused_and_malformed_messages_close_both_sides() {
    let closed = |code, reason: &str| Some((0x88, false, close(code, reason)));
    for (mode, sent, want) in [
        (
            OnFailure::Close,
            frame(0x81, true, b"attack"),
            closed(4000, "no"),
        ),
        (
            OnFailure::Close,
            frame(0x81, true, b"fail"),
            closed(1011, ""),
        ),
        (OnFailure::Open, frame(0x81, false, b"x"), closed(1002, "")),
        (OnFailure::Open, frame(0xc1, true, b"x"), closed(1002, "")),
        (
            OnFailure::Open,
            frame(0x81, true, &[0xff]),
            closed(1007, ""),
        ),
        (
            OnFailure::Open,
            frame(0x81, true, b"longer than ten"),
            closed(1009, ""),
        ),
    ] {
        let limits = WebSocketOptions {
            max_message_bytes: 10,
            ..WebSocketOptions::default()
        };
        let mut e = start(Some(mode), Some(limits), Protocol::Http1).await;
        let (mut b, _) = e.open("").await;
        head(&mut e.client).await;
        e.client.write_all(&sent).await.unwrap();
        assert_eq!(get(&mut e.client).await, want);
        assert_eq!(get(&mut b).await, Some((0x88, true, close(1001, ""))));
        assert_eq!(get(&mut b).await, None);
    }
    let mut e = start(Some(OnFailure::Open), None, Protocol::Http1).await;
    let (mut b, _) = e.open("").await;
    head(&mut e.client).await;
    b.write_all(&frame(0x81, false, b"fail")).await.unwrap();
    assert_eq!(
        get(&mut e.client).await,
        Some((0x81, false, b"fail".to_vec()))
    );
    // A masked frame of the backend is its own fault.
    b.write_all(&frame(0x81, true, b"x")).await.unwrap();
    assert_eq!(get(&mut b).await, Some((0x88, true, close(1002, ""))));
    assert_eq!(get(&mut e.client).await, closed(1001, ""));
}

#[tokio::test]
async fn limits_work_without_an_inspector_and_drain_says_goodbye() {
    let limits = WebSocketOptions::default();
    let mut e = start(None, Some(limits), Protocol::Http1).await;
    let (mut b, _) = e.open("").await;
    head(&mut e.client).await;
    e.client
        .write_all(&frame(0x01, true, b"part"))
        .await
        .unwrap();
    assert_eq!(get(&mut b).await, Some((0x01, true, b"part".to_vec())));
    e.drain.cancel();
    assert_eq!(
        get(&mut e.client).await,
        Some((0x88, false, close(1001, "")))
    );
    assert_eq!(get(&mut b).await, Some((0x88, true, close(1001, ""))));

    // Without both it is a tunnel, extensions included.
    let mut e = start(None, None, Protocol::Http1).await;
    let (mut b, request) = e.open("").await;
    assert!(request.contains("permessage-deflate"));
    head(&mut e.client).await;
    e.client.write_all(b"anything").await.unwrap();
    let mut got = [0; 8];
    b.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"anything");
}

#[tokio::test]
async fn a_wrong_answer_of_the_backend_gives_502() {
    for (accept, extra) in [
        ("AAAA", ""),
        (ACCEPT, "Sec-WebSocket-Extensions: permessage-deflate\r\n"),
    ] {
        let mut e = start(Some(OnFailure::Open), None, Protocol::Http1).await;
        e.client.write_all(HANDSHAKE.as_bytes()).await.unwrap();
        let _backend = e.accept(accept, extra).await;
        assert!(head(&mut e.client).await.starts_with("HTTP/1.1 502"));
    }
}

#[tokio::test]
async fn websocket_over_http2() {
    for mode in [Some(OnFailure::Close), None] {
        let e = start(mode, None, Protocol::Http2).await;
        let (send, conn) = h2::client::Builder::new()
            .handshake(e.client)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut send = send.ready().await.unwrap();
        for _ in 0..100 {
            if send.is_extended_connect_protocol_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri("http://a/ws")
            .header("sec-websocket-version", "13")
            .body(())
            .unwrap();
        let protocol = h2::ext::Protocol::from_static("websocket");
        request.extensions_mut().insert(protocol);
        let (response, mut up) = send.send_request(request, false).unwrap();
        let (mut b, _) = e.socket.accept().await.unwrap();
        let request = read_until(&mut b, "\r\n\r\n").await;
        assert!(request.starts_with("GET /ws HTTP/1.1\r\n"), "{request}");
        let key = request.split("sec-websocket-key: ").nth(1).unwrap();
        let key = key.split("\r\n").next().unwrap();
        let accept = accept_for(key);
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        b.write_all(answer.as_bytes()).await.unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key("sec-websocket-accept"));
        let mut down = response.into_body();
        up.send_data(Bytes::from(frame(0x81, true, b"hi")), false)
            .unwrap();
        assert_eq!(get(&mut b).await, Some((0x81, true, b"hi".to_vec())));
        b.write_all(&frame(0x81, false, b"ho")).await.unwrap();
        let got = down.data().await.unwrap().unwrap();
        assert_eq!(got, frame(0x81, false, b"ho"));
        drop(b);
        while let Some(Ok(_)) = down.data().await {}
    }
}

fn accept_for(key: &str) -> String {
    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
    use base64::Engine as _;
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hash)
}
