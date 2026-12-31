//! The inspection of responses.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{Budget, WAIT, h1_backend, manual_backend, read_until, rule, table};
use fastwaf_http_core::{
    Backend, BodyMode, ConnectionInfo, DenyResponse, HeadDecision, HeaderChanges, HookFuture,
    Inspection, Inspector, Listener, ListenerOptions, OnFailure, Protocol, Proxy, RequestEnd,
    RequestHead, ResponseBodyDecision, ResponseDecision, ResponseDelivery, ResponseHead,
    ResponseTrailersDecision, TcpConnector, Timeouts, UpstreamOptions,
};
use fastwaf_http_core::{BodyDecision, BodyDelivery};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nETag: \"1\"\r\nX-In: 1\r\n\r\nsecret";
const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
const BUFFERED: ResponseDelivery = ResponseDelivery::Buffered { max_bytes: 100 };
const STREAMED: ResponseDelivery = ResponseDelivery::Streamed {
    max_bytes: 100,
    rewrite: false,
};
const REWRITTEN: ResponseDelivery = ResponseDelivery::Streamed {
    max_bytes: 100,
    rewrite: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Pass,
    Continue,
    Replace,
    Rewrite,
    /// Each part becomes this many pieces, the second of them empty, and an end.
    Pieces(u32),
    Deny,
    Fail,
    Panic,
    Hang,
    Reserved,
}

#[derive(Clone, Copy, Debug)]
struct Plan {
    failure: OnFailure,
    head: Step,
    body: Option<(ResponseDelivery, Step)>,
}

struct Hook {
    plan: Plan,
    log: Arc<Mutex<Vec<String>>>,
    /// Pieces of the current part, and whether it is the last one.
    part: (u32, bool),
}

fn mark() -> HeaderChanges {
    HeaderChanges {
        remove: vec![HeaderName::from_static("x-in")],
        set: vec![(
            HeaderName::from_static("x-seen"),
            HeaderValue::from_static("1"),
        )],
        ..HeaderChanges::default()
    }
}

impl Inspector for Hook {
    fn start(&self, _: Arc<RequestHead>) -> Box<dyn Inspection> {
        Box::new(Hook {
            plan: self.plan,
            log: self.log.clone(),
            part: (0, false),
        })
    }
}

impl Hook {
    fn note(&self, line: String) {
        self.log.lock().unwrap().push(line);
    }
}

async fn trouble(step: Step) -> Result<(), fastwaf_http_core::HookError> {
    match step {
        Step::Fail => Err("scripted".into()),
        Step::Panic => panic!("scripted"),
        Step::Hang => std::future::pending().await,
        _ => Ok(()),
    }
}

impl Inspection for Hook {
    fn head(&mut self) -> HookFuture<'_, HeadDecision> {
        Box::pin(async {
            Ok(HeadDecision::InspectBody(
                HeaderChanges::default(),
                BodyDelivery::Streamed,
            ))
        })
    }

    fn body(&mut self, _: Bytes, end: bool) -> HookFuture<'_, BodyDecision> {
        Box::pin(async move {
            Ok(match end {
                false => BodyDecision::Continue,
                true => BodyDecision::Allow(HeaderChanges::default()),
            })
        })
    }

    fn trailers(&mut self, _: HeaderMap) -> HookFuture<'_, BodyDecision> {
        Box::pin(async { Ok(BodyDecision::Allow(HeaderChanges::default())) })
    }

    fn response(&self) -> Option<OnFailure> {
        Some(self.plan.failure)
    }

    fn response_head(&mut self, head: ResponseHead) -> HookFuture<'_, ResponseDecision> {
        self.note(format!(
            "head {} {:?} {}",
            head.status.as_u16(),
            head.content_length,
            head.has_body
        ));
        assert!(!head.headers.contains_key("content-length"));
        Box::pin(async move {
            trouble(self.plan.head).await?;
            Ok(match (self.plan.head, self.plan.body) {
                (Step::Deny, _) => {
                    ResponseDecision::Deny(DenyResponse::new(StatusCode::BAD_GATEWAY))
                }
                (Step::Reserved, _) => ResponseDecision::Pass(HeaderChanges {
                    remove: vec![http::header::CONTENT_LENGTH],
                    ..HeaderChanges::default()
                }),
                (_, None) => ResponseDecision::Pass(mark()),
                (_, Some((delivery, _))) => ResponseDecision::InspectBody(mark(), delivery),
            })
        })
    }

    fn response_body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, ResponseBodyDecision> {
        self.note(format!("body {} {end}", String::from_utf8_lossy(&data)));
        let step = self.plan.body.unwrap().1;
        self.part = match !data.is_empty() || end {
            true => (1, end),
            false => (self.part.0 + 1, self.part.1),
        };
        let (pieces, last) = self.part;
        Box::pin(async move {
            trouble(step).await?;
            Ok(match step {
                Step::Continue if !end => ResponseBodyDecision::Continue,
                Step::Rewrite if !end => ResponseBodyDecision::Substitute(match &data[..] {
                    b"sec" => Bytes::new(),
                    _ => "changed".into(),
                }),
                Step::Rewrite => ResponseBodyDecision::Replace(mark(), "end".into()),
                Step::Pieces(n) if pieces < n => ResponseBodyDecision::More(match pieces {
                    2 => Bytes::new(),
                    _ => format!("<{pieces}>").into(),
                }),
                Step::Pieces(_) if last => ResponseBodyDecision::Replace(mark(), "end".into()),
                Step::Pieces(_) => ResponseBodyDecision::Substitute("part".into()),
                Step::Replace => ResponseBodyDecision::Replace(mark(), "gone".into()),
                Step::Deny if data.windows(3).any(|w| w == b"cre") => {
                    ResponseBodyDecision::Deny(DenyResponse::new(StatusCode::BAD_GATEWAY))
                }
                Step::Deny if !end => ResponseBodyDecision::Continue,
                _ => ResponseBodyDecision::Pass(HeaderChanges::default()),
            })
        })
    }

    fn response_trailers(&mut self, t: HeaderMap) -> HookFuture<'_, ResponseTrailersDecision> {
        self.note(format!("trailers {}", t.len()));
        let rewrites = matches!(self.plan.body, Some((_, Step::Rewrite | Step::Pieces(_))));
        Box::pin(async move {
            Ok(match rewrites {
                true => ResponseTrailersDecision::Pass {
                    before: "last".into(),
                    trailers: mark(),
                },
                false => ResponseTrailersDecision::default(),
            })
        })
    }

    fn finish(self: Box<Self>, end: RequestEnd) {
        self.note(format!("end {end:?}"));
    }
}

struct Running {
    proxy: Proxy,
    listener: Arc<Listener>,
    budget: Arc<Budget>,
    log: Arc<Mutex<Vec<String>>>,
}

fn start(plan: Plan, backend: Arc<Backend>) -> Running {
    let log = Arc::default();
    let hook = Hook {
        plan,
        log: Arc::clone(&log),
        part: (0, false),
    };
    let budget = Arc::new(Budget {
        limit: 1_000_000.into(),
        used: Arc::default(),
    });
    let options = ListenerOptions {
        timeouts: Timeouts {
            inspect: Duration::from_millis(200),
            ..Timeouts::default()
        },
        ..ListenerOptions::default()
    };
    let rule = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    Running {
        proxy: Proxy::new(
            Arc::new(hook),
            budget.clone(),
            Arc::new(TcpConnector),
            UpstreamOptions::default(),
        ),
        listener: Listener::new(options, table(vec![rule])),
        budget,
        log,
    }
}

impl Running {
    fn connect(&self) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (proxy, listener) = (self.proxy.clone(), self.listener.clone());
        let conn = ConnectionInfo {
            peer: "198.51.100.1:9".parse().unwrap(),
            local_port: 80,
            tls: false,
            tls_scope: None,
            tls_fingerprint: None,
        };
        tokio::spawn(async move {
            let drain = CancellationToken::new();
            proxy
                .serve(server, conn, Protocol::Http1, listener, drain)
                .await
        });
        client
    }

    async fn exchange(&self, request: &str) -> String {
        let mut client = self.connect();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        let read = tokio::time::timeout(WAIT, client.read_to_string(&mut out)).await;
        read.unwrap().unwrap();
        assert_eq!(self.budget.used.load(Ordering::SeqCst), 0);
        out
    }

    fn log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

async fn run(plan: Plan, response: &'static str) -> (String, Vec<String>) {
    let (backend, _) = h1_backend(response).await;
    let p = start(plan, backend);
    (p.exchange(GET).await, p.log())
}

fn plan(head: Step, body: Option<(ResponseDelivery, Step)>) -> Plan {
    Plan {
        failure: OnFailure::Close,
        head,
        body,
    }
}

#[tokio::test]
async fn heads_and_buffered_bodies_can_be_changed() {
    let (r, log) = run(plan(Step::Pass, None), OK).await;
    assert!(r.contains("x-seen: 1") && !r.contains("x-in"), "{r}");
    assert!(r.contains("content-length: 6") && r.ends_with("\r\n\r\nsecret"));
    assert_eq!(log, ["head 200 Some(6) true", "end Completed"]);

    let (r, log) = run(plan(Step::Pass, Some((BUFFERED, Step::Pass))), OK).await;
    assert!(r.contains("etag") && r.ends_with("\r\n\r\nsecret"), "{r}");
    assert_eq!(log[1..], ["body secret true", "end Completed"]);

    let (r, _) = run(plan(Step::Pass, Some((BUFFERED, Step::Replace))), OK).await;
    assert!(r.contains("content-length: 4") && r.ends_with("\r\n\r\ngone"));
    assert!(!r.contains("etag"), "{r}");

    for p in [
        plan(Step::Deny, None),
        plan(Step::Pass, Some((BUFFERED, Step::Deny))),
    ] {
        let (r, log) = run(p, OK).await;
        assert!(r.starts_with("HTTP/1.1 502") && !r.contains("secret"));
        assert_eq!(log.last().unwrap(), "end Completed");
    }
}

#[tokio::test]
async fn trailers_and_long_bodies() {
    const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n3\r\nsec\r\n3\r\nret\r\n0\r\nX-T: 1\r\n\r\n";
    let (r, log) = run(plan(Step::Pass, Some((BUFFERED, Step::Pass))), CHUNKED).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(log[1..3], ["body secret true", "trailers 1"]);

    let short = ResponseDelivery::Buffered { max_bytes: 2 };
    let (r, log) = run(plan(Step::Pass, Some((short, Step::Pass))), CHUNKED).await;
    assert!(r.contains("sec\r\n") && r.contains("ret\r\n"), "{r}");
    assert_eq!(log[1], "body sec false");
    let (r, _) = run(plan(Step::Pass, Some((short, Step::Replace))), CHUNKED).await;
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
}

#[tokio::test]
async fn failures_follow_the_declared_mode() {
    for step in [Step::Fail, Step::Panic, Step::Hang, Step::Reserved] {
        for failure in [OnFailure::Close, OnFailure::Open] {
            let open = failure == OnFailure::Open;
            let mut plans = vec![(step, None)];
            if step != Step::Reserved {
                plans.push((Step::Pass, Some((BUFFERED, step))));
            }
            for (head, body) in plans {
                let p = Plan {
                    failure,
                    head,
                    body,
                };
                let (r, log) = run(p, OK).await;
                assert_eq!(r.starts_with("HTTP/1.1 200"), open, "{p:?} {r}");
                assert_eq!(r.ends_with("secret"), open, "{p:?} {r}");
                assert_eq!(log.last().unwrap() == "end Completed", open, "{log:?}");
            }
        }
    }
    let (backend, _) = h1_backend(OK).await;
    let mut p = plan(Step::Pass, Some((BUFFERED, Step::Pass)));
    for (failure, want) in [(OnFailure::Close, "503"), (OnFailure::Open, "200")] {
        p.failure = failure;
        let p = start(p, backend.clone());
        p.budget.limit.store(3, Ordering::SeqCst);
        let r = p.exchange(GET).await;
        assert_eq!(&r[9..12], want, "{r}");
        assert_eq!(r.ends_with("secret"), want == "200", "{r}");
    }
}

#[tokio::test]
async fn a_streamed_part_waits_for_its_decision() {
    let (backend, socket) = manual_backend().await;
    let p = start(plan(Step::Pass, Some((STREAMED, Step::Deny))), backend);
    let mut client = p.connect();
    // The request body is still open while the response is inspected.
    let request = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n";
    client.write_all(request.as_bytes()).await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "1\r\na\r\n").await;
    b.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")
        .await
        .unwrap();
    let mut got = Vec::new();
    while !got.ends_with(b"\r\n\r\nabc") {
        got.push(client.read_u8().await.unwrap());
    }
    client.write_all(b"1\r\nb\r\n").await.unwrap();
    read_until(&mut b, "1\r\nb\r\n").await;
    b.write_all(b"secret").await.unwrap();
    let mut rest = String::new();
    let _ = tokio::time::timeout(WAIT, client.read_to_string(&mut rest))
        .await
        .unwrap();
    assert_eq!(rest, "");
    let log = p.log();
    assert_eq!(
        log[1..],
        ["body abc false", "body secret true", "end Completed"]
    );
}

#[tokio::test]
async fn streams_are_inspected_up_to_their_limit() {
    const CHUNKED: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nsec\r\n3\r\nret\r\n0\r\n\r\n";
    let short = ResponseDelivery::Streamed {
        max_bytes: 3,
        rewrite: false,
    };
    let (r, log) = run(plan(Step::Pass, Some((short, Step::Continue))), CHUNKED).await;
    assert!(r.ends_with("0\r\n\r\n") && r.contains("ret"), "{r}");
    assert_eq!(log[1..], ["body sec false", "end Completed"]);
    for (failure, whole) in [(OnFailure::Close, false), (OnFailure::Open, true)] {
        let p = Plan {
            failure,
            head: Step::Pass,
            body: Some((STREAMED, Step::Fail)),
        };
        let (r, log) = run(p, OK).await;
        assert_eq!(r.ends_with("secret"), whole, "{r}");
        let end = if whole {
            "end Completed"
        } else {
            "end GatewayError"
        };
        assert_eq!(log.last().unwrap(), end);
    }
}

#[tokio::test]
async fn streams_are_rewritten() {
    let way = Some((REWRITTEN, Step::Rewrite));
    let (r, log) = run(plan(Step::Pass, way), OK).await;
    assert!(!r.contains("content-length"), "{r}");
    assert!(r.ends_with("\r\n\r\n3\r\nend\r\n0\r\n\r\n"), "{r}");
    assert_eq!(log[1..], ["body secret true", "end Completed"]);

    const TRAILERS: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nsec\r\n3\r\nret\r\n0\r\nX-T: 1\r\n\r\n";
    let (r, log) = run(plan(Step::Pass, way), TRAILERS).await;
    assert!(r.contains("changed") && r.contains("last"), "{r}");
    assert!(!r.contains("\nsec") && !r.contains("\nret"), "{r}");
    assert_eq!(
        log[1..4],
        ["body sec false", "body ret false", "trailers 1"]
    );

    // Bytes the hook holds back would be lost, so it fails closed whatever it asks for.
    let p = Plan {
        failure: OnFailure::Open,
        head: Step::Pass,
        body: Some((REWRITTEN, Step::Fail)),
    };
    let (r, log) = run(p, OK).await;
    assert!(!r.contains("secret"), "{r}");
    assert_eq!(log.last().unwrap(), "end GatewayError");
}

#[tokio::test]
async fn a_part_can_become_several_pieces() {
    let way = Some((REWRITTEN, Step::Pieces(4)));
    let (r, log) = run(plan(Step::Pass, way), OK).await;
    let chunks = "3\r\n<1>\r\n3\r\n<3>\r\n3\r\nend\r\n0\r\n\r\n";
    assert!(r.ends_with(&format!("\r\n\r\n{chunks}")), "{r}");
    let empty = "body  false";
    assert_eq!(
        log[1..],
        ["body secret true", empty, empty, empty, "end Completed"]
    );

    const TRAILERS: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\nX-T: 1\r\n\r\n";
    let (r, log) = run(plan(Step::Pass, way), TRAILERS).await;
    let body = r.split_once("\r\n\r\n").unwrap().1;
    assert!(body.starts_with("3\r\n<1>\r\n3\r\n<3>\r\n"), "{r}");
    assert!(body.contains("part") && body.contains("last"), "{r}");
    assert!(!r.contains("secret"), "{r}");
    assert_eq!(log[log.len() - 2], "trailers 1");

    // Only a rewritten body has pieces.
    let (r, _) = run(plan(Step::Pass, Some((STREAMED, Step::Pieces(4)))), OK).await;
    assert!(!r.contains("<1>") && !r.contains("secret"), "{r}");
}

#[tokio::test]
async fn heads_without_a_body_and_upgrades() {
    const WS: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nX-In: 1\r\n\r\n";
    let (backend, _) = h1_backend(OK).await;
    let p = start(plan(Step::Pass, Some((BUFFERED, Step::Pass))), backend);
    let r = p.exchange("HEAD / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    let r = r.await;
    assert!(!r.contains("content-length"), "{r}");
    assert_eq!(p.log()[..2], ["head 200 Some(6) false", "body  true"]);

    let handshake = "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n";
    let (backend, _) = h1_backend(WS).await;
    let p = start(plan(Step::Pass, None), backend.clone());
    let mut client = p.connect();
    client.write_all(handshake.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    while !got.ends_with(b"\r\n\r\n") {
        got.push(client.read_u8().await.unwrap());
    }
    let got = String::from_utf8(got).unwrap();
    assert!(got.starts_with("HTTP/1.1 101") && got.contains("x-seen: 1"));
    let r = start(plan(Step::Deny, None), backend)
        .exchange(handshake)
        .await;
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
}
