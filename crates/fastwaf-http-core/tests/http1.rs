//! HTTP/1.1 clients and backends over loopback.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use fastwaf_http_core::{
    Backend, BackendProtocol, BackendTarget, BodyMode, HeadLimits, ListenerOptions, RouteTable,
    RuleTimeouts, Timeouts, UpstreamOptions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

fn status(response: &str) -> &str {
    response.get(9..12).unwrap_or(response)
}

fn post(body: &str) -> Vec<u8> {
    format!(
        "POST /p HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn ambiguous_requests_get_400_and_the_connection_closes() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup::default().start(backend).await;
    for (request, want) in [
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "400",
        ),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
            "400",
        ),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            "400",
        ),
        ("GET / HTTP/1.1\nHost: a\n\n", "400"),
        ("GET / HTTP/1.1\r\nHost : a\r\n\r\n", "400"),
        ("GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n 2\r\n\r\n", "400"),
        ("GET / HTTP/1.1\r\n\r\n", "400"),
        ("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "400"),
        ("CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n", "400"),
        (
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n",
            "400",
        ),
        ("GET /a%2fb HTTP/1.1\r\nHost: a\r\n\r\n", "400"),
        (
            "GET /../b HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            "400",
        ),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1;a\r\nx\r\n0\r\n\r\n",
            "400",
        ),
        ("GET / HTTP/1.1\r\nHost: a\r\nExpect: x\r\n\r\n", "417"),
        ("GET / HTTP/1.9\r\nHost: a\r\n\r\n", "505"),
    ] {
        let mut request = request.to_owned();
        if request.starts_with("GET /a%2f") {
            request = request.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
        }
        let response = p.exchange(request.as_bytes()).await;
        assert_eq!(status(&response), want, "{request:?}: {response:?}");
        assert!(response.contains("connection: close"), "{response:?}");
    }
    assert!(seen.requests().is_empty());
}

#[tokio::test]
async fn every_pipelined_request_is_filtered() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(1000),
        ..Setup::default()
    }
    .start(backend)
    .await;
    let response = p
        .exchange(
            b"POST /1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nGET /\
              POST /2 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n\
              GET /3 HTTP/1.1\r\nHost: a\r\n\r\n\
              GET /4 HTTP/1.1\r\nHost: a\r\nX : y\r\n\r\n\
              GET /5 HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
    assert_eq!(response.matches("HTTP/1.1 200").count(), 3, "{response}");
    assert_eq!(response.matches("HTTP/1.1 400").count(), 1, "{response}");
    let requests = seen.requests();
    assert_eq!(requests.len(), 3);
    assert!(
        requests[0].ends_with("content-length: 5\r\n\r\nGET /"),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].ends_with("content-length: 5\r\n\r\nabcde"),
        "{}",
        requests[1]
    );
    assert!(requests[2].starts_with("GET /3 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn the_backend_request_is_written_from_scratch() {
    let (backend, seen) = h1_backend(
        "HTTP/1.1 200 OK\r\nConnection: X-Hop, close\r\nX-Hop: 1\r\nKeep-Alive: 1\r\nX-End: 1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    )
    .await;
    let p = Setup {
        script: Script::AllowWithHeader,
        ..Setup::default()
    }
    .start(backend)
    .await;
    let response = p
        .exchange(
            b"POST //a/./%62?q=1 HTTP/1.1\r\nHost: Shop.Example:80\r\nConnection: close, X-Secret\r\nX-Secret: 1\r\n\
              TE: gzip\r\nProxy-Authorization: x\r\nX-Forwarded-For: 203.0.113.9\r\nX-Keep: 1\r\n\
              Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        )
        .await;
    let request = seen.requests().remove(0);
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    let mut lines: Vec<&str> = head.split("\r\n").collect();
    assert_eq!(lines.remove(0), "POST /a/b?q=1 HTTP/1.1");
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "host: shop.example:80",
            "transfer-encoding: chunked",
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-host: shop.example:80",
            "x-forwarded-proto: http",
            "x-keep: 1",
            "x-tag: yes",
        ]
    );
    assert_eq!(body, "2\r\nhi\r\n0\r\n\r\n");
    assert!(
        response.contains("x-end: 1") && !response.contains("x-hop"),
        "{response}"
    );
    assert_eq!(p.hook.log()[0], "head POST /a/b?q=1");
}

#[tokio::test]
async fn a_hook_that_does_not_allow_keeps_the_backend_untouched() {
    let (backend, seen) = h1_backend(OK).await;
    let options = ListenerOptions {
        timeouts: Timeouts {
            inspect: Duration::from_millis(100),
            ..Timeouts::default()
        },
        ..ListenerOptions::default()
    };
    let p = Setup {
        options,
        ..Setup::default()
    }
    .start(backend)
    .await;
    for (script, want, end) in [
        (Script::StartPanics, "503", None),
        (Script::HeadDenies, "403", Some("end Completed")),
        (Script::HeadFails, "503", Some("end GatewayError")),
        (Script::HeadPanics, "503", Some("end GatewayError")),
        (Script::HeadPanicsLate, "503", Some("end GatewayError")),
        (Script::HeadHangs, "503", Some("end Timeout")),
        (Script::ReservedHeader, "503", Some("end GatewayError")),
        (Script::BodyFails, "503", Some("end GatewayError")),
        (Script::BodyPanics, "503", Some("end GatewayError")),
        (Script::BodyHangs, "503", Some("end Timeout")),
        (Script::BodyUndecided, "503", Some("end GatewayError")),
        (Script::Buffered(1000), "403", Some("end Completed")),
        (Script::Streamed, "403", Some("end Completed")),
    ] {
        *p.hook.script.lock().unwrap() = script;
        p.hook.log.lock().unwrap().clear();
        let response = p.exchange(&post("an attack")).await;
        assert_eq!(status(&response), want, "{script:?}: {response}");
        if let Some(end) = end {
            assert_eq!(p.wait_ends(1).await, [end], "{script:?}");
        }
    }
    assert_eq!(seen.connections(), 0);
    assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bodies_are_buffered_within_the_budget() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(1 << 30),
        body: BodyMode::Inspect { max_bytes: 50_000 },
        ..Setup::default()
    }
    .start(backend)
    .await;
    let big = "x".repeat(50_000);
    assert_eq!(status(&p.exchange(&post(&big)).await), "200");
    assert_eq!(status(&p.exchange(&post(&format!("{big}x"))).await), "413");
    let chunked = format!(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nc351\r\n{big}x\r\n0\r\n\r\n"
    );
    assert_eq!(status(&p.exchange(chunked.as_bytes()).await), "413");
    p.budget.limit.store(20_000, Ordering::SeqCst);
    assert_eq!(status(&p.exchange(&post(&big)).await), "503");
    assert_eq!(status(&p.exchange(&post("small")).await), "200");
    assert_eq!(seen.requests().len(), 2);
    p.wait_ends(5).await;
    assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_hook_can_stop_at_its_own_limit_and_let_the_rest_through() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(10),
        body: BodyMode::Inspect { max_bytes: 100_000 },
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = p.connect().await;
    c.write_all(b"POST /p HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 30\r\n\r\n01234567890")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.write_all(b"1234567890123456789").await.unwrap();
    assert_eq!(status(&read_all(&mut c).await), "200");
    assert!(seen.requests()[0].ends_with("\r\n\r\n012345678901234567890123456789"));
    assert_eq!(p.hook.log()[1], "body 11 false");
}

#[tokio::test]
async fn a_streamed_body_is_decided_part_by_part() {
    let (backend, socket) = manual_backend().await;
    let p = Setup {
        script: Script::Streamed,
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = p.connect().await;
    c.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 14\r\n\r\ngood",
    )
    .await
    .unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    assert!(
        read_until(&mut b, "good")
            .await
            .contains("content-length: 14")
    );
    c.write_all(b"more").await.unwrap();
    read_until(&mut b, "more").await;
    c.write_all(b"attack").await.unwrap();
    assert_eq!(status(&read_all(&mut c).await), "403");
    assert_eq!(read_all(&mut b).await, "", "the denied part was forwarded");
    assert_eq!(p.wait_ends(1).await, ["end Completed"]);

    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Streamed,
        ..Setup::default()
    }
    .start(backend)
    .await;
    let trailers = |name: &str| {
        format!(
            "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n{name}: 1\r\n\r\n"
        )
    };
    assert_eq!(
        status(&p.exchange(trailers("x-sum").as_bytes()).await),
        "200"
    );
    assert_eq!(
        status(&p.exchange(trailers("x-attack").as_bytes()).await),
        "403"
    );
    assert_eq!(seen.requests().len(), 1);
    assert_eq!(p.hook.log()[1..3], ["body 2 false", "trailers 1"]);
    for name in [
        "x-host",
        "X_Script_Name",
        "SCRIPT_NAME",
        "Path-Info",
        "x-real-ip",
        "X_Real_IP",
        "x-fastwaf-score",
        "X-Original-URL",
        "content_length",
    ] {
        let refused = p.exchange(trailers(name).as_bytes()).await;
        assert_eq!(status(&refused), "400", "{name}");
    }
    assert_eq!(seen.requests().len(), 1);
}

#[tokio::test]
async fn expect_is_answered_after_the_head_was_inspected() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(100),
        ..Setup::default()
    }
    .start(backend)
    .await;
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n";
    let mut c = p.connect().await;
    c.write_all(head).await.unwrap();
    assert_eq!(
        read_until(&mut c, "\r\n\r\n").await,
        "HTTP/1.1 100 Continue\r\n\r\n"
    );
    assert_eq!(p.hook.log().len(), 1);
    c.write_all(b"hi").await.unwrap();
    assert_eq!(status(&read_all(&mut c).await), "200");
    assert!(!seen.requests()[0].contains("expect"));

    *p.hook.script.lock().unwrap() = Script::HeadDenies;
    let response = p.exchange(head).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(response.contains("x-waf: denied") && response.ends_with("no"));
}

const HANDSHAKE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

#[tokio::test]
async fn a_websocket_opens_only_after_101() {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let before = alive_tasks();
    let mut c = p.connect().await;
    c.write_all(HANDSHAKE).await.unwrap();
    c.write_all(b"early").await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    let head = read_until(&mut b, "\r\n\r\n").await;
    assert!(head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n"));
    let quiet = tokio::time::timeout(Duration::from_millis(100), b.read_u8()).await;
    assert!(quiet.is_err(), "tunnel bytes before the 101");
    b.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\nhello")
        .await
        .unwrap();
    let answer = read_until(&mut c, "hello").await;
    assert!(answer.starts_with("HTTP/1.1 101") && answer.contains("sec-websocket-accept: x"));
    read_until(&mut b, "early").await;
    c.write_all(b"GET / HTTP/1.1\n").await.unwrap();
    read_until(&mut b, "GET / HTTP/1.1\n").await;
    assert!(p.hook.ends().is_empty());
    drop(c);
    assert_eq!(read_all(&mut b).await, "");
    drop(b);
    assert_eq!(p.wait_ends(1).await, ["end Completed"]);
    tasks_back_to(before).await;

    let (backend, seen) = h1_backend(OK).await;
    p.listener
        .set_routes(table(vec![rule(backend, BodyMode::Stream)]));
    let mut both = HANDSHAKE.to_vec();
    both.extend_from_slice(b"GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n");
    let response = p.exchange(&both).await;
    assert!(response.starts_with("HTTP/1.1 200") && response.contains("connection: close"));
    assert_eq!(seen.requests().len(), 1);
}

#[tokio::test]
async fn an_unasked_101_is_a_bad_gateway() {
    let (backend, _) = h1_backend(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
    )
    .await;
    let p = Setup::default().start(backend).await;
    assert_eq!(status(&p.exchange(GET).await), "502");
}

#[tokio::test]
async fn events_are_not_buffered() {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let mut c = p.connect().await;
    c.write_all(GET).await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    b.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        .await
        .unwrap();
    read_until(&mut c, "data: 1\n\n\r\n").await;
    b.write_all(b"data: 2\n\n").await.unwrap();
    read_until(&mut c, "data: 2\n\n\r\n").await;
    drop(b);
    assert_eq!(read_all(&mut c).await, "0\r\n\r\n");
}

#[tokio::test]
async fn only_a_failed_connection_is_retried() {
    let (backend, seen) = h1_backend("").await;
    let p = Setup::default().start(backend).await;
    assert_eq!(status(&p.exchange(&post("x")).await), "502");
    assert_eq!((seen.connections(), seen.requests().len()), (1, 1));

    let alive = {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = socket.accept().await {
                read_until(&mut c, "\r\n\r\n").await;
                c.write_all(OK.as_bytes()).await.unwrap();
            }
        });
        addr
    };
    let two = Backend::new(
        BackendProtocol::Http1,
        None,
        vec![dead_address().await, alive],
    );
    p.listener
        .set_routes(table(vec![rule(two.clone(), BodyMode::Stream)]));
    for _ in 0..4 {
        assert_eq!(status(&p.exchange(GET).await), "200");
    }
    two.set_endpoints(vec![dead_address().await]);
    assert_eq!(status(&p.exchange(GET).await), "503");
    two.set_endpoints(Vec::new());
    assert_eq!(status(&p.exchange(GET).await), "503");
    let mut invalid = rule(two, BodyMode::Stream);
    invalid.backends[0].target = BackendTarget::Invalid;
    p.listener.set_routes(table(vec![invalid]));
    assert_eq!(status(&p.exchange(GET).await), "500");
    p.listener.set_routes(RouteTable::default());
    assert_eq!(status(&p.exchange(GET).await), "404");
}

#[tokio::test]
async fn backend_connections_are_reused_unless_turned_off() {
    for (reuse_http1, want) in [(false, 3), (true, 1)] {
        let (backend, seen) = h1_backend(OK).await;
        let p = Setup {
            upstream: UpstreamOptions {
                reuse_http1,
                ..UpstreamOptions::default()
            },
            ..Setup::default()
        }
        .start(backend)
        .await;
        for _ in 0..3 {
            assert_eq!(status(&p.exchange(&post("x")).await), "200");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(seen.connections(), want);
        assert_eq!(seen.requests().len(), 3);
    }
}

/// Serves connections one after another; each gives its answers in turn and then stays open.
/// The result is how many requests every connection got.
async fn answers_in_turn(
    requests: &[&str],
    answers: &'static [&'static str],
) -> (Vec<String>, Vec<usize>) {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let counts = Arc::<Mutex<Vec<usize>>>::default();
    let served = counts.clone();
    let server = tokio::spawn(async move {
        let mut open = tokio::task::JoinSet::new();
        while let Ok((mut b, _)) = socket.accept().await {
            let at = {
                let mut all = served.lock().unwrap();
                all.push(0);
                all.len() - 1
            };
            let served = served.clone();
            open.spawn(async move {
                let mut head = Vec::new();
                while let Ok(byte) = b.read_u8().await {
                    head.push(byte);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        let n = {
                            let mut all = served.lock().unwrap();
                            all[at] += 1;
                            all.iter().sum::<usize>()
                        };
                        b.write_all(answers[n - 1].as_bytes()).await.unwrap();
                    }
                }
            });
        }
    });
    let mut got = Vec::new();
    for r in requests {
        got.push(p.exchange(r.as_bytes()).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.abort();
    let counts = counts.lock().unwrap().clone();
    (got, counts)
}

#[tokio::test]
async fn a_backend_connection_is_not_reused_when_another_client_could_be_harmed() {
    const PLAIN: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    const LOGIN: &str =
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAuthorization: Negotiate YQ==\r\n\r\n";
    const HEAD: &str = "HEAD / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    const EXTRA: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npoison";
    const ASKS: &str = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"a\", NTLM\r\nContent-Length: 0\r\n\r\n";
    const CLOSES: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";

    const GET_BODY: &str =
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
    const POST: &str =
        "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
    const REFUSES: &str = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    const NOT_MODIFIED: &str = "HTTP/1.1 304 Not Modified\r\nContent-Length: 6\r\n\r\n";

    let (_, counts) = answers_in_turn(&[PLAIN, PLAIN, PLAIN], &[OK, OK, OK]).await;
    assert_eq!(counts, [3]);
    let (_, counts) = answers_in_turn(&[PLAIN, POST, PLAIN], &[REFUSES, OK, OK]).await;
    assert_eq!(counts, [3]);
    for (first, answer) in [
        (PLAIN, EXTRA),
        (HEAD, OK),
        (LOGIN, OK),
        (PLAIN, ASKS),
        (PLAIN, CLOSES),
        (GET_BODY, OK),
        (POST, REFUSES),
        (PLAIN, NOT_MODIFIED),
    ] {
        let answers: &'static [&'static str] = Box::leak(Box::new([answer, OK]));
        let (got, counts) = answers_in_turn(&[first, PLAIN], answers).await;
        assert_eq!(counts, [1, 1], "{first}{answer}");
        assert_eq!(status(&got[1]), "200");
        assert!(got[1].ends_with("ok"), "{}", got[1]);
    }
}

#[tokio::test]
async fn only_a_safe_request_is_repeated_when_a_kept_connection_closes() {
    for (method, want) in [("GET", "200"), ("POST", "502")] {
        let (backend, socket) = manual_backend().await;
        let p = Setup::default().start(backend).await;
        let request = format!("{method} / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        let server = tokio::spawn(async move {
            let (mut b, _) = socket.accept().await.unwrap();
            read_until(&mut b, "\r\n\r\n").await;
            b.write_all(OK.as_bytes()).await.unwrap();
            // Takes the next request and closes without an answer.
            read_until(&mut b, "\r\n\r\n").await;
            drop(b);
            let (mut b, _) = socket.accept().await.unwrap();
            read_until(&mut b, "\r\n\r\n").await;
            b.write_all(OK.as_bytes()).await.unwrap();
            b
        });
        assert_eq!(status(&p.exchange(request.as_bytes()).await), "200");
        assert_eq!(status(&p.exchange(request.as_bytes()).await), want);
        assert_eq!(server.is_finished(), method == "GET");
        server.abort();
    }
}

#[tokio::test]
async fn a_get_keeps_its_chunked_body() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup::default().start(backend).await;
    let request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
    assert_eq!(status(&p.exchange(request).await), "200");
    let got = seen.requests().remove(0);
    assert!(got.contains("transfer-encoding: chunked\r\n"), "{got}");
    assert!(got.ends_with("2\r\nhi\r\n0\r\n\r\n"), "{got}");
}

#[tokio::test]
async fn a_client_that_leaves_ends_the_exchange() {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let before = alive_tasks();
    // In the middle of its body.
    let mut c = p.connect().await;
    c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nhalf")
        .await
        .unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "half").await;
    drop(c);
    assert_eq!(read_all(&mut b).await, "");
    drop(b);
    // While the backend works.
    let mut c = p.connect().await;
    c.write_all(GET).await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    c.shutdown().await.unwrap();
    assert_eq!(read_all(&mut b).await, "");
    drop(b);
    // In the middle of the response.
    let mut c = p.connect().await;
    c.write_all(GET).await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    b.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
        .await
        .unwrap();
    read_until(&mut c, "part").await;
    drop(c);
    assert_eq!(read_all(&mut b).await, "");
    drop(b);
    assert_eq!(p.wait_ends(3).await, ["end ClientAborted"; 3]);
    tasks_back_to(before).await;
}

#[tokio::test]
async fn half_close_is_served_when_allowed() {
    let (backend, _) = h1_backend(OK).await;
    let p = Setup {
        options: ListenerOptions {
            allow_half_close: true,
            ..ListenerOptions::default()
        },
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = p.connect().await;
    c.write_all(b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    c.shutdown().await.unwrap();
    let response = read_all(&mut c).await;
    assert_eq!(response.matches("200 OK").count(), 2, "{response}");
}

#[tokio::test]
async fn an_early_response_closes_the_connection() {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let before = alive_tasks();
    let mut c = p.connect().await;
    c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nstart")
        .await
        .unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "start").await;
    b.write_all(b"HTTP/1.1 413 Too Large\r\nContent-Length: 2\r\n\r\nno")
        .await
        .unwrap();
    let head = read_until(&mut c, "no").await;
    assert!(head.starts_with("HTTP/1.1 413") && head.contains("connection: close"));
    let _ = c
        .write_all(b"GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n")
        .await;
    let _ = c.shutdown().await;
    assert_eq!(read_all(&mut c).await, "");
    drop((b, c));
    tasks_back_to(before).await;
    assert_eq!(p.hook.log().len(), 2, "{:?}", p.hook.log());
}

#[tokio::test]
async fn a_broken_response_is_not_completed() {
    let (backend, socket) = manual_backend().await;
    let p = Setup::default().start(backend).await;
    let mut c = p.connect().await;
    c.write_all(GET).await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    b.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n")
        .await
        .unwrap();
    read_until(&mut c, "part\r\n").await;
    drop(b);
    assert_eq!(read_all(&mut c).await, "");
    assert_eq!(p.wait_ends(1).await, ["end GatewayError"]);
}

#[tokio::test]
async fn time_limits() {
    let (backend, socket) = manual_backend().await;
    let short = Duration::from_millis(150);
    let p = Setup {
        options: ListenerOptions {
            timeouts: Timeouts {
                head: short,
                idle: short,
                ..Timeouts::default()
            },
            limits: HeadLimits {
                max_bytes: 1000,
                max_headers: 10,
                ..HeadLimits::default()
            },
            ..ListenerOptions::default()
        },
        timeouts: RuleTimeouts {
            request: Some(short),
            backend_request: None,
        },
        ..Setup::default()
    }
    .start(backend)
    .await;
    assert_eq!(status(&p.exchange(b"GET / HT").await), "408");
    assert_eq!(p.exchange(b"").await, "");
    let long = format!("GET / HTTP/1.1\r\nX: {}\r\n", "x".repeat(1000));
    assert_eq!(status(&p.exchange(long.as_bytes()).await), "431");
    assert_eq!(status(&p.exchange(GET).await), "504");
    let (mut b, _) = socket.accept().await.unwrap();
    assert!(read_all(&mut b).await.starts_with("GET / "));
    assert_eq!(p.wait_ends(1).await, ["end Timeout"]);
}

#[tokio::test]
async fn drain_finishes_requests_and_closes() {
    let (backend, socket) = manual_backend().await;
    let p = Setup {
        options: ListenerOptions {
            timeouts: Timeouts {
                drain: Duration::from_millis(400),
                ..Timeouts::default()
            },
            ..ListenerOptions::default()
        },
        ..Setup::default()
    }
    .start(backend)
    .await;
    let before = alive_tasks();
    let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut idle = p.connect().await;
    let mut busy = p.connect().await;
    busy.write_all(request).await.unwrap();
    let (mut b1, _) = socket.accept().await.unwrap();
    read_until(&mut b1, "\r\n\r\n").await;
    let mut stuck = p.connect().await;
    stuck.write_all(request).await.unwrap();
    let (mut b2, _) = socket.accept().await.unwrap();
    read_until(&mut b2, "\r\n\r\n").await;

    p.drain.cancel();
    assert_eq!(read_all(&mut idle).await, "");
    b1.write_all(OK.as_bytes()).await.unwrap();
    let response = read_all(&mut busy).await;
    assert!(response.starts_with("HTTP/1.1 200") && response.contains("connection: close"));
    assert_eq!(read_all(&mut stuck).await, "");
    assert_eq!(read_all(&mut b2).await, "");
    drop((b1, b2));
    tasks_back_to(before).await;
}

#[tokio::test]
async fn responses_without_a_body_keep_the_connection_in_step() {
    let (backend, _) = h1_backend("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n").await;
    let p = Setup::default().start(backend).await;
    let mut c = p.connect().await;
    for _ in 0..2 {
        c.write_all(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let head = read_until(&mut c, "\r\n\r\n").await;
        assert!(head.contains("content-length: 1234"), "{head}");
    }
    assert_eq!(p.wait_ends(2).await, ["end Completed"; 2]);
}

#[tokio::test]
async fn dropping_the_proxy_ends_pooled_connections() {
    let before = alive_tasks();
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        upstream: UpstreamOptions {
            reuse_http1: true,
            idle_timeout_http1: Duration::from_millis(100),
            ..UpstreamOptions::default()
        },
        ..Setup::default()
    }
    .start(backend)
    .await;
    assert_eq!(status(&p.exchange(GET).await), "200");
    // The accept loops of the backend and of the proxy stay.
    tasks_back_to(before + 2).await;
    assert_eq!(seen.connections(), 1);
    assert_eq!(Arc::strong_count(&p.hook), 2);
}

#[tokio::test]
async fn a_client_buffers_only_its_share_of_the_budget() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        options: ListenerOptions {
            client_memory_percent: Some(25),
            ..ListenerOptions::default()
        },
        script: Script::Buffered(1 << 30),
        body: BodyMode::Inspect { max_bytes: 50_000 },
        ..Setup::default()
    }
    .start(backend)
    .await;
    p.budget.limit.store(100_000, Ordering::SeqCst);
    let body = |n: usize| post(&"x".repeat(n));
    assert_eq!(status(&p.exchange(&body(30_000)).await), "503");
    assert_eq!(status(&p.exchange(&body(20_000)).await), "200");
    assert_eq!(seen.requests().len(), 1);
    p.wait_ends(2).await;
    assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
}
