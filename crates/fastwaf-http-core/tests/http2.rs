//! HTTP/2 clients and backends, with and without TLS.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use fastwaf_http_core::{
    Backend, BackendProtocol, BackendTls, BodyMode, Http2Options, ListenerOptions, Protocol,
    RouteTable, RuleTimeouts, Timeouts,
};
use h2::client::SendRequest;
use h2::{Reason, RecvStream};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use tokio::net::{TcpListener, TcpStream};

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

async fn client(addr: SocketAddr) -> SendRequest<Bytes> {
    let io = TcpStream::connect(addr).await.unwrap();
    let (send, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send.ready().await.unwrap()
}

fn grpc(path: &str) -> Request<()> {
    Request::post(format!("http://a.example{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap()
}

async fn body_of(mut body: RecvStream) -> Result<(Vec<u8>, Option<HeaderMap>), h2::Error> {
    let mut out = Vec::new();
    while let Some(d) = body.data().await {
        let d = d?;
        let _ = body.flow_control().release_capacity(d.len());
        out.extend_from_slice(&d);
    }
    Ok((out, body.trailers().await?))
}

/// An HTTP/2 backend that echoes the body and answers with trailers.
async fn echo(mut request: Request<RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    let te = request.headers().get("te").cloned();
    let mut response = Response::new(());
    let path = request.uri().to_string();
    response
        .headers_mut()
        .insert("x-uri", path.parse().unwrap());
    if let Some(te) = te {
        response.headers_mut().insert("x-te", te);
    }
    let Ok(mut send) = respond.send_response(response, false) else {
        return;
    };
    while let Some(Ok(d)) = request.body_mut().data().await {
        let _ = request.body_mut().flow_control().release_capacity(d.len());
        send.reserve_capacity(d.len());
        let _ = send.send_data(d, false);
    }
    let got = request.body_mut().trailers().await.ok().flatten();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers.insert("x-got", HeaderValue::from(got.map_or(0, |t| t.len())));
    let _ = send.send_trailers(trailers);
}

async fn h2_backend(
    tls: Option<(Arc<rustls::ServerConfig>, BackendTls)>,
) -> (Arc<Backend>, Arc<AtomicUsize>) {
    let connections = Arc::new(AtomicUsize::new(0));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = connections.clone();
    let (server, client) = tls.unzip();
    tokio::spawn(async move {
        while let Ok((io, _)) = socket.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let server = server.clone();
            tokio::spawn(async move {
                let io: Box<dyn fastwaf_http_core::Io> = match server {
                    Some(config) => {
                        let acceptor = tokio_rustls::TlsAcceptor::from(config);
                        match acceptor.accept(io).await {
                            Ok(io) => Box::new(io),
                            Err(_) => return,
                        }
                    }
                    None => Box::new(io),
                };
                let Ok(mut conn) = h2::server::handshake(io).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = conn.accept().await {
                    tokio::spawn(echo(request, respond));
                }
            });
        }
    });
    (
        Backend::new(BackendProtocol::Http2, client, vec![addr]),
        connections,
    )
}

fn stream_rule() -> Setup {
    Setup {
        body: BodyMode::Stream,
        ..Setup::default()
    }
}

#[tokio::test]
async fn grpc_streams_both_ways_with_trailers() {
    let (backend, connections) = h2_backend(None).await;
    let p = stream_rule().start(backend).await;
    // Each open stream holds what may wait in both directions.
    p.budget.limit.store(4 << 20, Ordering::SeqCst);
    let c = client(p.addr).await;
    let calls = (0..10).map(|n| {
        let mut c = c.clone();
        tokio::spawn(async move {
            let (response, mut send) = c.send_request(grpc(&format!("/a.S/M{n}")), false).unwrap();
            send.send_data(Bytes::from_static(b"one"), false).unwrap();
            let response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
            assert_eq!(
                response.headers()["x-uri"],
                format!("http://a.example/a.S/M{n}")
            );
            assert_eq!(response.headers()["x-te"], "trailers");
            let mut body = response.into_body();
            assert_eq!(body.data().await.unwrap().unwrap(), "one");
            send.send_data(Bytes::from_static(b"two"), false).unwrap();
            let trailers =
                HeaderMap::from_iter([("x-end".parse().unwrap(), HeaderValue::from_static("1"))]);
            send.send_trailers(trailers).unwrap();
            let (rest, trailers) = body_of(body).await.unwrap();
            assert_eq!(rest, b"two");
            let trailers = trailers.unwrap();
            assert_eq!(
                (&trailers["grpc-status"], &trailers["x-got"]),
                (&"0".parse().unwrap(), &"1".parse().unwrap())
            );
        })
    });
    for call in calls.collect::<Vec<_>>() {
        call.await.unwrap();
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "streams share a connection"
    );
    assert_eq!(p.wait_ends(10).await, ["end Completed"; 10]);
}

#[tokio::test]
async fn the_rules_of_http1_hold_for_http2() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(100),
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    let get = |uri: &str| Request::get(uri.to_owned());
    for (request, want) in [
        (get("http://a.example/x//y"), 200),
        (get("http://a.example/").header("host", "A.example"), 200),
        (get("http://a.example/").header("host", "b.example"), 400),
        (get("http://a.example/").header("expect", "x"), 417),
        (get("http://a.example/a/..;/b"), 400),
        (get("http://a.example/%00"), 400),
        (
            Request::builder().method("CONNECT").uri("a.example:443"),
            400,
        ),
    ] {
        let request = request.body(()).unwrap();
        let shown = format!("{request:?}");
        let (response, _) = c.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), want, "{shown}");
    }
    let requests = seen.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /x/y HTTP/1.1\r\n"));
    assert!(requests[0].contains("host: a.example\r\n"));

    // More data than declared resets the stream, and nothing is forwarded.
    let request = Request::post("http://a.example/").header("content-length", "2");
    let (response, mut send) = c.send_request(request.body(()).unwrap(), false).unwrap();
    send.send_data(Bytes::from_static(b"four"), true).unwrap();
    assert_eq!(
        response.await.unwrap_err().reason(),
        Some(Reason::PROTOCOL_ERROR)
    );
    assert_eq!(seen.requests().len(), 2);
}

#[tokio::test]
async fn expect_works_on_http2() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup {
        script: Script::Buffered(100),
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    let request = Request::post("http://a.example/").header("expect", "100-continue");
    let (mut response, mut send) = c.send_request(request.body(()).unwrap(), false).unwrap();
    let interim = std::future::poll_fn(|cx| response.poll_informational(cx));
    let interim = tokio::time::timeout(WAIT, interim).await.unwrap();
    assert_eq!(interim.unwrap().unwrap().status(), StatusCode::CONTINUE);
    send.send_data(Bytes::from_static(b"hi"), true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(body_of(response.into_body()).await.unwrap().0, b"ok");
    assert!(!seen.requests()[0].contains("expect"));
}

#[tokio::test]
async fn grpc_clients_get_a_grpc_status() {
    let (backend, connections) = h2_backend(None).await;
    let p = Setup {
        script: Script::HeadDenies,
        ..stream_rule()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    let mut call = async || {
        let (response, _) = c.send_request(grpc("/a.S/M"), true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        response.headers()["grpc-status"]
            .to_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(call().await, "7");
    *p.hook.script.lock().unwrap() = Script::Buffered(10);
    p.listener.set_routes(RouteTable::default());
    assert_eq!(call().await, "12");
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_stream_route_refuses_a_hook_that_wants_the_body() {
    let (backend, connections) = h2_backend(None).await;
    let p = Setup {
        script: Script::Buffered(10),
        ..stream_rule()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    let (response, mut send) = c.send_request(grpc("/a.S/M"), false).unwrap();
    send.send_data(Bytes::from_static(b"x"), true).unwrap();
    assert_eq!(response.await.unwrap().headers()["grpc-status"], "14");
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_inspected_call_lets_the_backend_speak_first() {
    let (backend, _) = h2_backend(None).await;
    let p = Setup {
        script: Script::Duplex,
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    let (response, mut send) = c.send_request(grpc("/a.S/M"), false).unwrap();
    let response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
    let mut body = response.into_body();
    send.send_data(Bytes::from_static(b"one"), false).unwrap();
    assert_eq!(body.data().await.unwrap().unwrap(), "one");
    send.send_data(Bytes::from_static(b"attack"), false)
        .unwrap();
    assert!(body_of(body).await.is_err());
}

#[tokio::test]
async fn a_reset_stream_ends_only_itself() {
    let (backend, _) = h2_backend(None).await;
    let p = stream_rule().start(backend).await;
    let mut c = client(p.addr).await;
    let (response, mut send) = c.send_request(grpc("/a.S/First"), false).unwrap();
    send.send_data(Bytes::from_static(b"x"), false).unwrap();
    let mut body = response.await.unwrap().into_body();
    body.data().await.unwrap().unwrap();
    let steady = alive_tasks();
    let (response, mut cut) = c.send_request(grpc("/a.S/Cut"), false).unwrap();
    cut.send_data(Bytes::from_static(b"x"), false).unwrap();
    let cut_body = response.await.unwrap().into_body();
    cut.send_reset(Reason::CANCEL);
    drop((cut, cut_body));
    assert_eq!(p.wait_ends(1).await, ["end ClientAborted"]);
    tasks_back_to(steady).await;
    send.send_data(Bytes::from_static(b"y"), true).unwrap();
    let (rest, trailers) = body_of(body).await.unwrap();
    assert_eq!(rest, b"y");
    assert!(trailers.is_some());
}

#[tokio::test]
async fn a_reset_flood_ends_the_connection() {
    let (backend, _socket) = manual_backend().await;
    let p = Setup {
        options: ListenerOptions {
            http2: Http2Options {
                max_client_resets: 20,
                ..Http2Options::default()
            },
            ..ListenerOptions::default()
        },
        script: Script::HeadHangs,
        ..Setup::default()
    }
    .start(backend)
    .await;
    let mut c = client(p.addr).await;
    for _ in 0..200 {
        let request = Request::get("http://a.example/").body(()).unwrap();
        let Ok((_, mut send)) = c.send_request(request, false) else {
            return;
        };
        tokio::time::sleep(Duration::from_millis(2)).await;
        send.send_reset(Reason::CANCEL);
        c = match tokio::time::timeout(WAIT, c.ready()).await.unwrap() {
            Ok(c) => c,
            Err(_) => return,
        };
    }
    panic!("200 resets were accepted");
}

#[tokio::test]
async fn a_closed_window_does_not_hold_memory() {
    let (backend, _) = h1_backend(OK).await;
    let p = Setup {
        options: ListenerOptions {
            timeouts: Timeouts {
                write_stall: Some(Duration::from_millis(500)),
                ..Timeouts::default()
            },
            ..ListenerOptions::default()
        },
        ..Setup::default()
    }
    .start(backend)
    .await;
    let used = || p.budget.used.load(Ordering::SeqCst);
    let io = TcpStream::connect(p.addr).await.unwrap();
    let (c, conn) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut c = c.ready().await.unwrap();
    let mut held = Vec::new();
    for _ in 0..60 {
        let mut request = Request::get("http://a.example/");
        for n in 0..90 {
            request = request.header(format!("x-{n}"), "");
        }
        let request = request.body(()).unwrap();
        held.push(c.send_request(request, true).unwrap().0);
        c = c.ready().await.unwrap();
    }
    let mut stalled = 0;
    for response in held {
        let response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
        if response.status() == StatusCode::OK {
            let ended = tokio::time::timeout(WAIT, body_of(response.into_body())).await;
            let error = ended.unwrap().unwrap_err();
            assert_eq!(error.reason(), Some(Reason::CANCEL));
            stalled += 1;
        } else {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    assert!(stalled > 0, "no response waited for the window");
    for _ in 0..300 {
        if used() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(used(), 0);

    let mut request = Request::get("http://a.example/");
    for _ in 0..3000 {
        request = request.header("cookie", "");
    }
    let (response, _) = c.send_request(request.body(()).unwrap(), true).unwrap();
    let refused = tokio::time::timeout(WAIT, response).await.unwrap();
    assert!(refused.is_err() || refused.unwrap().status().is_client_error());
    assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn drain_sends_goaway_and_finishes_streams() {
    let (backend, _) = h2_backend(None).await;
    let p = stream_rule().start(backend).await;
    let io = TcpStream::connect(p.addr).await.unwrap();
    let (mut c, conn) = h2::client::handshake::<_>(io).await.unwrap();
    let ended = tokio::spawn(conn);
    let (response, mut send) = c.send_request(grpc("/a.S/M"), false).unwrap();
    send.send_data(Bytes::from_static(b"x"), false).unwrap();
    let body = response.await.unwrap().into_body();
    p.drain.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let late = c.send_request(grpc("/a.S/Late"), true);
    assert!(match late {
        Ok((response, _)) => response.await.is_err(),
        Err(_) => true,
    });
    send.send_data(Bytes::from_static(b"y"), true).unwrap();
    assert_eq!(body_of(body).await.unwrap().0, b"xy");
    let _ = tokio::time::timeout(WAIT, ended).await.unwrap().unwrap();
}

#[tokio::test]
async fn timeouts_reach_grpc_clients() {
    let (backend, _socket) = manual_backend().await;
    let p = Setup {
        timeouts: RuleTimeouts {
            request: None,
            backend_request: Some(Duration::from_millis(100)),
        },
        options: ListenerOptions {
            timeouts: Timeouts {
                idle: Duration::from_millis(200),
                ..Timeouts::default()
            },
            ..ListenerOptions::default()
        },
        protocol: Protocol::Http2,
        ..stream_rule()
    }
    .start(backend)
    .await;
    let io = TcpStream::connect(p.addr).await.unwrap();
    let (mut c, conn) = h2::client::handshake::<_>(io).await.unwrap();
    let ended = tokio::spawn(conn);
    let (response, _) = c.send_request(grpc("/a.S/M"), true).unwrap();
    assert_eq!(response.await.unwrap().headers()["grpc-status"], "4");
    let _ = tokio::time::timeout(WAIT, ended).await.unwrap().unwrap();
}

#[tokio::test]
async fn tls_backends_are_verified_and_speak_what_they_declare() {
    let key = rcgen::generate_simple_self_signed(vec!["in.example".to_owned()]).unwrap();
    let cert = key.cert.der().clone();
    let server = |alpn: &[u8]| {
        let der = rustls::pki_types::PrivateKeyDer::try_from(key.signing_key.serialize_der());
        let mut config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], der.unwrap())
        .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        Arc::new(config)
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let config = Arc::new(config);
    let to = |name: &'static str| BackendTls {
        config: config.clone(),
        server_name: name.try_into().unwrap(),
    };
    for (alpn, name, want) in [
        (&b"h2"[..], "in.example", "0"),
        (b"h2", "other.example", "14"),
        (b"http/1.1", "in.example", "14"),
    ] {
        let (backend, _) = h2_backend(Some((server(alpn), to(name)))).await;
        let p = stream_rule().start(backend).await;
        let mut c = client(p.addr).await;
        let (response, _) = c.send_request(grpc("/a.S/M"), true).unwrap();
        let response = response.await.unwrap();
        let status = response.headers().get("grpc-status").cloned();
        let trailers = body_of(response.into_body()).await.unwrap().1;
        let status = status.or_else(|| trailers.map(|t| t["grpc-status"].clone()));
        assert_eq!(status.unwrap(), want, "{name}");
    }
}

/// An HTTP/2 backend that answers every request with `size` bytes as fast as it may.
async fn h2_downloads(size: usize) -> Arc<Backend> {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((io, _)) = socket.accept().await {
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(io).await.unwrap();
                while let Some(Ok((_, mut respond))) = conn.accept().await {
                    let mut send = respond.send_response(Response::new(()), false).unwrap();
                    let _ = send.send_data(vec![b'd'; size].into(), true);
                }
            });
        }
    });
    Backend::new(BackendProtocol::Http2, None, vec![addr])
}

#[tokio::test]
async fn answers_that_nobody_reads_do_not_stop_others_of_the_same_backend() {
    let p = stream_rule().start(h2_downloads(1 << 20).await).await;
    p.budget.limit.store(64 << 20, Ordering::SeqCst);
    let used = || p.budget.used.load(Ordering::SeqCst);
    let get = || Request::get("http://a.example/").body(()).unwrap();
    let mut silent = client(p.addr).await;
    let mut unread = Vec::new();
    for _ in 0..90 {
        unread.push(silent.send_request(get(), true).unwrap().0.await.unwrap());
        silent = silent.ready().await.unwrap();
    }
    let held = used();
    assert!(held > 90 * 64 * 1024, "{held}");
    for _ in 0..3 {
        let mut other = client(p.addr).await;
        let response = other.send_request(get(), true).unwrap().0;
        let all = async { body_of(response.await.unwrap().into_body()).await.unwrap() };
        let (body, _) = tokio::time::timeout(WAIT, all).await.unwrap();
        assert_eq!(body.len(), 1 << 20);
    }
    drop((unread, silent));
    for _ in 0..500 {
        if used() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} bytes are still reserved", used());
}
