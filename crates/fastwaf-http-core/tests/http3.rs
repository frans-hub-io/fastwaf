//! HTTP/3 clients over loopback.

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use common::*;
use fastwaf_http_core::{
    AltSvc, Backend, ConnectionInfo, HeadLimits, Http3Options, Listener, ListenerOptions, Protocol,
    QuicAdmission, QuicDecision, QuicGuest, QuicLimits, QuicSite, QuicTraffic, Reservation,
    Timeouts, TlsScope,
};
use h3::client::{RequestStream, SendRequest};
use h3_quinn::{BidiStream, OpenStreams};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAlt-Svc: h3=\":1\"\r\n\r\nok";

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls() -> (rustls::ServerConfig, CertificateDer<'static>) {
    let names = vec!["a.example".to_owned(), "b.example".to_owned()];
    let made = rcgen::generate_simple_self_signed(names).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    (config, cert)
}

struct Quic {
    p: Running,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    done: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// Lets everybody in to one listener.
struct Open {
    tls: Arc<rustls::ServerConfig>,
    listener: Arc<Listener>,
    options: Http3Options,
    drain: CancellationToken,
    doorman: Option<Arc<Doorman>>,
}

impl QuicAdmission for Open {
    fn accept(&self, _: SocketAddr, validated: bool) -> QuicDecision {
        let held: Reservation = match &self.doorman {
            None => Box::new(()),
            Some(_) if !validated => return QuicDecision::Retry,
            Some(d) => match d.enter() {
                Some(guest) => Box::new(guest),
                None => return QuicDecision::Refuse,
            },
        };
        let (listener, doorman) = (self.listener.clone(), self.doorman.clone());
        QuicDecision::Serve(Box::new(QuicGuest {
            tls: self.tls.clone(),
            options: self.options,
            drain: self.drain.clone(),
            kill: CancellationToken::new(),
            ready: Box::new(move |peer| {
                let traffic = doorman.clone().map(|d| {
                    let count = move |rx: u64, tx: u64| {
                        d.bytes.fetch_add(rx.min(tx) as usize, Ordering::SeqCst);
                    };
                    Arc::new(count) as QuicTraffic
                });
                let tls_scope = doorman.map(|d| {
                    d.names.lock().unwrap().push(peer.server_name);
                    TlsScope::new(|host| host == "a.example")
                });
                Some(QuicSite {
                    listener,
                    tls_scope,
                    traffic,
                    held,
                })
            }),
        }))
    }
}

async fn start(
    setup: Setup,
    backend: Arc<Backend>,
    options: Http3Options,
    limits: QuicLimits,
    doorman: Option<Arc<Doorman>>,
) -> Quic {
    let p = setup.start(backend).await;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let (config, cert) = tls();
    let admission = Arc::new(Open {
        tls: Arc::new(config),
        listener: p.listener.clone(),
        options,
        drain: p.drain.clone(),
        doorman,
    });
    let (proxy, stop) = (p.proxy.clone(), p.drain.clone());
    let done = tokio::spawn(async move { proxy.serve_quic(socket, limits, admission, stop).await });
    Quic {
        p,
        addr,
        cert,
        done,
    }
}

async fn simple() -> (Quic, Arc<Seen>) {
    let (backend, seen) = h1_backend(OK).await;
    let limits = QuicLimits::default();
    let q = start(
        Setup::default(),
        backend,
        Http3Options::default(),
        limits,
        None,
    )
    .await;
    (q, seen)
}

type Client = SendRequest<OpenStreams, Bytes>;

impl Quic {
    fn endpoint(&self) -> quinn::Endpoint {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls = QuicClientConfig::try_from(tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
        endpoint
    }

    async fn connect(&self) -> Result<quinn::Connection, quinn::ConnectionError> {
        let connecting = self.endpoint().connect(self.addr, "a.example").unwrap();
        tokio::time::timeout(WAIT, connecting).await.unwrap()
    }

    async fn client(&self) -> (Client, quinn::Connection) {
        let conn = self.connect().await.unwrap();
        let built = h3::client::new(h3_quinn::Connection::new(conn.clone())).await;
        let (mut driver, send) = built.unwrap();
        tokio::spawn(async move {
            std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        (send, conn)
    }
}

fn request(method: Method, path: &str) -> Request<()> {
    Request::builder()
        .method(method)
        .uri(format!("https://a.example{path}"))
        .body(())
        .unwrap()
}

struct Got {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
}

async fn receive(s: &mut RequestStream<BidiStream<Bytes>, Bytes>) -> Result<Got, String> {
    let read = async {
        let head = s.recv_response().await.map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(data) = s.recv_data().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(data.chunk());
        }
        let trailers = s.recv_trailers().await.map_err(|e| e.to_string())?;
        Ok(Got {
            status: head.status(),
            headers: head.headers().clone(),
            body,
            trailers,
        })
    };
    tokio::time::timeout(WAIT, read).await.unwrap()
}

async fn send(c: &mut Client, request: Request<()>, body: &'static [u8]) -> Result<Got, String> {
    let mut s = c.send_request(request).await.map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.send_data(Bytes::from_static(body)).await.unwrap();
    }
    s.finish().await.unwrap();
    receive(&mut s).await
}

#[tokio::test]
async fn requests_take_the_same_way_as_over_tcp() {
    let (q, seen) = simple().await;
    let (mut c, _conn) = q.client().await;
    let got = send(&mut c, request(Method::GET, "/a/./b?q"), b"")
        .await
        .unwrap();
    assert_eq!((got.status, &got.body[..]), (StatusCode::OK, &b"ok"[..]));
    assert_eq!(got.headers["content-length"], "2");
    let r = seen.requests().remove(0);
    assert!(
        r.starts_with("GET /a/b?q HTTP/1.1\r\n") && r.contains("host: a.example"),
        "{r}"
    );
    assert!(
        r.contains("x-forwarded-proto: https") && !r.contains("content-length"),
        "{r}"
    );

    let got = send(&mut c, request(Method::POST, "/"), b"body")
        .await
        .unwrap();
    assert_eq!(got.status, StatusCode::OK);
    assert!(seen.requests().remove(1).ends_with("body\r\n0\r\n\r\n"));
    let got = send(&mut c, request(Method::HEAD, "/"), b"").await.unwrap();
    assert!(got.body.is_empty() && got.headers["content-length"] == "2");
    assert_eq!(q.p.wait_ends(3).await, vec!["end Completed"; 3]);

    let mut r = request(Method::POST, "/");
    let expect = HeaderValue::from_static("100-continue");
    r.headers_mut().insert("expect", expect);
    let mut s = c.send_request(r).await.unwrap();
    assert_eq!(
        s.recv_response().await.unwrap().status(),
        StatusCode::CONTINUE
    );
    s.send_data(Bytes::from_static(b"late")).await.unwrap();
    s.finish().await.unwrap();
    assert_eq!(receive(&mut s).await.unwrap().status, StatusCode::OK);

    *q.p.hook.script.lock().unwrap() = Script::Buffered(1000);
    let got = send(&mut c, request(Method::POST, "/"), b"an attack")
        .await
        .unwrap();
    assert_eq!(
        (got.status, &got.body[..]),
        (StatusCode::FORBIDDEN, &b"no"[..])
    );
    assert_eq!(seen.requests().len(), 4);

    for (name, value, status) in [
        ("connection", "close", StatusCode::BAD_REQUEST),
        ("content-length", "9", StatusCode::BAD_REQUEST),
        ("te", "gzip", StatusCode::BAD_REQUEST),
    ] {
        let mut r = request(Method::POST, "/");
        r.headers_mut()
            .insert(name, HeaderValue::from_static(value));
        let got = send(&mut c, r, b"four").await.unwrap();
        assert_eq!(got.status, status, "{name}");
    }
    assert_eq!(seen.requests().len(), 4);
}

#[tokio::test]
async fn bodies_and_trailers_stream_both_ways() {
    let (backend, socket) = manual_backend().await;
    let options = Http3Options::default();
    let q = start(
        Setup::default(),
        backend,
        options,
        QuicLimits::default(),
        None,
    )
    .await;
    let (mut c, _conn) = q.client().await;
    *q.p.hook.script.lock().unwrap() = Script::Streamed;
    let mut s = c.send_request(request(Method::POST, "/")).await.unwrap();
    s.send_data(Bytes::from_static(b"one")).await.unwrap();
    let (mut b, _) = tokio::time::timeout(WAIT, socket.accept())
        .await
        .unwrap()
        .unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    read_until(&mut b, "3\r\none\r\n").await;
    b.write_all(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-t\r\n\r\n2\r\nhi\r\n",
    )
    .await
    .unwrap();
    assert_eq!(s.recv_response().await.unwrap().status(), StatusCode::OK);
    assert_eq!(s.recv_data().await.unwrap().unwrap().chunk(), b"hi");
    let trailers = HeaderMap::from_iter([("x-c".parse().unwrap(), HeaderValue::from_static("1"))]);
    s.send_trailers(trailers).await.unwrap();
    s.finish().await.unwrap();
    read_until(&mut b, "0\r\n\r\n").await;
    let log = q.p.hook.log();
    assert!(log.contains(&"trailers 1".to_owned()), "{log:?}");
    b.write_all(b"0\r\nx-t: 2\r\n\r\n").await.unwrap();
    assert!(s.recv_data().await.unwrap().is_none());
    assert_eq!(s.recv_trailers().await.unwrap().unwrap()["x-t"], "2");

    *q.p.hook.script.lock().unwrap() = Script::Allow;

    // A response the backend breaks off is reset, and a client that gives up frees the backend.
    let mut s = c.send_request(request(Method::GET, "/")).await.unwrap();
    s.finish().await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    b.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n")
        .await
        .unwrap();
    drop(b);
    assert!(receive(&mut s).await.is_err());
    let mut s = c.send_request(request(Method::GET, "/")).await.unwrap();
    s.finish().await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    s.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    let closed = tokio::time::timeout(WAIT, b.read(&mut [0; 9])).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))));
    q.p.wait_ends(3).await;
}

#[tokio::test]
async fn a_large_response_arrives_whole_and_memory_is_given_back() {
    let body = "x".repeat(3_000_000);
    let text = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (backend, _) = h1_backend(Box::leak(text.into_boxed_str())).await;
    let options = Http3Options::default();
    let q = start(
        Setup::default(),
        backend,
        options,
        QuicLimits::default(),
        None,
    )
    .await;
    let (mut c, conn) = q.client().await;
    let got = send(&mut c, request(Method::GET, "/"), b"").await.unwrap();
    assert!(got.body.len() == body.len() && got.trailers.is_none());
    assert!(q.p.budget.used.load(Ordering::SeqCst) > 0);
    // Without memory a stream is turned away, and the connection stays.
    let used = q.p.budget.used.load(Ordering::SeqCst);
    let limit = q.p.budget.limit.swap(used, Ordering::SeqCst);
    let (mut up, mut down) = conn.open_bi().await.unwrap();
    up.write_all(&[1]).await.unwrap();
    let rejected = h3::error::Code::H3_REQUEST_REJECTED.value();
    let end = tokio::time::timeout(WAIT, down.read(&mut [0; 9])).await;
    let Ok(Err(quinn::ReadError::Reset(code))) = end else {
        panic!("{end:?}");
    };
    assert_eq!(code.into_inner(), rejected);
    q.p.budget.limit.store(limit, Ordering::SeqCst);
    let got = send(&mut c, request(Method::GET, "/"), b"").await.unwrap();
    assert_eq!(got.status, StatusCode::OK);

    conn.close(0_u32.into(), b"");
    for _ in 0..500 {
        if q.p.budget.used.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{:?}", q.p.budget.used);
}

#[derive(Default)]
struct Doorman {
    names: Mutex<Vec<Option<String>>>,
    inside: Arc<AtomicUsize>,
    bytes: AtomicUsize,
}

struct Guest(Arc<AtomicUsize>);

impl Drop for Guest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Doorman {
    fn enter(&self) -> Option<Guest> {
        let guest = Guest(self.inside.clone());
        (self.inside.fetch_add(1, Ordering::SeqCst) == 0).then_some(guest)
    }
}

#[tokio::test]
async fn connections_are_admitted_validated_and_scoped() {
    let (backend, _) = h1_backend(OK).await;
    let doorman = Arc::new(Doorman::default());
    let q = start(
        Setup::default(),
        backend,
        Http3Options::default(),
        QuicLimits::default(),
        Some(doorman.clone()),
    )
    .await;
    let (mut c, conn) = q.client().await;
    let r = Request::get("https://b.example/").body(()).unwrap();
    let got = send(&mut c, r, b"").await.unwrap();
    assert_eq!(got.status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        *doorman.names.lock().unwrap(),
        [Some("a.example".to_owned())]
    );
    assert!(doorman.bytes.load(Ordering::SeqCst) > 0);
    assert!(q.connect().await.is_err(), "the second connection");
    conn.close(0_u32.into(), b"");
    for _ in 0..500 {
        if doorman.inside.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(q.connect().await.is_ok());

    // Without memory for its windows a connection is refused.
    q.p.budget.limit.store(1000, Ordering::SeqCst);
    assert!(q.connect().await.is_err());
}

/// A HEADERS frame with one long literal field, cut off after `sent` bytes.
fn long_head(sent: usize) -> Vec<u8> {
    let mut out = vec![0x01, 0x80, 0x08, 0x00, 0x00, 0x00, 0x00];
    out.resize(sent, b'a');
    out
}

#[tokio::test]
async fn hostile_streams_are_bounded() {
    let (backend, seen) = h1_backend(OK).await;
    // The time for a head is longer than any wait here, so it is the size that ends a stream.
    let setup = |head| Setup {
        options: ListenerOptions {
            limits: HeadLimits {
                max_bytes: 4096,
                ..HeadLimits::default()
            },
            timeouts: Timeouts {
                head,
                ..Timeouts::default()
            },
            ..ListenerOptions::default()
        },
        ..Setup::default()
    };
    let options = Http3Options {
        max_client_resets: 3,
        ..Http3Options::default()
    };
    let limits = QuicLimits::default();
    let q = start(
        setup(Duration::from_secs(600)),
        Arc::clone(&backend),
        options,
        limits,
        None,
    )
    .await;
    let (mut c, conn) = q.client().await;
    let mut r = request(Method::GET, "/");
    let long = "x".repeat(5000);
    r.headers_mut().insert("x-long", long.parse().unwrap());
    let got = send(&mut c, r, b"").await;
    assert!(got.is_err() || got.is_ok_and(|g| g.status.as_u16() == 431));

    // The library alone would wait for half a megabyte.
    let (mut up, mut down) = conn.open_bi().await.unwrap();
    up.write_all(&long_head(40_000)).await.unwrap();
    let end = tokio::time::timeout(WAIT, down.read(&mut [0; 9])).await;
    assert!(
        matches!(end, Ok(Err(quinn::ReadError::Reset(_)))),
        "{end:?}"
    );
    // Each small piece costs memory, so many of them end the stream long before they are as much
    // as a head may have.
    let (mut up, mut down) = conn.open_bi().await.unwrap();
    let mut sent = 0;
    let trickle = async {
        for byte in long_head(4000) {
            if up.write_all(&[byte]).await.is_err() {
                break;
            }
            sent += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        std::future::pending().await
    };
    let mut first = [0; 9];
    let ended = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::select! {
            end = down.read(&mut first) => end,
            () = trickle => Ok(None),
        }
    });
    let end = ended.await.expect("not bounded");
    assert!(matches!(end, Err(quinn::ReadError::Reset(_))), "{end:?}");
    assert!(sent < 2000, "ended after {sent} bytes");
    // The same holds for trailers. The request before them is `:method POST`, `:scheme https`,
    // `:path /` and `:authority a.example.com`.
    let (mut up, mut down) = conn.open_bi().await.unwrap();
    let mut wire = vec![0x01, 21, 0, 0, 0xd4, 0xd7, 0xc1, 0x50, 13];
    wire.extend_from_slice(b"a.example.com");
    wire[1] = u8::try_from(wire.len() - 2).unwrap();
    wire.extend_from_slice(b"\x00\x02hi");
    wire.extend_from_slice(&long_head(40_000));
    up.write_all(&wire).await.unwrap();
    let end = tokio::time::timeout(WAIT, async {
        let mut all = Vec::new();
        loop {
            match down.read(&mut [0; 64]).await {
                Ok(Some(n)) => all.push(n),
                end => return end,
            }
        }
    });
    let end = end.await;
    assert!(end.is_ok(), "the trailers were kept");
    assert!(conn.close_reason().is_none());
    for _ in 0..4 {
        let Ok((mut up, _)) = conn.open_bi().await else {
            break;
        };
        let _ = up.write_all(&[1]).await;
        let _ = up.reset(0_u32.into());
    }
    tokio::time::timeout(WAIT, conn.closed()).await.unwrap();
    // A head that never comes ends with the time for it.
    let q = start(
        setup(Duration::from_millis(300)),
        backend,
        options,
        limits,
        None,
    )
    .await;
    let (_c, conn) = q.client().await;
    let (mut up, mut down) = conn.open_bi().await.unwrap();
    up.write_all(&[1]).await.unwrap();
    let end = tokio::time::timeout(WAIT, down.read(&mut [0; 9])).await;
    assert!(
        matches!(end, Ok(Err(quinn::ReadError::Reset(_)))),
        "{end:?}"
    );
    assert!(conn.close_reason().is_none());
    assert!(seen.requests().is_empty());
}

#[tokio::test]
async fn drain_finishes_requests_and_closes() {
    let (backend, socket) = manual_backend().await;
    let options = Http3Options::default();
    let q = start(
        Setup::default(),
        backend,
        options,
        QuicLimits::default(),
        None,
    )
    .await;
    let (mut c, conn) = q.client().await;
    let mut s = c.send_request(request(Method::GET, "/")).await.unwrap();
    s.finish().await.unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    q.p.drain.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(q.connect().await.is_err());
    b.write_all(OK.as_bytes()).await.unwrap();
    assert_eq!(receive(&mut s).await.unwrap().body, b"ok");
    drop((c, s));
    tokio::time::timeout(WAIT, q.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(conn.close_reason().is_some());
}

#[tokio::test]
async fn tcp_responses_offer_http3() {
    let (backend, _) = h1_backend(OK).await;
    let options = ListenerOptions {
        alt_svc: Some(AltSvc {
            port: 443,
            max_age: Duration::from_secs(60),
        }),
        ..ListenerOptions::default()
    };
    let setup = Setup {
        options,
        ..Setup::default()
    };
    let p = setup.start(backend).await;
    for (tls, want) in [
        (true, "alt-svc: h3=\":443\"; ma=60"),
        (false, "alt-svc: h3=\":1\""),
    ] {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let conn = ConnectionInfo {
            peer: "198.51.100.1:9".parse().unwrap(),
            local_port: 443,
            tls,
            tls_scope: None,
            tls_fingerprint: None,
        };
        let (proxy, listener) = (p.proxy.clone(), p.listener.clone());
        tokio::spawn(async move {
            let drain = CancellationToken::new();
            proxy
                .serve(server, conn, Protocol::Http1, listener, drain)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).await.unwrap();
        assert!(
            out.contains(want) && out.matches("alt-svc").count() == 1,
            "{out}"
        );
    }
}
