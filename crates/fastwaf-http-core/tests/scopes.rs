//! Several listeners behind one port, and the settings of single requests.

mod common;

use std::any::Any;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use fastwaf_http_core::{
    Backend, BackendProtocol, BodyMode, ClientAddrOptions, ClientAddressSource, ConnectionInfo,
    HeadLimits, HostScope, Http2Options, Inspection, Inspector, Listener, ListenerOptions,
    PathOptions, Protocol, Proxy, RequestHead, RouteSpec, RouteTable, SourceFilter, TcpConnector,
    Timeouts, TlsScope, UpstreamOptions,
};
use http::{HeaderName, Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const BODY: BodyMode = BodyMode::Inspect { max_bytes: 1000 };

fn get(host: &str, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
}

fn status(response: &str) -> &str {
    response.get(9..12).unwrap_or(response)
}

fn scope(hostname: Option<&str>, id: &str, backend: &Arc<Backend>) -> HostScope {
    let route = RouteSpec {
        id: id.into(),
        created: 0,
        hostnames: Vec::new(),
        rules: vec![rule(backend.clone(), BODY)],
    };
    HostScope {
        hostname: hostname.map(Into::into),
        options: Arc::default(),
        routes: Arc::new(RouteTable::compile(&[route]).unwrap()),
    }
}

fn empty(hostname: Option<&str>) -> HostScope {
    HostScope {
        hostname: hostname.map(Into::into),
        options: Arc::default(),
        routes: Arc::default(),
    }
}

#[tokio::test]
async fn a_host_is_served_by_its_most_specific_scope_only() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup::default().start(backend.clone()).await;
    let mut wide = scope(Some("*.example.com"), "wide", &backend);
    wide.options = Arc::new(ListenerOptions {
        path: PathOptions {
            keep_encoded_slash: true,
        },
        ..ListenerOptions::default()
    });
    p.listener
        .set_scopes(vec![
            wide,
            empty(Some("*.b.example.com")),
            empty(Some("a.example.com")),
            scope(Some("example.com"), "own", &backend),
        ])
        .unwrap();
    for (host, path, want) in [
        ("x.example.com", "/", "200"),
        ("x.example.com:8080", "/a%2fb", "200"),
        ("example.com", "/", "200"),
        ("example.com", "/a%2fb", "400"),
        ("a.example.com", "/", "404"),
        ("x.b.example.com", "/", "404"),
        ("other.example", "/", "404"),
    ] {
        let response = p.exchange(&get(host, path)).await;
        assert_eq!(status(&response), want, "{host}{path}");
    }
    assert_eq!(seen.requests().len(), 3);

    for bad in [
        vec![empty(None), empty(None)],
        vec![empty(Some("*.a.example")), empty(Some("*.A.example"))],
        vec![empty(Some("a.example:80"))],
    ] {
        assert!(p.listener.set_scopes(bad).is_err());
    }
    assert_eq!(status(&p.exchange(&get("example.com", "/")).await), "200");
    p.listener
        .set_scopes(vec![empty(Some("a.example")), scope(None, "any", &backend)])
        .unwrap();
    assert_eq!(status(&p.exchange(&get("a.example", "/")).await), "404");
    assert_eq!(status(&p.exchange(&get("b.example", "/")).await), "200");
    p.listener.set_routes(RouteTable::default());
    assert_eq!(status(&p.exchange(&get("b.example", "/")).await), "404");
}

#[tokio::test]
async fn each_host_has_its_own_clients() {
    let (backend, seen) = h1_backend(OK).await;
    let p = Setup::default().start(backend.clone()).await;
    let mut admin = scope(Some("admin.example.com"), "admin", &backend);
    admin.options = Arc::new(ListenerOptions {
        sources: Some(SourceFilter::new(|ip| !ip.is_loopback())),
        ..ListenerOptions::default()
    });
    let any = scope(None, "any", &backend);
    p.listener.set_scopes(vec![admin, any]).unwrap();
    for (host, want) in [("www.example.com", "200"), ("ADMIN.example.com.", "403")] {
        assert_eq!(status(&p.exchange(&get(host, "/")).await), want, "{host}");
    }
    assert_eq!(seen.requests().len(), 1);
}

/// Records what the inspector gets.
struct Recorder(Mutex<Vec<Arc<RequestHead>>>);

impl Inspector for Recorder {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        self.0.lock().unwrap().push(head.clone());
        Hook {
            script: Mutex::new(Script::Allow),
            log: Arc::default(),
        }
        .start(head)
    }
}

async fn send(proxy: &Proxy, listener: &Arc<Listener>, conn: ConnectionInfo, r: &[u8]) -> String {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    client.write_all(r).await.unwrap();
    let drain = CancellationToken::new();
    let serve = proxy.serve(server, conn, Protocol::Http1, listener.clone(), drain);
    let mut out = String::new();
    let (_, read) = tokio::join!(serve, client.read_to_string(&mut out));
    read.unwrap();
    out
}

#[tokio::test]
async fn the_inspector_gets_the_context_of_the_table_and_the_rule_number() {
    let (backend, _) = h1_backend(OK).await;
    let recorder = Arc::new(Recorder(Mutex::default()));
    let budget = Arc::new(Budget {
        limit: 1_000_000.into(),
        used: Arc::default(),
    });
    let proxy = Proxy::new(
        recorder.clone(),
        budget,
        Arc::new(TcpConnector),
        UpstreamOptions::default(),
    );
    let numbered = |context: &'static str| {
        let mut r = rule(backend.clone(), BODY);
        r.index = Some(7);
        table(vec![r]).with_context(Arc::new(context))
    };
    let listener = Listener::new(ListenerOptions::default(), numbered("one"));
    let conn = ConnectionInfo {
        peer: "198.51.100.1:9".parse().unwrap(),
        local_port: 443,
        tls: true,
        tls_scope: Some(TlsScope::new(|host| host == "a.example")),
        tls_fingerprint: None,
    };
    for want in ["one", "two"] {
        let response = send(&proxy, &listener, conn.clone(), &get("A.example:443", "/")).await;
        assert_eq!(status(&response), "200");
        let head = recorder.0.lock().unwrap().pop().unwrap();
        let matched = head.matched.clone().unwrap();
        assert_eq!(matched.rule, 7);
        let context: Arc<dyn Any + Send + Sync> = matched.context.clone().unwrap();
        assert_eq!(context.downcast_ref::<&str>(), Some(&want));
        assert_eq!(matched, matched.clone());
        assert!(!format!("{head:?}").is_empty());
        listener.set_routes(numbered("two"));
    }
    let response = send(&proxy, &listener, conn, &get("b.example", "/")).await;
    assert_eq!(status(&response), "421");
    assert!(recorder.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_backend_gets_one_vouched_chain() {
    let (backend, seen) = h1_backend(OK).await;
    let options = |header| ListenerOptions {
        client_addr: ClientAddrOptions {
            trusted_peers: vec!["127.0.0.0/8".parse().unwrap()],
            trusted_hops: 0,
            header,
        },
        ..ListenerOptions::default()
    };
    let real = ClientAddressSource::Single(HeaderName::from_static("x-client"));
    let start = |header| {
        let setup = Setup {
            options: options(header),
            ..Setup::default()
        };
        setup.start(backend.clone())
    };
    let lines = "X-Forwarded-For: 203.0.113.9\r\nX-Client: 203.0.113.7\r\nx_client: 192.0.2.1\r\n";
    let request = format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{lines}\r\n");
    for (header, want) in [
        (real, "x-forwarded-for: 203.0.113.7, 127.0.0.1\r\n"),
        (
            ClientAddressSource::XForwardedFor,
            "x-forwarded-for: 203.0.113.9, 127.0.0.1\r\n",
        ),
    ] {
        let single = header != ClientAddressSource::XForwardedFor;
        start(header).await.exchange(request.as_bytes()).await;
        let got = seen.requests().pop().unwrap();
        assert!(got.contains(want), "{got}");
        assert_eq!(got.matches("x-forwarded-for").count(), 1, "{got}");
        assert_eq!(got.contains("x_client"), !single, "{got}");
    }
}

#[tokio::test]
async fn request_bodies_have_their_own_idle_limit() {
    let (backend, _) = h1_backend(OK).await;
    let setup = Setup {
        script: Script::Buffered(1000),
        options: ListenerOptions {
            timeouts: Timeouts {
                body_idle: Some(Duration::from_millis(100)),
                ..Timeouts::default()
            },
            ..ListenerOptions::default()
        },
        ..Setup::default()
    };
    let p = setup.start(backend).await;
    let response = p
        .exchange(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab")
        .await;
    assert_eq!(status(&response), "408");
}

#[tokio::test]
async fn a_rule_sets_its_connection_attempts() {
    let (backend, _) = h1_backend(OK).await;
    let live = {
        let (_, socket) = manual_backend().await;
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = socket.accept().await {
                let _ = read_until(&mut c, "\r\n\r\n").await;
                let _ = c.write_all(OK.as_bytes()).await;
            }
        });
        addr
    };
    let p = Setup::default().start(backend).await;
    for (attempts, want) in [(Some(1), "503"), (Some(2), "200"), (None, "200")] {
        let dead = dead_address().await;
        let mut r = rule(
            Backend::new(BackendProtocol::Http1, None, vec![dead, live]),
            BODY,
        );
        r.connect_attempts = attempts;
        p.listener.set_routes(table(vec![r]));
        let response = p.exchange(&get("a", "/")).await;
        assert_eq!(status(&response), want, "{attempts:?}");
    }
}

#[tokio::test]
async fn http2_streams_are_charged_and_their_paths_bounded() {
    let (backend, seen) = h1_backend(OK).await;
    let setup = Setup {
        options: ListenerOptions {
            limits: HeadLimits {
                max_request_line_bytes: 10,
                ..HeadLimits::default()
            },
            http2: Http2Options {
                max_frame_size: 32 * 1024,
                ..Http2Options::default()
            },
            ..ListenerOptions::default()
        },
        ..Setup::default()
    };
    let p = setup.start(backend).await;
    let io = TcpStream::connect(p.addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(conn);
    let mut ask = async |path: &str| {
        let request = Request::get(format!("http://a{path}")).body(()).unwrap();
        client = client.clone().ready().await.unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        response.await.unwrap()
    };
    assert_eq!(ask("/123456789").await.status(), StatusCode::OK);
    assert_eq!(ask("/1234567890").await.status(), StatusCode::URI_TOO_LONG);
    let before = p.wait_ends(1).await.len();
    p.budget.limit.store(1000, Ordering::SeqCst);
    let refused = ask("/a").await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(p.hook.log().len(), 2 * before);
    p.budget.limit.store(1 << 20, Ordering::SeqCst);
    assert_eq!(ask("/b").await.status(), StatusCode::OK);
    assert_eq!(seen.requests().len(), 2);
    p.wait_ends(2).await;
    for _ in 0..500 {
        if p.budget.used.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("a stream kept its memory");
}
