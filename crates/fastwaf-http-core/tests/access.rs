//! Basic authentication, authentication by a service and session affinity over loopback.

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use fastwaf_http_core::{
    Backend, BackendProtocol, BasicAuth, BasicUsers, BodyMode, ExternalAuth, Filter, RouteSpec,
    RouteTable, SameSite, SessionAffinity, WeightedBackend,
};
use http::HeaderName;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

async fn start(script: Script, filter: Filter) -> (Running, Arc<Seen>) {
    let (backend, seen) = h1_backend(OK).await;
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    r.filters = vec![filter];
    let setup = Setup {
        script,
        ..Setup::default()
    };
    (setup.start_with(table(vec![r])).await, seen)
}

fn get(target: &str, headers: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n{headers}\r\n")
        .into_bytes()
}

fn basic(forward: bool) -> Filter {
    Filter::Basic(BasicAuth {
        users: BasicUsers::parse("bob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0").unwrap(),
        realm: "Shop".into(),
        user_header: Some(HeaderName::from_static("x-user")),
        forward_credentials: forward,
    })
}

#[tokio::test]
async fn basic_authentication_lets_known_users_in() {
    let bob = format!(
        "Authorization: Basic {}\r\nX-User: root\r\n",
        STANDARD.encode("bob:myPassword")
    );
    for forward in [false, true] {
        let (p, seen) = start(Script::Allow, basic(forward)).await;
        let r = p.exchange(&get("/", "X-User: root\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        let r = r.to_lowercase();
        assert!(r.contains("www-authenticate: basic realm=\"shop\", charset=\"utf-8\""));
        assert!(seen.requests().is_empty());
        assert!(p.exchange(&get("/", &bob)).await.ends_with("ok"));
        let got = seen.requests().remove(0).to_lowercase();
        assert!(
            got.contains("x-user: bob") && !got.contains("root"),
            "{got}"
        );
        assert_eq!(got.contains("authorization:"), forward);
    }
}

#[tokio::test]
async fn a_request_the_inspection_denies_costs_no_check() {
    let (service, asked) = h1_backend(OK).await;
    let (p, seen) = start(Script::HeadDenies, external(&service)).await;
    let r = p.exchange(&get("/", "")).await;
    assert!(!r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(asked.requests().is_empty() && seen.requests().is_empty());
}

fn service(backend: &Arc<Backend>) -> ExternalAuth {
    ExternalAuth {
        backend: Arc::clone(backend),
        path: "/oauth2/auth?group=staff".into(),
        request_headers: vec![HeaderName::from_static("x-team")],
        response_headers: vec![HeaderName::from_static("x-user")],
        sign_in: None,
        return_parameter: "rd".into(),
        timeout: Duration::from_millis(500),
    }
}

fn external(backend: &Arc<Backend>) -> Filter {
    Filter::External(service(backend))
}

#[tokio::test]
async fn the_service_decides_and_names_the_user() {
    let (auth, asked) = h1_backend(
        "HTTP/1.1 202 Accepted\r\nX-User: alice\r\nX-Other: 1\r\nSet-Cookie: s=2\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let (p, seen) = start(Script::Buffered(1000), external(&auth)).await;
    let request = "POST /cart?a=1 HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\nCookie: s=1\r\n\
        X-User: root\r\nX_User: root\r\nX-Original-URL: http://evil/\r\nX-Forwarded-Uri: /public\r\nX-Forwarded-User: root\r\n\
        X-Team: blue\r\nX-Secret: 7\r\nContent-Length: 4\r\n\r\nbody";
    let r = p.exchange(request.as_bytes()).await;
    assert!(r.ends_with("ok"), "{r}");
    let lower = r.to_lowercase();
    assert!(lower.contains("set-cookie: s=2") && lower.contains("cache-control: no-store"));
    let got = seen.requests().remove(0).to_lowercase();
    assert!(
        got.contains("x-user: alice") && !got.contains("root"),
        "{got}"
    );
    assert!(!got.contains("x-other") && got.ends_with("body"), "{got}");

    let question = asked.requests().remove(0);
    assert!(
        question.starts_with("GET /oauth2/auth?group=staff HTTP/1.1\r\n"),
        "{question}"
    );
    let question = question.to_lowercase();
    for line in [
        "host: shop.example\r\n",
        "cookie: s=1\r\n",
        "x-team: blue\r\n",
        "x-original-url: http://shop.example/cart?a=1\r\n",
        "x-original-method: post\r\n",
        "x-forwarded-uri: /cart?a=1\r\n",
        "x-forwarded-method: post\r\n",
        "x-forwarded-for: 127.0.0.1\r\n",
    ] {
        assert!(question.contains(line), "{line} in {question}");
    }
    for hidden in [
        "evil",
        "/public",
        "root",
        "x-secret",
        "content-length",
        "body",
    ] {
        assert!(!question.contains(hidden), "{hidden} in {question}");
    }
}

#[tokio::test]
async fn refusals_reach_the_client_and_failures_let_nothing_pass() {
    for (answer, status, contains) in [
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Internal: 1\r\nContent-Length: 4\r\n\r\nstop",
            "403",
            "stop",
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: https://id.example/\r\nContent-Length: 0\r\n\r\n",
            "302",
            "https://id.example/",
        ),
        (
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\n\r\n",
            "401",
            "Bearer",
        ),
        (
            "HTTP/1.1 500 Oops\r\nContent-Length: 4\r\n\r\nhint",
            "503",
            "",
        ),
        ("HTTP/1.1 304 Not Modified\r\n\r\n", "304", ""),
        ("", "503", ""),
    ] {
        let (auth, _) = h1_backend(answer).await;
        let (p, seen) = start(Script::Allow, external(&auth)).await;
        let r = p.exchange(&get("/", "")).await;
        assert!(r.starts_with(&format!("HTTP/1.1 {status}")), "{r}");
        assert!(r.contains(contains) && !r.contains("hint"), "{r}");
        assert!(!r.to_lowercase().contains("x-internal"), "{r}");
        assert!(r.to_lowercase().contains("cache-control: no-store") || status == "503");
        assert!(seen.requests().is_empty());
    }
    let dead = Backend::new(BackendProtocol::Http1, None, vec![dead_address().await]);
    let none = Backend::new(BackendProtocol::Http1, None, vec![]);
    let (silent, _socket) = manual_backend().await;
    for auth in [dead, none, silent] {
        let (p, seen) = start(Script::Allow, external(&auth)).await;
        let r = p.exchange(&get("/", "")).await;
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
        assert!(seen.requests().is_empty());
    }
}

#[tokio::test]
async fn browsers_are_sent_to_the_sign_in_page() {
    const NO: &str = "HTTP/1.1 401 Unauthorized\r\nSet-Cookie: csrf=1\r\nContent-Length: 0\r\n\r\n";
    for (sign_in, location) in [
        ("/oauth2/start", "/oauth2/start?rd=%2Fa%3Fb%3D1%26c%3D2"),
        (
            "https://id.example/in?x=1#top",
            "https://id.example/in?x=1&rd=http%3A%2F%2Fshop.example%2Fa%3Fb%3D1%26c%3D2#top",
        ),
    ] {
        let (auth, _) = h1_backend(NO).await;
        let filter = Filter::External(ExternalAuth {
            sign_in: Some(sign_in.into()),
            ..service(&auth)
        });
        let (p, _) = start(Script::Allow, filter).await;
        let r = p.exchange(&get("/a?b=1&c=2", "")).await;
        assert!(r.starts_with("HTTP/1.1 302"), "{r}");
        assert!(r.contains(&format!(": {location}\r\n")), "{r}");
        assert!(r.contains("csrf=1"), "{r}");
        let post = "POST /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let r = p.exchange(post.as_bytes()).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    }
}

#[tokio::test]
async fn settings_that_cannot_work_are_refused() {
    let (backend, _) = h1_backend(OK).await;
    let s = service(&backend);
    let connection = HeaderName::from_static("connection");
    for bad in [
        ExternalAuth {
            path: "auth".into(),
            ..s.clone()
        },
        ExternalAuth {
            response_headers: vec![connection.clone()],
            ..s.clone()
        },
        ExternalAuth {
            sign_in: Some("//evil.example/".into()),
            ..s.clone()
        },
        ExternalAuth {
            sign_in: Some("javascript:alert(1)".into()),
            ..s.clone()
        },
    ] {
        let mut r = rule(backend.clone(), BodyMode::Stream);
        r.filters = vec![Filter::External(bad)];
        let route = RouteSpec {
            id: "r".into(),
            created: 0,
            hostnames: vec![],
            rules: vec![r],
        };
        assert!(RouteTable::compile(&[route]).is_err());
    }
    let mut r = rule(backend.clone(), BodyMode::Stream);
    r.filters = vec![basic(false), external(&backend)];
    let route = RouteSpec {
        id: "r".into(),
        created: 0,
        hostnames: vec![],
        rules: vec![r],
    };
    assert!(RouteTable::compile(&[route]).is_err());
}

fn cookie(response: &str) -> Option<String> {
    let line = response
        .lines()
        .find(|l| l.to_lowercase().starts_with("set-cookie: stay="))?;
    let value = line.split_once(": ")?.1;
    Some(value.split(';').next()?.to_owned())
}

#[tokio::test]
async fn a_session_stays_with_its_endpoint() {
    let mut endpoints = Vec::new();
    let mut logs = Vec::new();
    for _ in 0..4 {
        let (_, seen, url) = plain_server(OK).await;
        endpoints.push(url["http://".len()..].parse().unwrap());
        logs.push(seen);
    }
    // Two backends of two endpoints each, and a third one without a share.
    let backend = |r: std::ops::Range<usize>| {
        Backend::new(BackendProtocol::Http1, None, endpoints[r].to_vec())
    };
    let (one, two) = (backend(0..2), backend(2..4));
    let affinity =
        SessionAffinity::new("stay", b"key", Some(Duration::from_secs(60)), SameSite::Lax).unwrap();
    let mut r = rule(one.clone(), BodyMode::Inspect { max_bytes: 1000 });
    r.backends.push(WeightedBackend::new(two.clone()));
    r.filters = vec![Filter::Affinity(affinity)];
    let p = Setup::default().start_with(table(vec![r])).await;

    let mut sessions = HashSet::new();
    for _ in 0..40 {
        let first = p.exchange(&get("/", "")).await;
        assert!(first.contains("; Path=/; HttpOnly; Max-Age=60; SameSite=Lax\r\n"));
        sessions.insert(cookie(&first).unwrap());
    }
    assert_eq!(sessions.len(), 4, "one cookie for each endpoint");
    for s in &sessions {
        logs.iter().for_each(|l| l.requests.lock().unwrap().clear());
        for _ in 0..6 {
            let r = p
                .exchange(&get("/", &format!("Cookie: a=1; {s}; b=2\r\n")))
                .await;
            assert!(r.ends_with("ok") && cookie(&r).is_none(), "{r}");
        }
        let counts: Vec<usize> = logs.iter().map(|l| l.requests().len()).collect();
        assert_eq!(counts.iter().filter(|n| **n == 6).count(), 1, "{counts:?}");
        let got = logs.iter().flat_map(|l| l.requests()).next().unwrap();
        assert!(got.to_lowercase().contains("cookie: a=1; b=2\r\n"), "{got}");
    }

    // One that means nothing here is replaced.
    let unknown = get("/", "Cookie: stay=00000000000000000000000000000000\r\n");
    let r = p.exchange(&unknown).await;
    assert!(sessions.contains(&cookie(&r).unwrap()));

    // The endpoint goes away: another one takes over with its own cookie.
    let gone = dead_address().await;
    one.set_endpoints(vec![gone, endpoints[0]]);
    two.set_endpoints(vec![]);
    let mut moved = 0;
    for s in &sessions {
        let mut last = String::new();
        for _ in 0..60 {
            last = p.exchange(&get("/", &format!("Cookie: {s}\r\n"))).await;
            if last.ends_with("ok") {
                break;
            }
        }
        assert!(last.ends_with("ok"), "{last}");
        moved += usize::from(cookie(&last).is_some_and(|c| c != *s));
    }
    assert_eq!(moved, 3);
}

#[tokio::test]
async fn a_session_leaves_an_endpoint_that_cannot_be_reached() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dying = socket.local_addr().unwrap();
    let (_, seen, url) = plain_server(OK).await;
    let alive = url["http://".len()..].parse().unwrap();
    let affinity = SessionAffinity::new("stay", b"key", None, SameSite::None).unwrap();
    let backend = Backend::new(BackendProtocol::Http1, None, vec![dying]);
    let mut r = rule(backend.clone(), BodyMode::Stream);
    r.filters = vec![Filter::Affinity(affinity)];
    let p = Setup::default().start_with(table(vec![r])).await;
    let once = tokio::spawn(async move {
        let (mut c, _) = socket.accept().await.unwrap();
        let _ = c.read(&mut [0; 1024]).await.unwrap();
        c.write_all(OK.as_bytes()).await.unwrap();
    });
    let first = cookie(&p.exchange(&get("/", "")).await).unwrap();
    once.await.unwrap();
    // Still listed, but nothing listens there.
    backend.set_endpoints(vec![dying, alive]);
    let r = p.exchange(&get("/", &format!("Cookie: {first}\r\n"))).await;
    assert!(r.ends_with("ok"), "{r}");
    let second = cookie(&r).unwrap();
    assert_ne!(first, second);
    let r = p
        .exchange(&get("/", &format!("Cookie: {second}\r\n")))
        .await;
    assert!(r.ends_with("ok") && cookie(&r).is_none(), "{r}");
    assert_eq!(seen.requests().len(), 2);
}
