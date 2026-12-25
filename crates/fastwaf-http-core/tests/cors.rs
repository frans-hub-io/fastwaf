//! The CORS filter over loopback.

mod common;

use common::*;
use fastwaf_http_core::{BodyMode, Cors, Filter, HeaderChanges, MatchSpec, StringMatch};
use http::{HeaderName, HeaderValue, Method};

const OK: &str = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Private-Network: true\r\nContent-Length: 2\r\n\r\nok";

fn cors() -> Filter {
    Filter::Cors(Cors {
        allow_origins: vec!["https://a.example".into()],
        allow_methods: vec!["PUT".into(), "GET".into()],
        ..Cors::default()
    })
}

fn request(method: &str, path: &str, headers: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n{headers}\r\n")
        .into_bytes()
}

const PREFLIGHT: &str = "Origin: https://a.example\r\nAccess-Control-Request-Method: PUT\r\n";

#[tokio::test]
async fn preflights_are_inspected_and_answered_for_the_announced_request() {
    let (backend, seen) = h1_backend(OK).await;
    let only = |method, headers| MatchSpec {
        method,
        headers,
        ..MatchSpec::default()
    };
    let mut put = rule(backend.clone(), BodyMode::Stream);
    put.matches = vec![only(Some(Method::PUT), Vec::new())];
    put.filters = vec![cors()];
    let mut hidden = rule(backend.clone(), BodyMode::Stream);
    let secret = HeaderName::from_static("x-secret");
    let secret = vec![(secret, StringMatch::Exact("1".into()))];
    hidden.matches = vec![only(Some(Method::DELETE), secret)];
    hidden.filters = vec![cors()];
    let p = Setup::default().start_with(table(vec![put, hidden])).await;

    let r = p.exchange(&request("OPTIONS", "/", PREFLIGHT)).await;
    assert!(r.starts_with("HTTP/1.1 204"), "{r}");
    for line in [
        "access-control-allow-origin: https://a.example",
        "access-control-allow-methods: PUT, GET",
        "access-control-max-age: 5",
    ] {
        assert!(r.contains(line), "{line} in {r}");
    }
    assert_eq!(p.hook.log(), ["head OPTIONS /", "end Completed"]);

    let other = PREFLIGHT.replace("a.example", "b.example");
    let r = p.exchange(&request("OPTIONS", "/", &other)).await;
    assert!(r.starts_with("HTTP/1.1 204") && !r.contains("access-control-allow"));

    // What a request for the hidden rule could not reach is not found either.
    let hidden = PREFLIGHT.replace("PUT", "DELETE");
    for r in [
        request("OPTIONS", "/", &hidden),
        request("DELETE", "/", "Origin: https://a.example\r\n"),
        request("OPTIONS", "/", "Origin: https://a.example\r\n"),
    ] {
        assert!(p.exchange(&r).await.starts_with("HTTP/1.1 404"));
    }

    *p.hook.script.lock().unwrap() = Script::HeadDenies;
    let r = p.exchange(&request("OPTIONS", "/", PREFLIGHT)).await;
    assert!(r.starts_with("HTTP/1.1 403") && !r.contains("access-control"));
    assert!(seen.requests().is_empty());
}

#[tokio::test]
async fn the_filter_replaces_the_backends_headers() {
    let (backend, _) = h1_backend(OK).await;
    let mut r = rule(backend.clone(), BodyMode::Stream);
    let name = HeaderName::from_static("access-control-allow-origin");
    let forced = HeaderChanges {
        set: vec![(name, HeaderValue::from_static("https://evil.example"))],
        ..HeaderChanges::default()
    };
    r.filters = vec![cors(), Filter::ResponseHeaders(forced)];
    let p = Setup::default().start_with(table(vec![r])).await;
    for (headers, want) in [
        ("Origin: https://a.example\r\n", Some("https://a.example")),
        ("Origin: https://b.example\r\n", None),
        ("", None),
    ] {
        let r = p.exchange(&request("GET", "/", headers)).await;
        assert!(r.contains("vary: Origin") && r.ends_with("ok"), "{r}");
        assert!(!r.contains("private-network") && !r.contains("evil"));
        let got = r.split("access-control-allow-origin: ").nth(1);
        let got = got.map(|v| v.split("\r\n").next().unwrap());
        assert_eq!(got, want);
    }
    let mut twice = rule(backend, BodyMode::Stream);
    twice.filters = vec![cors(), cors()];
    let route = fastwaf_http_core::RouteSpec {
        id: "r".into(),
        created: 0,
        hostnames: Vec::new(),
        rules: vec![twice],
    };
    assert!(fastwaf_http_core::RouteTable::compile(&[route]).is_err());
}
