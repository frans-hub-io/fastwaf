//! The response cache over loopback.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use fastwaf_http_core::{
    BodyMode, CacheOptions, CacheRule, Filter, ListenerCache, ListenerOptions, ResponseCache,
    RouteSpec, RouteTable, RuleSpec,
};
use http::HeaderName;
use tokio::io::AsyncWriteExt;

const FRESH: &str =
    "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\nbody";

fn cache(options: CacheOptions) -> Arc<ResponseCache> {
    let budget = Budget {
        limit: AtomicU64::new(1 << 30),
        used: Arc::default(),
    };
    ResponseCache::new(options, &budget).unwrap()
}

async fn serve(cache: &Arc<ResponseCache>, listener: &str, routes: RouteTable) -> Running {
    let setup = Setup {
        options: ListenerOptions {
            cache: Some(ListenerCache {
                cache: cache.clone(),
                listener: listener.into(),
            }),
            ..ListenerOptions::default()
        },
        ..Setup::default()
    };
    setup.start_with(routes).await
}

async fn start(response: &'static str) -> (Running, Arc<Seen>, Arc<ResponseCache>, RuleSpec) {
    let (backend, seen) = h1_backend(response).await;
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    r.filters = vec![Filter::Cache(CacheRule {
        key_headers: vec![HeaderName::from_static("x-tenant")],
        ignore_headers: vec![HeaderName::from_static("x-edge")],
    })];
    let cache = cache(CacheOptions::default());
    let p = serve(&cache, "one", table(vec![r.clone()])).await;
    (p, seen, cache, r)
}

async fn send(p: &Running, method: &str, target: &str, extra: &str) -> String {
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{extra}\r\n");
    p.exchange(request.as_bytes()).await
}

#[tokio::test]
async fn fresh_responses_are_served_after_the_inspection() {
    let (p, seen, cache, _) = start(FRESH).await;
    let first = send(&p, "GET", "/x", "").await;
    assert!(
        first.ends_with("body") && !first.contains("\r\nage: "),
        "{first}"
    );
    let second = send(&p, "GET", "/./x", "").await;
    assert!(
        second.ends_with("body") && second.contains("age: 0"),
        "{second}"
    );
    let head = send(&p, "HEAD", "/x", "").await;
    assert!(head.contains("content-length: 4") && head.ends_with("\r\n\r\n"));
    let known = send(&p, "GET", "/x", "If-None-Match: \"v0\", W/\"v1\"\r\n").await;
    assert!(known.starts_with("HTTP/1.1 304") && known.contains("etag: \"v1\""));
    assert_eq!(seen.requests().len(), 1);
    assert_eq!(cache.stats().hits, 3);
    assert_eq!(
        p.hook
            .log()
            .iter()
            .filter(|l| l.starts_with("head"))
            .count(),
        4
    );

    *p.hook.script.lock().unwrap() = Script::HeadDenies;
    assert!(send(&p, "GET", "/x", "").await.starts_with("HTTP/1.1 403"));
    *p.hook.script.lock().unwrap() = Script::Allow;
    cache.clear();
    send(&p, "GET", "/x", "").await;
    assert_eq!(seen.requests().len(), 2);
}

#[tokio::test]
async fn what_the_backend_or_the_request_forbids_is_not_stored() {
    for (control, stored) in [
        ("Cache-Control: max-age=60", true),
        ("Cache-Control: s-maxage=60, max-age=0", true),
        ("Cache-Control: max-age=60, private", false),
        ("Cache-Control: max-age=60, no-store", false),
        ("Cache-Control: max-age=60, no-cache", false),
        ("Cache-Control: max-age=0", false),
        ("Cache-Control: max-age=60\r\nAge: 60", false),
        ("Cache-Control: max-age=60\r\nSet-Cookie: a=b", false),
        ("Cache-Control: max-age=60\r\nVary: *", false),
        (
            "Date: Fri, 25 Dec 2020 12:00:00 GMT\r\nCache-Control: max-age=60",
            false,
        ),
        ("Expires: Fri, 25 Dec 2020 12:00:00 GMT", false),
        ("Expires: Fri, 25 Dec 2065 12:00:00 GMT", true),
        ("X-Nothing: 1", false),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{control}\r\nContent-Length: 2\r\n\r\nok");
        let (p, seen, _, _) = start(Box::leak(response.into_boxed_str())).await;
        for _ in 0..2 {
            assert!(send(&p, "GET", "/a.css", "").await.ends_with("ok"));
        }
        let want = if stored { 1 } else { 2 };
        assert_eq!(seen.requests().len(), want, "{control}");
    }
    for extra in [
        "Cookie: a=b\r\n",
        "Authorization: Bearer x\r\n",
        "X-Unknown: 1\r\n",
        "Range: bytes=0-1\r\n",
        "Cache-Control: no-store\r\n",
        "Content-Length: 1\r\n\r\nx",
    ] {
        let (p, seen, cache, _) = start(FRESH).await;
        send(&p, "GET", "/", extra).await;
        assert_eq!(cache.stats().stored, 0, "{extra}");
        send(&p, "GET", "/", "").await;
        assert_eq!(cache.stats().stored, 1);
        send(&p, "GET", "/", extra).await;
        assert_eq!(seen.requests().len(), 3, "{extra}");
    }
    let public =
        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: 0\r\n\r\n";
    let (p, seen, _, _) = start(public).await;
    for extra in ["Cookie: a=b\r\n", "", "Authorization: Bearer x\r\n"] {
        send(&p, "GET", "/", extra).await;
    }
    assert_eq!(seen.requests().len(), 1);
}

#[tokio::test]
async fn the_key_separates_what_may_differ() {
    let (p, seen, cache, r) = start(FRESH).await;
    send(&p, "GET", "/x", "").await;
    send(&p, "GET", "/x", "X-Edge: 1\r\n").await;
    assert_eq!(seen.requests().len(), 1);
    send(&p, "GET", "/x?a", "").await;
    send(&p, "GET", "/x", "X-Tenant: 1\r\n").await;
    p.exchange(b"GET /x HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
        .await;
    p.exchange(b"GET /x HTTP/1.1\r\nHost: a:81\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(seen.requests().len(), 5);
    let other = serve(&cache, "two", table(vec![r.clone()])).await;
    send(&other, "GET", "/x", "").await;
    assert_eq!(seen.requests().len(), 6);
    let routes = RouteTable::compile(&[RouteSpec {
        id: "test/other".into(),
        created: 0,
        hostnames: Vec::new(),
        rules: vec![r],
    }]);
    let other = serve(&cache, "one", routes.unwrap()).await;
    send(&other, "GET", "/x", "").await;
    assert_eq!(seen.requests().len(), 7);
    send(&p, "GET", "/x", "").await;
    assert_eq!(seen.requests().len(), 7);

    send(&p, "POST", "/x", "Content-Length: 0\r\n").await;
    send(&p, "GET", "/x", "").await;
    assert_eq!(seen.requests().len(), 9);

    let vary = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: Accept-Language\r\nContent-Length: 0\r\n\r\n";
    let (p, seen, _, _) = start(vary).await;
    for language in ["en", "uk", "en", "uk"] {
        send(&p, "GET", "/", &format!("Accept-Language: {language}\r\n")).await;
    }
    assert_eq!(seen.requests().len(), 2);
}

#[tokio::test]
async fn incomplete_responses_are_not_stored() {
    let partial = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n";
    for body in [
        "Content-Length: 9\r\n\r\npart",
        "Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
        "Connection: close\r\n\r\npart",
    ] {
        let (backend, socket) = manual_backend().await;
        let mut r = rule(backend, BodyMode::Stream);
        r.filters = vec![Filter::Cache(CacheRule::default())];
        let cache = cache(CacheOptions::default());
        let p = serve(&cache, "one", table(vec![r])).await;
        let play = async {
            let (mut b, _) = socket.accept().await.unwrap();
            read_until(&mut b, "\r\n\r\n").await;
            b.write_all(format!("{partial}{body}").as_bytes())
                .await
                .unwrap();
        };
        tokio::join!(send(&p, "GET", "/", ""), play);
        p.wait_ends(1).await;
        assert_eq!(cache.stats().stored, 0, "{body}");
        assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn memory_and_time_are_bounded() {
    let (backend, seen) = h1_backend(FRESH).await;
    let mut r = rule(backend, BodyMode::Stream);
    r.filters = vec![Filter::Cache(CacheRule::default())];
    let small = cache(CacheOptions {
        max_bytes: 5000,
        max_ttl: Duration::from_millis(300),
        ..CacheOptions::default()
    });
    let p = serve(&small, "one", table(vec![r.clone()])).await;
    for i in 0..20 {
        send(&p, "GET", &format!("/{i}"), "").await;
    }
    let stats = small.stats();
    assert!(
        stats.evicted > 0 && stats.bytes <= 5000 && stats.stored == 20,
        "{stats:?}"
    );
    send(&p, "GET", "/19", "").await;
    assert_eq!(seen.requests().len(), 20);
    tokio::time::sleep(Duration::from_millis(350)).await;
    send(&p, "GET", "/19", "").await;
    assert_eq!(seen.requests().len(), 21);
    small.clear();
    assert_eq!(small.stats().bytes, 0);

    let tiny = cache(CacheOptions {
        max_entry_bytes: 3,
        ..CacheOptions::default()
    });
    let p = serve(&tiny, "one", table(vec![r])).await;
    send(&p, "GET", "/", "").await;
    assert_eq!(tiny.stats().stored, 0);
}
