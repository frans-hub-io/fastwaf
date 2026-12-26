//! Request mirroring over loopback.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_http_core::{
    Backend, BackendProtocol, BodyMode, Filter, HeaderChanges, Mirror, MirrorOptions, MirrorStats,
    PathModifier, UpstreamOptions,
};
use http::{HeaderName, HeaderValue};
use tokio::io::AsyncWriteExt;

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn mirror(backend: &Arc<Backend>, numerator: u32) -> Filter {
    Filter::Mirror(Mirror {
        backend: backend.clone(),
        numerator,
        denominator: 100,
    })
}

async fn start(
    script: Script,
    options: MirrorOptions,
    filters: Vec<Filter>,
) -> (Running, Arc<Seen>) {
    let (backend, seen) = h1_backend(OK).await;
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    r.filters = filters;
    let setup = Setup {
        script,
        upstream: UpstreamOptions {
            mirror: options,
            ..UpstreamOptions::default()
        },
        ..Setup::default()
    };
    (setup.start_with(table(vec![r])).await, seen)
}

fn chunked(body: &str) -> Vec<u8> {
    format!(
        "POST /p HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    )
    .into_bytes()
}

async fn stats(p: &Running, done: impl Fn(MirrorStats) -> bool) -> MirrorStats {
    for _ in 0..500 {
        if done(p.proxy.mirror_stats()) {
            return p.proxy.mirror_stats();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{:?}", p.proxy.mirror_stats());
}

#[tokio::test]
async fn mirrors_get_the_whole_request_the_backend_got() {
    let (one, one_seen) = h1_backend(OK).await;
    let (none, none_seen) = h1_backend(OK).await;
    let tag = HeaderChanges {
        set: vec![(
            HeaderName::from_static("x-rule"),
            HeaderValue::from_static("1"),
        )],
        ..HeaderChanges::default()
    };
    let filters = || {
        vec![
            Filter::RequestHeaders(tag.clone()),
            Filter::Rewrite {
                hostname: Some("in.example".into()),
                path: Some(PathModifier::ReplaceFull("/new".into())),
            },
            mirror(&one, 100),
            mirror(&one, 100),
            mirror(&none, 0),
        ]
    };
    for script in [Script::Allow, Script::Streamed, Script::Buffered(1000)] {
        let (p, seen) = start(script, MirrorOptions::default(), filters()).await;
        let r = p.exchange(&chunked("two")).await;
        assert!(r.ends_with("ok"), "{r}");
        stats(&p, |s| s.answered == 2).await;
        let main = seen.requests().remove(0);
        assert!(main.starts_with("POST /new HTTP/1.1\r\n") && main.contains("x-rule: 1"));
        for copy in one_seen.requests.lock().unwrap().drain(..) {
            assert!(copy.starts_with("POST /new HTTP/1.1\r\n"), "{copy}");
            assert!(copy.contains("host: in.example") && copy.contains("x-rule: 1"));
            assert!(copy.contains("content-length: 6") && copy.ends_with("onetwo"));
        }
        let r = p.exchange(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        assert!(r.await.ends_with("ok"));
        stats(&p, |s| s.answered == 4).await;
        one_seen.requests.lock().unwrap().clear();
        for _ in 0..500 {
            if p.budget.used.load(Ordering::SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);
    }
    assert!(none_seen.requests().is_empty());
}

#[tokio::test]
async fn refused_and_long_requests_are_not_mirrored() {
    let (copy, seen) = h1_backend(OK).await;
    let limits = MirrorOptions {
        max_body_bytes: 10,
        ..MirrorOptions::default()
    };
    for script in [Script::HeadDenies, Script::Streamed, Script::Buffered(1000)] {
        let (p, _) = start(script, limits, vec![mirror(&copy, 100)]).await;
        p.exchange(&chunked("attack")).await;
        p.wait_ends(1).await;
        let want = u64::from(script == Script::Streamed);
        stats(&p, |s| s.abandoned == want && s.answered == 0).await;
    }
    for script in [Script::Allow, Script::Streamed, Script::Buffered(1000)] {
        let (p, main) = start(script, limits, vec![mirror(&copy, 100)]).await;
        assert!(
            p.exchange(&chunked("longer than ten"))
                .await
                .ends_with("ok")
        );
        assert_eq!(p.proxy.mirror_stats().skipped_too_large, 1);
        assert_eq!(main.requests().len(), 1);
    }
    assert!(seen.requests().is_empty());
}

#[tokio::test]
async fn a_slow_or_dead_mirror_does_not_delay_requests() {
    let (slow, _socket) = manual_backend().await;
    let dead = Backend::new(BackendProtocol::Http1, None, vec![dead_address().await]);
    let limits = MirrorOptions {
        max_concurrent: 2,
        timeout: Duration::from_millis(600),
        ..MirrorOptions::default()
    };
    let (p, seen) = start(Script::Allow, limits, vec![mirror(&slow, 100)]).await;
    let from = Instant::now();
    for _ in 0..4 {
        assert!(p.exchange(&chunked("two")).await.ends_with("ok"));
    }
    assert!(from.elapsed() < Duration::from_millis(500));
    assert_eq!(seen.requests().len(), 4);
    assert_eq!(p.proxy.mirror_stats().skipped_busy, 2);
    stats(&p, |s| s.failed == 2).await;

    let (p, _) = start(Script::Allow, limits, vec![mirror(&dead, 100)]).await;
    assert!(p.exchange(&chunked("two")).await.ends_with("ok"));
    stats(&p, |s| s.failed == 1).await;

    // A client that leaves before its body is complete has nothing mirrored.
    let mut c = p.connect().await;
    let part = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc";
    c.write_all(part).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(c);
    stats(&p, |s| s.abandoned == 1).await;
}
