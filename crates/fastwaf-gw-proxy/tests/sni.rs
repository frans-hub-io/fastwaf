#![allow(missing_docs)]

//! Several TLS listeners on one port, chosen by SNI (contract amendment A2).

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminate_listeners_share_a_port_by_hostname() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let b = backend(Some(b"BBBB")).await;
    let c = backend(Some(b"CCCC")).await;
    let port = free_port();
    let mut w = World::new();
    let (ea, eb, ec) = (
        w.endpoints("a", a.addr),
        w.endpoints("b", b.addr),
        w.endpoints("c", c.addr),
    );
    let (ca, cb, cw) = (w.cert("a"), w.cert("b"), w.cert("wild"));
    w.listener(1, "a", port, L4Protocol::Tls).hostname = Some("a.example.com".into());
    w.terminate(1, vec![ca]);
    w.listener(2, "b", port, L4Protocol::Tls).hostname = Some("b.example.com".into());
    w.terminate(2, vec![cb]);
    w.listener(3, "wild", port, L4Protocol::Tls).hostname = Some("*.example.com".into());
    w.terminate(3, vec![cw]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &["a.example.com"]);
    w.route(2, RouteKindIr::Tls, &[2], &[(eb, 1)], &["b.example.com"]);
    w.route(3, RouteKindIr::Tls, &[3], &[(ec, 1)], &[]);
    assert!(w.apply(&proxy).await.is_empty());
    assert_eq!(proxy.manager.bound().await.len(), 1, "one socket");
    assert!(proxy.ctx.ready());
    let cfg = client_config(None);
    for (sni, leaf, tag) in [
        ("a.example.com", "a", b"AAAA"),
        ("b.example.com", "b", b"BBBB"),
        ("c.example.com", "wild", b"CCCC"),
    ] {
        let mut s = tls_connect(port, sni, Arc::clone(&cfg)).await.unwrap();
        assert_eq!(
            leaf_der(&s),
            pem_leaf_der(leaf),
            "{sni}: listener certificate"
        );
        assert_eq!(read_tag(&mut s, 4).await.unwrap(), tag, "{sni}: route");
        assert!(echo_roundtrip(&mut s, b"shared port").await);
    }
    assert!(
        tls_connect(port, "a.example.org", Arc::clone(&cfg))
            .await
            .is_err(),
        "no listener for the name"
    );
    let m = &proxy.ctx.metrics;
    eventually("sni close on the port", Duration::from_secs(2), || {
        m.closed_value("a", "sni") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminate_and_passthrough_share_a_port() {
    let (proxy, log) = start_proxy();
    let term = backend(Some(b"TERM")).await;
    let pass = tls_backend("b", b"PASS").await;
    let port = free_port();
    let mut w = World::new();
    let et = w.endpoints("term", term.addr);
    let ep = w.endpoints("pass", pass);
    let ca = w.cert("a");
    w.listener(1, "term", port, L4Protocol::Tls).hostname = Some("a.example.com".into());
    w.terminate(1, vec![ca]);
    w.listener(2, "pass", port, L4Protocol::Tls).hostname = Some("b.example.com".into());
    w.passthrough(2);
    w.route(1, RouteKindIr::Tls, &[1], &[(et, 1)], &[]);
    w.route(2, RouteKindIr::Tls, &[2], &[(ep, 1)], &[]);
    w.apply(&proxy).await;
    let cfg = client_config(None);
    let mut t = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(leaf_der(&t), pem_leaf_der("a"), "terminated by the proxy");
    assert_eq!(read_tag(&mut t, 4).await.unwrap(), b"TERM");
    let mut p = tls_connect(port, "b.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(
        leaf_der(&p),
        pem_leaf_der("b"),
        "the backend's own certificate"
    );
    assert_eq!(read_tag(&mut p, 4).await.unwrap(), b"PASS");
    assert!(echo_roundtrip(&mut p, b"end to end").await);

    let l = w.listener_mut(2);
    l.mode = fastwaf_gw_model::ir::ListenerMode::Observe;
    l.override_until = Some(4_000_000_000);
    w.apply(&proxy).await;
    let _p2 = tls_connect(port, "b.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    let _t2 = tls_connect(port, "a.example.com", cfg).await.unwrap();
    eventually(
        "override audit of the selected listener",
        Duration::from_secs(2),
        || {
            let log = log.lock().unwrap();
            let o: Vec<_> = log
                .iter()
                .filter(|e| e.kind == "override_connection")
                .collect();
            o.len() == 1 && o[0].listener == "pass"
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_hostname_takes_the_other_names() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let any = backend(Some(b"ANYY")).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let ex = w.endpoints("any", any.addr);
    let (ca, cw) = (w.cert("a"), w.cert("wild"));
    w.listener(1, "a", port, L4Protocol::Tls).hostname = Some("a.example.com".into());
    w.terminate(1, vec![ca]);
    w.listener(2, "any", port, L4Protocol::Tls);
    w.terminate(2, vec![cw]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &[]);
    w.route(2, RouteKindIr::Tls, &[2], &[(ex, 1)], &[]);
    w.apply(&proxy).await;
    let cfg = client_config(None);
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"AAAA");
    let mut s = tls_connect(port, "zz.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"ANYY");
    assert_eq!(proxy.ctx.metrics.closed_total("a"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_one_listener_of_a_shared_port_drains_only_its_connections() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let b = backend(Some(b"BBBB")).await;
    let port = free_port();
    let mut w = World::new();
    let (ea, eb) = (w.endpoints("a", a.addr), w.endpoints("b", b.addr));
    let (ca, cb) = (w.cert("a"), w.cert("b"));
    w.listener(1, "a", port, L4Protocol::Tls).hostname = Some("a.example.com".into());
    w.terminate(1, vec![ca]);
    w.listener(2, "b", port, L4Protocol::Tls).hostname = Some("b.example.com".into());
    w.terminate(2, vec![cb]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &[]);
    w.route(2, RouteKindIr::Tls, &[2], &[(eb, 1)], &[]);
    w.apply(&proxy).await;
    let cfg = client_config(None);
    let mut on_a = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut on_a, 4).await.unwrap(), b"AAAA");
    let mut on_b = tls_connect(port, "b.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut on_b, 4).await.unwrap(), b"BBBB");
    w.remove_listener(2);
    w.remove_route(2);
    w.apply(&proxy).await;
    assert!(
        closed_within(&mut on_b, Duration::from_secs(4))
            .await
            .is_some(),
        "listener b is gone: staged drain"
    );
    assert!(echo_roundtrip(&mut on_a, b"still served").await);
    assert_eq!(
        proxy.manager.bound().await.len(),
        1,
        "the socket stays bound"
    );
    let m = &proxy.ctx.metrics;
    eventually("drain label", Duration::from_secs(2), || {
        m.closed_value("b", "drain") == 1
    })
    .await;
    assert_eq!(m.closed_total("a"), 0);
    let mut again = tls_connect(port, "a.example.com", cfg).await.unwrap();
    assert_eq!(read_tag(&mut again, 4).await.unwrap(), b"AAAA");
}

/// `app` for app.example.com (listener 1) beside `wide` for *.example.com (listener 2), both
/// Terminate with a route.
fn app_and_wide(app: &Backend, wide: &Backend, port: u16) -> World {
    let mut w = World::new();
    let (ea, ew) = (w.endpoints("app", app.addr), w.endpoints("wide", wide.addr));
    let cert = w.cert("wild");
    w.listener(1, "app", port, L4Protocol::Tls).hostname = Some("app.example.com".into());
    w.terminate(1, vec![cert]);
    w.listener(2, "wide", port, L4Protocol::Tls).hostname = Some("*.example.com".into());
    w.terminate(2, vec![cert]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &[]);
    w.route(2, RouteKindIr::Tls, &[2], &[(ew, 1)], &[]);
    w
}

/// Listener 1 keeps only its name on the port: Passthrough, no certificate, no route.
fn unserved(w: &mut World) {
    w.passthrough(1);
    w.remove_route(1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_a_route_keeps_its_name_from_a_wider_one() {
    let (proxy, _) = start_proxy();
    let app = backend(Some(b"APPP")).await;
    let wide = backend(Some(b"WIDE")).await;
    let port = free_port();
    let mut w = app_and_wide(&app, &wide, port);
    unserved(&mut w);
    assert!(w.apply(&proxy).await.is_empty());
    let cfg = client_config(None);
    for _ in 0..3 {
        assert!(
            tls_connect(port, "app.example.com", Arc::clone(&cfg))
                .await
                .is_err()
        );
    }
    let m = &proxy.ctx.metrics;
    eventually("closed for the name", Duration::from_secs(2), || {
        m.closed_value("app", "sni") == 3
    })
    .await;
    assert_eq!(app.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(wide.accepted.load(Ordering::SeqCst), 0);
    let mut other = tls_connect(port, "other.example.com", cfg).await.unwrap();
    assert_eq!(read_tag(&mut other, 4).await.unwrap(), b"WIDE");
    assert!(echo_roundtrip(&mut other, b"served").await);
    assert_eq!(wide.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_that_is_no_longer_served_drains_its_connections() {
    let (proxy, log) = start_proxy();
    let app = backend(Some(b"APPP")).await;
    let wide = backend(Some(b"WIDE")).await;
    let port = free_port();
    let mut w = app_and_wide(&app, &wide, port);
    assert!(w.apply(&proxy).await.is_empty());
    let cfg = client_config(None);
    let mut open = tls_connect(port, "app.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut open, 4).await.unwrap(), b"APPP");
    let mut other = tls_connect(port, "other.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut other, 4).await.unwrap(), b"WIDE");
    unserved(&mut w);
    assert!(w.apply(&proxy).await.is_empty());
    assert!(
        closed_within(&mut open, Duration::from_secs(4))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    eventually("drain label", Duration::from_secs(2), || {
        m.closed_value("app", "drain") == 1
    })
    .await;
    eventually("drain_close", Duration::from_secs(5), || {
        audit_count(&log, "drain_close") == 1
    })
    .await;
    assert!(
        tls_connect(port, "app.example.com", cfg).await.is_err(),
        "a new connection"
    );
    assert!(echo_roundtrip(&mut other, b"still served").await);
    assert_eq!(app.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(wide.accepted.load(Ordering::SeqCst), 1);
}
