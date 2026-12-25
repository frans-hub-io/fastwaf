#![allow(missing_docs)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, ListenerMode, RouteKindIr};
use tokio::net::TcpStream;

const DRAIN_WAIT: Duration = Duration::from_secs(4);

async fn open_many(port: u16, n: usize) -> Vec<TcpStream> {
    let mut v = Vec::new();
    for _ in 0..n {
        let mut s = connect(port).await;
        assert!(echo_roundtrip(&mut s, b"hello").await);
        v.push(s);
    }
    v
}

async fn all_echo(conns: &mut [TcpStream]) -> bool {
    for s in conns.iter_mut() {
        if !echo_roundtrip(s, b"still").await {
            return false;
        }
    }
    true
}

async fn all_closed(conns: &mut [TcpStream]) -> bool {
    for s in conns.iter_mut() {
        if closed_within(s, DRAIN_WAIT).await.is_none() {
            return false;
        }
    }
    true
}

fn two_listeners(be: std::net::SocketAddr, p1: u16, p2: u16) -> World {
    let mut w = World::new();
    let e = w.endpoints("echo", be);
    w.listener(1, "one", p1, L4Protocol::Tcp);
    w.listener(2, "two", p2, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    w
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_listener_and_not_ready_before_the_first_snapshot() {
    let (proxy, _) = start_proxy();
    assert!(!proxy.ctx.ready());
    assert!(proxy.manager.bound().await.is_empty());
    assert!(proxy.manager.sync().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_listener_added_leaves_open_connections() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = two_listeners(be.addr, p1, p2);
    w.remove_listener(2);
    w.remove_route(2);
    w.apply(&proxy).await;
    let mut conns = open_many(p1, 3).await;
    let before = proxy.ctx.metrics.closed_total("one");
    let mut w2 = two_listeners(be.addr, p1, p2);
    w2.sequence = w.sequence;
    w2.apply(&proxy).await;
    assert!(all_echo(&mut conns).await);
    let mut s = connect(p2).await;
    assert!(echo_roundtrip(&mut s, b"new port").await);
    assert_eq!(
        proxy.ctx.metrics.closed_total("one") - before,
        0,
        "closed_total delta"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_listener_removed_drains_only_its_connections() {
    let (proxy, log) = start_proxy();
    let be = backend(None).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = two_listeners(be.addr, p1, p2);
    w.apply(&proxy).await;
    let mut keep = open_many(p1, 3).await;
    let mut gone = open_many(p2, 4).await;
    w.remove_listener(2);
    w.remove_route(2);
    let t = Instant::now();
    w.apply(&proxy).await;
    assert!(
        TcpStream::connect((LOCAL, p2)).await.is_err(),
        "old port unbound"
    );
    assert!(all_closed(&mut gone).await);
    eprintln!(
        "NUMBERS listener_removed: 4 connections drained in {} ms (window 1000 ms)",
        t.elapsed().as_millis()
    );
    assert!(all_echo(&mut keep).await);
    let m = &proxy.ctx.metrics;
    eventually("drain labels", Duration::from_secs(3), || {
        m.closed_value("two", "drain") == 4
    })
    .await;
    assert_eq!(m.closed_total("one"), 0);
    eventually("drain_close", Duration::from_secs(5), || {
        audit_count(&log, "drain_close") == 4
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_port_or_protocol_change_rebinds_and_drains() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (p1, p2, p3) = (free_port(), free_port(), free_port());
    let mut w = two_listeners(be.addr, p1, p3);
    w.apply(&proxy).await;
    let mut old = open_many(p1, 2).await;
    let mut other = open_many(p3, 2).await;
    w.listener_mut(1).port = p2;
    w.apply(&proxy).await;
    assert!(TcpStream::connect((LOCAL, p1)).await.is_err());
    let mut s = connect(p2).await;
    assert!(echo_roundtrip(&mut s, b"moved").await);
    assert!(all_closed(&mut old).await);
    assert!(all_echo(&mut other).await);

    let mut on_p2 = open_many(p2, 2).await;
    let cert = w.cert("a");
    w.listener_mut(1).protocol = L4Protocol::Tls;
    w.terminate(1, vec![cert]);
    w.routes[0].kind = RouteKindIr::Tls;
    w.apply(&proxy).await;
    assert!(
        all_closed(&mut on_p2).await,
        "TCP connections of the changed listener drain"
    );
    let mut t = tls_connect(p2, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut t, b"now TLS").await);
    assert!(all_echo(&mut other).await);
    assert_eq!(proxy.ctx.metrics.closed_total("two"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_backends_and_weights_change_only_new_connections() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AA")).await;
    let b = backend(Some(b"BB")).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let eb = w.endpoints("b", b.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(ea, 1)], &[]);
    w.apply(&proxy).await;
    let mut on_a = connect(port).await;
    assert_eq!(read_tag(&mut on_a, 2).await.unwrap(), b"AA");
    w.route(1, RouteKindIr::Tcp, &[1], &[(ea, 0), (eb, 1)], &[]);
    w.apply(&proxy).await;
    for _ in 0..5 {
        let mut s = connect(port).await;
        assert_eq!(
            read_tag(&mut s, 2).await.unwrap(),
            b"BB",
            "weight 0 gets no new connection"
        );
    }
    assert!(echo_roundtrip(&mut on_a, b"kept its upstream").await);
    assert_eq!(a.accepted.load(Ordering::SeqCst), 1);
    w.route(1, RouteKindIr::Tcp, &[1], &[(eb, 1)], &[]);
    w.apply(&proxy).await;
    assert!(
        closed_within(&mut on_a, DRAIN_WAIT).await.is_some(),
        "its backend left the route: staged drain"
    );
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("l", "drain") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_route_removed_drains_and_refuses() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = two_listeners(be.addr, p1, p2);
    w.apply(&proxy).await;
    let mut gone = open_many(p1, 3).await;
    let mut keep = open_many(p2, 2).await;
    w.remove_route(1);
    w.apply(&proxy).await;
    assert!(all_closed(&mut gone).await);
    let mut s = connect(p1).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    assert!(all_echo(&mut keep).await);
    let m = &proxy.ctx.metrics;
    eventually("labels", Duration::from_secs(2), || {
        m.closed_value("one", "drain") == 3 && m.closed_value("one", "no_route") == 1
    })
    .await;
    assert_eq!(m.closed_total("two"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_settings_change_never_evicts() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut conns = open_many(port, 4).await;
    w.settings.budget.pod_bytes = Some(64 * 1024);
    w.settings.drain.window_ms = 5000;
    w.apply(&proxy).await;
    assert!(proxy.ctx.budget.used() > 64 * 1024);
    assert!(all_echo(&mut conns).await);
    let mut s = connect(port).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    eventually("l", Duration::from_secs(5), || {
        proxy.ctx.metrics.connections_value("l", "admission") == 1
    })
    .await;
    assert_eq!(proxy.ctx.metrics.closed_total("l"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_certificate_change_keeps_open_sessions() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let c1 = w.cert("a");
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![c1]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut old = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(leaf_der(&old), pem_leaf_der("a"));
    let c2 = w.cert("a2");
    w.terminate(1, vec![c2]);
    w.apply(&proxy).await;
    assert!(echo_roundtrip(&mut old, b"negotiated before").await);
    let new = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(leaf_der(&new), pem_leaf_der("a2"));
    assert_eq!(proxy.ctx.keys.len(), 2, "current and previous manifest");
    let mut only_new = World::new();
    only_new.sequence = w.sequence;
    let e = only_new.endpoints("echo", be.addr);
    let c2 = only_new.cert("a2");
    only_new.listener(1, "tls", port, L4Protocol::Tls);
    only_new.terminate(1, vec![c2]);
    only_new.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    only_new.apply(&proxy).await;
    only_new.apply(&proxy).await;
    assert_eq!(
        proxy.ctx.keys.len(),
        1,
        "certificates of older manifests are dropped"
    );
    assert!(echo_roundtrip(&mut old, b"still open").await);
    assert_eq!(proxy.ctx.metrics.closed_total("tls"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_snapshot_keeps_the_last_good_one() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let generation = proxy.ctx.store.generation();
    let mut bad = w.clone();
    bad.route(2, RouteKindIr::Tcp, &[9], &[(e, 1)], &[]);
    let (m, o) = bad.seal();
    assert!(proxy.apply(&m, &o).await.is_err());
    let mut bad_tls = w.clone();
    bad_tls.listener(3, "tls", free_port(), L4Protocol::Tls);
    let missing = fastwaf_core::Digest::sha256(b"not delivered");
    bad_tls.terminate(3, vec![missing]);
    let (m, mut o) = bad_tls.seal();
    o.remove(&missing);
    assert!(proxy.apply(&m, &o).await.is_err());
    assert_eq!(proxy.ctx.store.generation(), generation);
    let mut s = connect(port).await;
    assert!(echo_roundtrip(&mut s, b"last good").await);
    assert!(proxy.ctx.ready());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_failure_is_reported_and_others_serve() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let free = free_port();
    let mut w = two_listeners(be.addr, free, busy);
    let failures = w.apply(&proxy).await;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].name, "two");
    assert_eq!(failures[0].to_apply_error().code, "bind");
    assert!(
        !proxy.ctx.ready(),
        "a listener of the snapshot is not bound"
    );
    let mut s = connect(free).await;
    assert!(echo_roundtrip(&mut s, b"the other listener serves").await);
    drop(taken);
    assert!(w.apply(&proxy).await.is_empty(), "retried on the next sync");
    assert!(proxy.ctx.ready());
    let mut s = connect(busy).await;
    assert!(echo_roundtrip(&mut s, b"bound now").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_bind_is_retried_on_a_timer() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let mut w = two_listeners(be.addr, free_port(), busy);
    let warnings = proxy.manager.warnings();
    let failures = w.apply(&proxy).await;
    assert_eq!(failures.len(), 1);
    assert_eq!(
        warnings.borrow()[0].object,
        failures[0].to_apply_error().object
    );
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(!proxy.ctx.ready(), "the first retry failed too");
    drop(taken);
    let started = Instant::now();
    eventually(
        "bound by a retry, no new snapshot",
        Duration::from_secs(5),
        || proxy.ctx.ready(),
    )
    .await;
    eprintln!(
        "NUMBERS bind retry: port freed 1.3 s after the failed bind, bound {} ms later (retries at 1 s, then 3 s after the failure)",
        started.elapsed().as_millis()
    );
    assert!(warnings.borrow().is_empty());
    let mut s = connect(busy).await;
    assert!(echo_roundtrip(&mut s, b"bound by the retry").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_snapshot_without_the_failed_listener_stops_the_retry() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let free = free_port();
    let mut w = two_listeners(be.addr, free, busy);
    assert_eq!(w.apply(&proxy).await.len(), 1);
    w.remove_route(2);
    w.remove_listener(2);
    assert!(w.apply(&proxy).await.is_empty());
    assert!(proxy.manager.warnings().borrow().is_empty());
    drop(taken);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(proxy.manager.bound().await.len(), 1);
    assert!(std::net::TcpListener::bind((LOCAL, busy)).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn override_mode_audits_every_connection() {
    let (proxy, log) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let l = w.listener(1, "obs", port, L4Protocol::Tcp);
    l.mode = ListenerMode::Observe;
    l.override_until = Some(4_000_000_000);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let _c = open_many(port, 3).await;
    eventually("override_connection", Duration::from_secs(5), || {
        audit_count(&log, "override_connection") == 3
    })
    .await;
    let text = proxy.ctx.metrics.render();
    assert!(text.contains("fastwaf_gw_override_active{listener=\"obs\",mode=\"OBSERVE\"} 1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn shutdown_spreads_closes_over_the_window() {
    let (proxy, log) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.drain.accept_grace_ms = 300;
    w.settings.drain.window_ms = 3000;
    w.settings.drain.flush_ms = 200;
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let n = 30;
    let conns = open_many(port, n).await;
    assert!(proxy.ctx.ready());
    let start = Instant::now();
    let p = proxy.clone();
    let shutdown = tokio::spawn(async move { p.shutdown().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!proxy.ctx.ready(), "readiness goes off first");
    let mut late = connect(port).await;
    assert!(echo_roundtrip(&mut late, b"accepted during the grace period").await);
    let mut waiters = Vec::new();
    for mut s in conns.into_iter().chain(std::iter::once(late)) {
        waiters.push(tokio::spawn(async move {
            closed_within(&mut s, Duration::from_secs(10))
                .await
                .map(|_| start.elapsed())
        }));
    }
    let mut times = Vec::new();
    for wt in waiters {
        times.push(wt.await.unwrap().expect("every session is closed"));
    }
    shutdown.await.unwrap();
    let total = start.elapsed();
    assert!(
        TcpStream::connect((LOCAL, port)).await.is_err(),
        "listener closed after the grace period"
    );
    let grace = Duration::from_millis(300);
    let mut slots = std::collections::BTreeMap::new();
    for t in &times {
        assert!(*t >= grace, "no close before the grace period ends ({t:?})");
        *slots
            .entry((t.as_millis() - grace.as_millis()) / 1000)
            .or_insert(0_usize) += 1;
    }
    let total_n = n + 1;
    let per_slot = total_n.div_ceil(3);
    eprintln!(
        "NUMBERS drain: {total_n} sessions, window 3 s, per-slot cap {per_slot}, closes per 1 s slot {slots:?}, first close {:?}, last close {:?}, shutdown took {:?}",
        times.iter().min().unwrap(),
        times.iter().max().unwrap(),
        total
    );
    assert!(slots.values().all(|c| *c <= per_slot + 1), "{slots:?}");
    assert!(slots.len() >= 3, "spread over the window: {slots:?}");
    assert_eq!(audit_count(&log, "drain_close"), total_n);
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("l", "drain") == total_n as u64
    })
    .await;
    let _ = Arc::clone(&proxy.ctx);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresolved_backends_reject_their_share_of_connections() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let ok = w.endpoints("echo", be.addr);
    let bad = w.unresolved("missing", 8080);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(ok, 1), (bad, 3)], &[]);
    w.apply(&proxy).await;
    let n = 200;
    let mut served = 0;
    for _ in 0..n {
        let mut s = connect(port).await;
        if echo_roundtrip(&mut s, b"x").await {
            served += 1;
        }
    }
    let m = &proxy.ctx.metrics;
    eventually("all closes counted", Duration::from_secs(3), || {
        m.closed_value("l", "backend_invalid") + served == n
    })
    .await;
    let rejected = m.closed_value("l", "backend_invalid");
    eprintln!(
        "NUMBERS unresolved backend with weight 3 of 4: {rejected} of {n} connections rejected"
    );
    assert!((120..=180).contains(&rejected), "{rejected} of {n}");
    assert_eq!(be.accepted.load(Ordering::SeqCst) as u64, n - rejected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_that_stops_resolving_drains_its_connections() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let ok = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(ok, 1)], &[]);
    w.apply(&proxy).await;
    let mut open = open_many(port, 2).await;
    let gone = w.unresolved("echo", be.addr.port());
    w.route(1, RouteKindIr::Tcp, &[1], &[(gone, 1)], &[]);
    w.apply(&proxy).await;
    assert!(all_closed(&mut open).await);
    let mut s = connect(port).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    eventually("labels", Duration::from_secs(2), || {
        m.closed_value("l", "drain") == 2 && m.closed_value("l", "backend_invalid") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn row_client_ca_change_closes_raw_tls_connections_whose_chain_no_longer_verifies() {
    let (proxy, log) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let cert = w.cert("a");
    let both = w.client_ca_bundle("both", &["client-ca", "client-ca2"]);
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(both);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let open = |name: &'static str| async move {
        tls_connect(port, "a.example.com", client_config(Some(name)))
            .await
            .unwrap()
    };
    let mut one = open("client").await;
    let mut two = open("client2").await;
    assert!(echo_roundtrip(&mut one, b"device1").await);
    assert!(echo_roundtrip(&mut two, b"device2").await);

    w.listener_mut(1).tls.as_mut().unwrap().client_sans =
        vec!["device1.example.com".into(), "device2.example.com".into()];
    w.apply(&proxy).await;
    assert!(echo_roundtrip(&mut one, b"sans still match").await);
    assert!(echo_roundtrip(&mut two, b"sans still match").await);
    assert_eq!(audit_count(&log, "client_cert_recheck"), 0);

    let ca1 = w.client_ca("client-ca");
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca1);
        tls.client_sans = Vec::new();
    }
    w.apply(&proxy).await;
    assert!(
        closed_within(&mut two, Duration::from_secs(2))
            .await
            .is_some(),
        "device2's chain no longer verifies: closed at apply, before it sends anything"
    );
    assert!(echo_roundtrip(&mut one, b"device1 still verifies").await);
    let m = &proxy.ctx.metrics;
    eventually("close counted", Duration::from_secs(2), || {
        m.closed_value("tls", "client_cert") == 1
    })
    .await;
    eventually("client_cert_recheck", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_recheck") == 1
    })
    .await;
    {
        let events = log.lock().unwrap();
        let ev = events
            .iter()
            .find(|e| e.kind == "client_cert_recheck")
            .unwrap();
        assert_eq!(ev.listener, "tls");
        assert_eq!(ev.reason.as_deref(), Some("client_cert"));
        assert_eq!(ev.route, Some(1));
    }
    let mut refused = open("client2").await;
    assert!(
        !echo_roundtrip(&mut refused, b"new handshake").await,
        "a new handshake with device2's chain is refused by the new verifier"
    );

    w.listener_mut(1).tls.as_mut().unwrap().client_auth = ClientAuth::Optional;
    w.apply(&proxy).await;
    let mut anonymous = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut anonymous, b"no certificate").await);
    w.listener_mut(1).tls.as_mut().unwrap().client_auth = ClientAuth::Required;
    w.apply(&proxy).await;
    assert!(
        closed_within(&mut anonymous, Duration::from_secs(2))
            .await
            .is_some(),
        "no certificate under Required: closed at apply"
    );
    assert!(echo_roundtrip(&mut one, b"device1 still open").await);
    eventually("second close counted", Duration::from_secs(2), || {
        m.closed_value("tls", "client_cert") == 2
    })
    .await;
    eventually("client_cert_recheck", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_recheck") == 2
    })
    .await;
    assert_eq!(m.closed_value("tls", "evicted"), 0);
}
