#![allow(missing_docs)]

//! Which connection or UDP session makes room when a limit is reached: handshake slots,
//! `maxConnections` and `udp.maxSessions`.

mod common;

use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::metrics::l2;
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const SETTLE: Duration = Duration::from_millis(50);

async fn terminate_world(proxy: &fastwaf_gw_proxy::Proxy, port: u16, per_source: u32, max: u32) {
    let be = backend(None).await;
    let mut w = World::new();
    w.settings.tls.first_byte_ms = 5_000;
    w.settings.tls.max_handshakes = max;
    w.settings.tls.max_handshakes_per_source = per_source;
    let e = w.endpoints("echo", be.addr);
    let c = w.cert("a");
    w.listener(1, "hs", port, L4Protocol::Tls);
    w.terminate(1, vec![c]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
}

async fn tls_echo(tcp: TcpStream) -> bool {
    let name = ServerName::try_from("a.example.com").unwrap();
    let connect = tokio_rustls::TlsConnector::from(client_config(None)).connect(name, tcp);
    match tokio::time::timeout(Duration::from_secs(3), connect).await {
        Ok(Ok(mut s)) => echo_roundtrip(&mut s, b"hello").await,
        _ => false,
    }
}

fn limited(proxy: &fastwaf_gw_proxy::Proxy) -> u64 {
    proxy
        .ctx
        .metrics
        .handshakes
        .get_or_create(&l2("listener", "hs", "result", "limited"))
        .get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_over_its_handshake_cap_does_not_close_another_sources_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    terminate_world(&proxy, port, 1, 8).await;
    let mut started = connect_from(2, port).await;
    started.write_all(&[0x16]).await.unwrap();
    tokio::time::sleep(SETTLE).await;
    let other = connect_from(3, port).await;
    tokio::time::sleep(SETTLE).await;
    for _ in 0..5 {
        let mut over = connect_from(2, port).await;
        assert!(
            closed_within(&mut over, Duration::from_secs(2))
                .await
                .is_some(),
            "over the source's own cap"
        );
    }
    assert_eq!(limited(&proxy), 5);
    assert_eq!(proxy.ctx.metrics.closed_value("hs", "evicted"), 0);
    assert!(
        tls_echo(other).await,
        "the other source completes its handshake"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_over_its_handshake_cap_replaces_its_own_silent_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    terminate_world(&proxy, port, 1, 8).await;
    let other = connect_from(3, port).await;
    tokio::time::sleep(SETTLE).await;
    let mut silent = connect_from(2, port).await;
    tokio::time::sleep(SETTLE).await;
    assert!(tls_echo(connect_from(2, port).await).await);
    assert!(
        closed_within(&mut silent, Duration::from_secs(2))
            .await
            .is_some(),
        "the source's own silent connection made room"
    );
    assert_eq!(proxy.ctx.metrics.closed_value("hs", "evicted"), 1);
    assert!(tls_echo(other).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_out_of_handshake_slots_closes_the_oldest_silent_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    terminate_world(&proxy, port, 2, 2).await;
    let mut first = connect_from(2, port).await;
    tokio::time::sleep(SETTLE).await;
    let second = connect_from(3, port).await;
    tokio::time::sleep(SETTLE).await;
    assert!(tls_echo(connect_from(4, port).await).await);
    assert!(
        closed_within(&mut first, Duration::from_secs(2))
            .await
            .is_some()
    );
    assert!(tls_echo(second).await);
    assert_eq!(proxy.ctx.metrics.closed_value("hs", "evicted"), 1);
}

/// Idle for this long makes a connection a candidate: half of `idleTimeoutMs` below.
const IDLE: Duration = Duration::from_millis(2_000);

/// A TCP listener with `max` connections whose idle connections may be closed after [`IDLE`].
async fn tcp_world(proxy: &fastwaf_gw_proxy::Proxy, port: u16, max: u32, banner: bool) {
    let be = backend(banner.then_some(&b"220 ready"[..])).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let l = w.listener(1, "full", port, L4Protocol::Tcp);
    l.limits.max_connections = max;
    l.limits.max_connections_per_source = max;
    l.limits.idle_timeout_ms = 2 * u32::try_from(IDLE.as_millis()).unwrap();
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
}

async fn talking(last: u8, port: u16) -> TcpStream {
    let mut s = connect_from(last, port).await;
    assert!(echo_roundtrip(&mut s, b"hello").await);
    s
}

async fn is_open(s: &mut TcpStream) -> bool {
    echo_roundtrip(s, b"still here").await
}

async fn is_closed(s: &mut TcpStream) -> bool {
    closed_within(s, Duration::from_secs(2)).await.is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_listener_closes_the_longest_idle_connection_of_the_largest_source() {
    let (proxy, log) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 4, false).await;
    let mut single = talking(2, port).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(talking(3, port).await);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(is_open(&mut held[0]).await);
    tokio::time::sleep(IDLE - Duration::from_millis(500)).await;
    let mut newcomer = talking(4, port).await;
    assert!(
        is_closed(&mut held[1]).await,
        "the largest source's longest idle connection"
    );
    assert!(
        is_open(&mut single).await,
        "idle for longer, but its source holds one connection"
    );
    assert!(is_open(&mut held[0]).await);
    assert!(is_open(&mut held[2]).await);
    assert!(is_open(&mut newcomer).await);
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("full", "evicted_idle"), 1);
    assert_eq!(m.closed_value("full", "evicted"), 0);
    assert_eq!(m.connections_value("full", "listener_full"), 0);
    let events = log.lock().unwrap().clone();
    assert!(events.iter().any(|e| e.kind == "l4_evicted"
        && e.listener == "full"
        && e.source == Some("127.0.0.3".parse().unwrap())
        && e.reason.as_deref() == Some("evicted_idle")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_that_speaks_first_does_not_keep_an_idle_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 2, true).await;
    let mut held = Vec::new();
    for last in [2, 3] {
        let mut s = connect_from(last, port).await;
        assert!(read_tag(&mut s, 9).await.is_some());
        held.push(s);
        tokio::time::sleep(SETTLE).await;
    }
    let mut early = connect_from(4, port).await;
    assert!(
        is_closed(&mut early).await,
        "nothing has been idle for long"
    );
    tokio::time::sleep(IDLE).await;
    let mut late = connect_from(4, port).await;
    assert!(read_tag(&mut late, 9).await.is_some());
    assert!(is_closed(&mut held[0]).await);
    assert!(is_open(&mut held[1]).await);
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 1);
    assert_eq!(m.closed_value("full", "evicted_idle"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_connections_are_not_closed_for_a_new_one() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 3, false).await;
    let mut active = [
        talking(2, port).await,
        talking(2, port).await,
        talking(3, port).await,
    ];
    let until = tokio::time::Instant::now() + IDLE + Duration::from_millis(500);
    while tokio::time::Instant::now() < until {
        for s in &mut active {
            assert!(is_open(s).await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    for last in [2, 4, 5] {
        let mut newcomer = connect_from(last, port).await;
        assert!(is_closed(&mut newcomer).await);
    }
    for s in &mut active {
        assert!(is_open(s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 3);
    assert_eq!(m.closed_value("full", "evicted_idle"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_does_not_displace_sources_that_hold_fewer_connections() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 4, false).await;
    let mut small = [talking(2, port).await, talking(3, port).await];
    let mut large = [talking(4, port).await, talking(4, port).await];
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    for s in &mut large {
        assert!(is_open(s).await);
    }
    for _ in 0..5 {
        let mut more = connect_from(4, port).await;
        assert!(is_closed(&mut more).await, "its own connections are active");
    }
    let mut silent = connect_from(5, port).await;
    tokio::time::sleep(SETTLE).await;
    assert!(is_closed(&mut small[0]).await, "a source with none gets in");
    let mut more = connect_from(4, port).await;
    assert!(is_closed(&mut more).await);
    assert!(
        is_open(&mut silent).await,
        "a connection that has sent nothing yet is protected too"
    );
    for s in &mut large {
        assert!(is_open(s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 6);
    assert_eq!(m.closed_value("full", "evicted_idle"), 1);
    assert_eq!(m.closed_value("full", "evicted"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_replaces_its_own_idle_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 3, false).await;
    let mut other = talking(2, port).await;
    let mut own = [talking(3, port).await, talking(3, port).await];
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    let mut more = talking(3, port).await;
    assert!(is_closed(&mut own[0]).await);
    assert!(is_open(&mut own[1]).await);
    assert!(is_open(&mut other).await);
    assert!(is_open(&mut more).await);
    assert_eq!(proxy.ctx.metrics.closed_value("full", "evicted_idle"), 1);
}
