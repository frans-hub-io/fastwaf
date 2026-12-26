#![allow(missing_docs)]

//! Which connection or UDP session makes room when a limit is reached: handshake slots,
//! `maxConnections`, `udp.maxSessions` and the memory budget.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::metrics::l2;
use fastwaf_gw_proxy::tls::TLS_CONN_RESERVE;
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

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
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("hs", "evicted") == 1
    })
    .await;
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
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("hs", "evicted") == 1
    })
    .await;
}

/// Idle for this long makes a connection a candidate: half of `idleTimeoutMs` below.
const IDLE: Duration = Duration::from_millis(2_000);

/// A TCP listener with `max` connections whose idle connections may be closed after [`IDLE`].
async fn tcp_world(proxy: &fastwaf_gw_proxy::Proxy, port: u16, max: u32, banner: bool) -> World {
    let be = backend(banner.then_some(&b"220 ready"[..])).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let l = w.listener(1, "full", port, L4Protocol::Tcp);
    l.limits.max_connections = max;
    l.limits.max_connections_per_source = max;
    l.limits.idle_timeout_ms = 2 * u32::try_from(IDLE.as_millis()).unwrap();
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
    w
}

/// Waits until `full` has closed `n` idle connections: a newcomer can be served before the
/// connection that made room has ended.
async fn evicted_idle(proxy: &fastwaf_gw_proxy::Proxy, n: u64) {
    let m = &proxy.ctx.metrics;
    eventually("idle connections closed", Duration::from_secs(2), || {
        m.closed_value("full", "evicted_idle") == n
    })
    .await;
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
    evicted_idle(&proxy, 1).await;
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
    evicted_idle(&proxy, 1).await;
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
    let mut single = talking(5, port).await;
    assert!(is_closed(&mut small[0]).await, "a source with none gets in");
    let mut more = connect_from(4, port).await;
    assert!(is_closed(&mut more).await);
    assert!(is_open(&mut single).await);
    for s in &mut large {
        assert!(is_open(s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 6);
    evicted_idle(&proxy, 1).await;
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
    evicted_idle(&proxy, 1).await;
}

/// A UDP listener with `max` sessions, `unconfirmed` of them unconfirmed, whose confirmed
/// sessions may be closed after [`IDLE`].
async fn udp_world(
    proxy: &fastwaf_gw_proxy::Proxy,
    port: u16,
    max: u32,
    unconfirmed: u32,
) -> World {
    let echo = udp_backend(1).await;
    let mut w = World::new();
    w.settings.udp.max_sessions = max;
    w.settings.udp.max_sessions_per_source = max;
    w.settings.udp.max_unconfirmed_sessions = Some(unconfirmed);
    w.settings.udp.idle_ms = 2 * u32::try_from(IDLE.as_millis()).unwrap();
    let e = w.endpoints("echo", echo);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
    w
}

async fn udp_echo(s: &UdpSocket) -> bool {
    s.send(b"hello").await.unwrap();
    let mut buf = [0_u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_millis(500), s.recv(&mut buf)).await,
        Ok(Ok(5))
    )
}

async fn udp_from(last: u8, port: u16) -> UdpSocket {
    let s = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, last), 0))
        .await
        .unwrap();
    s.connect((LOCAL, port)).await.unwrap();
    s
}

async fn unconfirmed(last: u8, port: u16) -> UdpSocket {
    let s = udp_from(last, port).await;
    assert!(udp_echo(&s).await);
    s
}

async fn confirmed(last: u8, port: u16) -> UdpSocket {
    let s = unconfirmed(last, port).await;
    assert!(udp_echo(&s).await);
    s
}

fn accepted(proxy: &fastwaf_gw_proxy::Proxy) -> u64 {
    proxy.ctx.metrics.connections_value("udp", "accepted")
}

/// Whether the client still has its session: a datagram opens no new one.
async fn has_session(proxy: &fastwaf_gw_proxy::Proxy, s: &UdpSocket) -> bool {
    let before = accepted(proxy);
    udp_echo(s).await && accepted(proxy) == before
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_udp_listener_closes_the_longest_idle_session_of_the_largest_source() {
    let (proxy, log) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 4, 4).await;
    let single = confirmed(2, port).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(confirmed(3, port).await);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(udp_echo(&held[0]).await);
    tokio::time::sleep(IDLE - Duration::from_millis(500)).await;
    let newcomer = unconfirmed(4, port).await;
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("udp", "evicted_idle"), 1);
    assert_eq!(m.closed_value("udp", "evicted"), 0);
    for (what, s) in [
        ("a source with one session", &single),
        ("recent traffic", &held[0]),
        ("idle for less time", &held[2]),
        ("the new session", &newcomer),
    ] {
        assert!(has_session(&proxy, s).await, "{what}");
    }
    let events = log.lock().unwrap().clone();
    assert!(events.iter().any(|e| e.kind == "l4_evicted"
        && e.listener == "udp"
        && e.source == Some("127.0.0.3".parse().unwrap())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_udp_session_goes_before_an_idle_confirmed_one() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 3, 3).await;
    let idle = [confirmed(2, port).await, confirmed(2, port).await];
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    let _fresh = unconfirmed(3, port).await;
    let newcomer = confirmed(4, port).await;
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("udp", "evicted"), 1);
    assert_eq!(m.closed_value("udp", "evicted_idle"), 0);
    let _next = unconfirmed(5, port).await;
    assert_eq!(m.closed_value("udp", "evicted_idle"), 1);
    assert!(has_session(&proxy, &newcomer).await);
    assert!(has_session(&proxy, &idle[1]).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_udp_sessions_are_not_closed_for_a_new_one() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 3, 3).await;
    let active = [
        confirmed(2, port).await,
        confirmed(2, port).await,
        confirmed(3, port).await,
    ];
    let until = tokio::time::Instant::now() + IDLE + Duration::from_millis(500);
    while tokio::time::Instant::now() < until {
        for s in &active {
            assert!(udp_echo(s).await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let newcomer = udp_from(4, port).await;
    assert!(!udp_echo(&newcomer).await);
    for s in &active {
        assert!(has_session(&proxy, s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("udp", "listener_full"), 1);
    assert_eq!(m.closed_value("udp", "evicted_idle"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_with_many_unconfirmed_sessions_replaces_its_own() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 40, 20).await;
    let first = unconfirmed(2, port).await;
    let mut many = Vec::new();
    for _ in 0..25 {
        many.push(unconfirmed(3, port).await);
    }
    eventually("udp", Duration::from_secs(5), || {
        proxy.ctx.metrics.closed_value("udp", "evicted") == 6
    })
    .await;
    assert!(has_session(&proxy, &first).await);
    assert!(has_session(&proxy, &many[24]).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_does_not_displace_udp_sources_that_hold_fewer_sessions() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 4, 2).await;
    let _single = confirmed(2, port).await;
    let mut own = Vec::new();
    for _ in 0..3 {
        own.push(confirmed(3, port).await);
    }
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    for s in &own {
        assert!(udp_echo(s).await);
    }
    let more = udp_from(3, port).await;
    assert!(
        !udp_echo(&more).await,
        "its own sessions are active, and the idle one is another source's only one"
    );
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("udp", "listener_full"), 1);
    assert_eq!(m.closed_value("udp", "evicted_idle"), 0);
    let other = unconfirmed(4, port).await;
    assert_eq!(m.closed_value("udp", "evicted_idle"), 1);
    assert!(has_session(&proxy, &other).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_closes_no_idle_connection_or_session() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = tcp_world(&proxy, port, 3, false).await;
    let mut held = Vec::new();
    for last in 2..5 {
        held.push(talking(last, port).await);
    }
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    w.listener_mut(1).limits.max_connections = 2;
    w.listener_mut(1).limits.max_connections_per_source = 2;
    w.apply(&proxy).await;
    let mut refused = connect_from(5, port).await;
    assert!(is_closed(&mut refused).await);
    for s in &mut held {
        assert!(is_open(s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 1);
    assert_eq!(m.closed_value("full", "evicted_idle"), 0);

    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = udp_world(&proxy, port, 3, 3).await;
    let mut held = Vec::new();
    for last in 2..5 {
        held.push(confirmed(last, port).await);
    }
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    w.settings.udp.max_sessions = 2;
    w.settings.udp.max_sessions_per_source = 2;
    w.settings.udp.max_unconfirmed_sessions = Some(2);
    w.apply(&proxy).await;
    assert!(!udp_echo(&udp_from(5, port).await).await);
    for s in &held {
        assert!(has_session(&proxy, s).await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("udp", "listener_full"), 1);
    assert_eq!(m.closed_value("udp", "evicted_idle"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_keeps_its_unconfirmed_sessions_beside_many_single_ones() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    udp_world(&proxy, port, 40, 10).await;
    let mut singles = Vec::new();
    for last in 10..20 {
        singles.push(unconfirmed(last, port).await);
    }
    let first = unconfirmed(2, port).await;
    let second = unconfirmed(2, port).await;
    assert!(has_session(&proxy, &first).await);
    assert!(has_session(&proxy, &second).await);
    assert!(has_session(&proxy, &singles[9]).await);
    eventually("udp", Duration::from_secs(5), || {
        proxy.ctx.metrics.closed_value("udp", "evicted") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_keeps_its_silent_connections_beside_many_single_ones() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 5, false).await;
    let mut singles = Vec::new();
    for last in 10..15 {
        singles.push(connect_from(last, port).await);
        tokio::time::sleep(SETTLE).await;
    }
    let mut first = connect_from(2, port).await;
    tokio::time::sleep(SETTLE).await;
    let mut second = connect_from(2, port).await;
    assert!(is_open(&mut second).await);
    assert!(is_open(&mut first).await);
    assert!(is_closed(&mut singles[0]).await);
    assert!(is_closed(&mut singles[1]).await);
    assert!(is_open(&mut singles[2]).await);
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("full", "evicted") == 2
    })
    .await;
}

const RESERVE: u64 = 32 * 1024;

/// Two TCP listeners and a TLS one, `full`, `other` and `tls`, that share a budget of `bytes`.
async fn budget_world(proxy: &fastwaf_gw_proxy::Proxy, ports: [u16; 3], bytes: u64) -> World {
    let be = backend(None).await;
    let mut w = World::new();
    w.settings.budget.pod_bytes = Some(bytes);
    let e = w.endpoints("echo", be.addr);
    let c = w.cert("a");
    for (id, name, port) in [(1, "full", ports[0]), (2, "other", ports[1])] {
        w.listener(id, name, port, L4Protocol::Tcp);
        w.route(id, RouteKindIr::Tcp, &[id], &[(e, 1)], &[]);
    }
    w.listener(3, "tls", ports[2], L4Protocol::Tls);
    w.terminate(3, vec![c]);
    w.route(3, RouteKindIr::Tls, &[3], &[(e, 1)], &[]);
    for id in 1..=3 {
        w.listener_mut(id).limits.idle_timeout_ms = 2 * u32::try_from(IDLE.as_millis()).unwrap();
    }
    w.apply(proxy).await;
    w
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_memory_budget_makes_room_on_every_listener() {
    let (proxy, log) = start_proxy();
    let ports = [free_port(), free_port(), free_port()];
    let mut w = budget_world(&proxy, ports, 6 * RESERVE).await;
    let mut single = talking(2, ports[0]).await;
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(talking(3, ports[0]).await);
        tokio::time::sleep(SETTLE).await;
    }
    let mut early = connect_from(4, ports[1]).await;
    assert!(is_closed(&mut early).await, "nothing is idle yet");
    tokio::time::sleep(IDLE).await;
    let mut newcomer = talking(4, ports[1]).await;
    assert!(is_closed(&mut held[0]).await, "the largest source pays");
    let name = ServerName::try_from("a.example.com").unwrap();
    let tcp = connect_from(5, ports[2]).await;
    let mut tls = tokio_rustls::TlsConnector::from(client_config(None))
        .connect(name, tcp)
        .await
        .expect("room for the TLS state as well");
    assert!(echo_roundtrip(&mut tls, b"hello").await);
    for s in &mut held[1..4] {
        assert!(is_closed(s).await, "32 KiB, then 40 KiB");
    }
    assert!(is_open(&mut newcomer).await);
    assert!(is_open(&mut single).await);
    assert!(is_open(&mut held[4]).await);
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("other", "admission"), 1);
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("full", "evicted_idle") == 4
    })
    .await;
    assert!(proxy.ctx.budget.used() <= 6 * RESERVE);
    assert!(proxy.ctx.budget.used() >= RESERVE + TLS_CONN_RESERVE);
    assert!(audit_count(&log, "l4_evicted") >= 2);

    let open = proxy.ctx.conns.len();
    w.settings.budget.pod_bytes = Some(RESERVE);
    w.apply(&proxy).await;
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    let mut refused = connect_from(6, ports[1]).await;
    assert!(is_closed(&mut refused).await);
    assert_eq!(
        proxy.ctx.conns.len(),
        open,
        "a lowered budget closes no connection"
    );
    let _ = is_open(&mut single).await;
}

/// Keeps `conns` active until `stop`.
fn keep_active(
    mut conns: Vec<TcpStream>,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<Vec<TcpStream>> {
    tokio::spawn(async move {
        while !stop.load(Ordering::Acquire) {
            for s in &mut conns {
                assert!(is_open(s).await, "an active connection stays");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        conns
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_smaller_listener_keeps_its_idle_connections_while_another_spends_the_budget() {
    let (proxy, _) = start_proxy();
    let ports = [free_port(), free_port(), free_port()];
    let mut w = budget_world(&proxy, ports, 9 * RESERVE).await;
    w.listener_mut(2).limits.allow_cidrs = vec!["127.0.0.0/29".parse().unwrap()];
    w.apply(&proxy).await;
    let mut quiet = Vec::new();
    for last in 2..5 {
        quiet.push(talking(last, ports[1]).await);
        tokio::time::sleep(SETTLE).await;
    }
    let mut active = Vec::new();
    for last in 10..16 {
        active.push(talking(last, ports[0]).await);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let active = keep_active(active, Arc::clone(&stop));
    tokio::time::sleep(IDLE).await;
    let m = &proxy.ctx.metrics;
    for last in 20..30 {
        let mut refused = connect_from(last, ports[0]).await;
        assert!(is_closed(&mut refused).await);
    }
    assert_eq!(m.connections_value("full", "admission"), 10);
    assert_eq!(m.closed_value("other", "evicted_idle"), 0);
    let mut newcomer = talking(5, ports[1]).await;
    assert!(is_open(&mut newcomer).await, "its own listener makes room");
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("other", "evicted_idle") == 1
    })
    .await;
    assert_eq!(m.closed_value("full", "evicted_idle"), 0);
    stop.store(true, Ordering::Release);
    active.await.unwrap();
    for s in &mut quiet[1..] {
        assert!(is_open(s).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_budget_makes_room_on_the_newcomers_own_listener_first() {
    let (proxy, _) = start_proxy();
    let ports = [free_port(), free_port(), free_port()];
    budget_world(&proxy, ports, 9 * RESERVE).await;
    let mut quiet = Vec::new();
    for last in 2..5 {
        quiet.push(talking(last, ports[1]).await);
        tokio::time::sleep(SETTLE).await;
    }
    let mut idle = Vec::new();
    for last in 10..16 {
        idle.push(talking(last, ports[0]).await);
        tokio::time::sleep(SETTLE).await;
    }
    tokio::time::sleep(IDLE).await;
    for last in 20..24 {
        idle.push(talking(last, ports[0]).await);
    }
    let m = &proxy.ctx.metrics;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("full", "evicted_idle") == 4
    })
    .await;
    assert_eq!(m.closed_value("other", "evicted_idle"), 0);
    let stop = Arc::new(AtomicBool::new(false));
    let active = keep_active(quiet, Arc::clone(&stop));
    for s in &mut idle[4..] {
        assert!(is_open(s).await);
    }
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    let mut newcomer = talking(5, ports[1]).await;
    assert!(
        is_open(&mut newcomer).await,
        "the larger listener makes room"
    );
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("full", "evicted_idle") == 5
    })
    .await;
    stop.store(true, Ordering::Release);
    active.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_connection_closes_at_most_one_that_is_its_sources_only_one() {
    let (proxy, _) = start_proxy();
    let ports = [free_port(), free_port(), free_port()];
    budget_world(&proxy, ports, 5 * RESERVE).await;
    let mut idle = Vec::new();
    for last in 2..7 {
        idle.push(talking(last, ports[0]).await);
        tokio::time::sleep(SETTLE).await;
    }
    tokio::time::sleep(IDLE).await;
    assert!(
        !tls_echo(connect_from(20, ports[2]).await).await,
        "it needs the memory of three"
    );
    let m = &proxy.ctx.metrics;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("full", "evicted_idle") == 1
    })
    .await;
    assert!(is_closed(&mut idle[0]).await);
    for s in &mut idle[1..] {
        assert!(is_open(s).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_udp_session_makes_room_when_the_budget_is_spent() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = udp_world(&proxy, port, 10, 10).await;
    w.settings.budget.pod_bytes = Some(2 * fastwaf_gw_proxy::udp::UDP_SESSION_RESERVE);
    w.apply(&proxy).await;
    let _old = unconfirmed(2, port).await;
    let other = confirmed(3, port).await;
    let newcomer = unconfirmed(4, port).await;
    assert!(has_session(&proxy, &other).await);
    assert!(has_session(&proxy, &newcomer).await);
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("udp", "evicted"), 1);
    assert_eq!(m.connections_value("udp", "admission"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_that_connects_and_leaves_closes_one_idle_connection_of_others() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    tcp_world(&proxy, port, 4, false).await;
    let mut quiet = Vec::new();
    for last in 2..6 {
        quiet.push(talking(last, port).await);
        tokio::time::sleep(SETTLE).await;
    }
    tokio::time::sleep(IDLE).await;
    let m = &proxy.ctx.metrics;
    let brief = talking(9, port).await;
    evicted_idle(&proxy, 1).await;
    drop(brief);
    eventually(
        "the brief connection is gone",
        Duration::from_secs(2),
        || proxy.ctx.conns.len() == 3,
    )
    .await;
    let mut filler = talking(10, port).await;
    for _ in 0..3 {
        let mut again = connect_from(9, port).await;
        assert!(is_closed(&mut again).await);
    }
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("full", "evicted_idle") == 1
    })
    .await;
    for s in &mut quiet[1..] {
        assert!(is_open(s).await);
    }
    assert!(is_open(&mut filler).await);
    tokio::time::sleep(IDLE + Duration::from_millis(100)).await;
    let _another = talking(11, port).await; // another source still can
    evicted_idle(&proxy, 2).await;
}

/// Runs `client` until it reports success, and returns how long that took.
async fn admitted_within<F: Future<Output = bool>>(
    limit: Duration,
    mut client: impl FnMut() -> F,
) -> Duration {
    let start = tokio::time::Instant::now();
    while !client().await {
        assert!(start.elapsed() < limit, "not admitted within {limit:?}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    start.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_kept_full_by_many_sources_still_admits_a_new_client() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = tcp_world(&proxy, port, 30, false).await;
    w.listener_mut(1).limits.idle_timeout_ms = 60_000;
    w.apply(&proxy).await;
    let refresh = Duration::from_secs(12);
    let mut active = talking(2, port).await;
    let done = Arc::new(AtomicBool::new(false));
    let holder = move |last: u8, first: Duration| async move {
        let mut s = connect_from(last, port).await;
        let mut wait = first;
        while echo_roundtrip(&mut s, b"x").await {
            tokio::time::sleep(wait).await;
            wait = refresh;
        }
    };
    for i in 0..29_u8 {
        tokio::spawn(holder(10 + i, refresh * u32::from(i + 1) / 29));
    }
    eventually("the listener is full", Duration::from_secs(3), || {
        proxy.ctx.conns.len() == 30
    })
    .await;
    let newcomers = tokio::spawn(async move {
        for last in (40..200_u8).cycle() {
            tokio::spawn(holder(last, refresh));
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    let stop = Arc::clone(&done);
    let keeps_talking = tokio::spawn(async move {
        while !stop.load(Ordering::Acquire) {
            assert!(is_open(&mut active).await, "an active connection stays");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let took = admitted_within(Duration::from_secs(40), || async {
        let mut s = connect_from(250, port).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !is_open(&mut s).await {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(is_open(&mut s).await, "and it stays");
        true
    })
    .await;
    eprintln!("NUMBERS full_tcp_listener: a new client was admitted after {took:?}");
    done.store(true, Ordering::Release);
    keeps_talking.await.unwrap();
    newcomers.abort();
}

/// A UDP backend that answers with the port of the session's upstream socket.
async fn port_backend() -> std::net::SocketAddr {
    let s = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        while let Ok((_, from)) = s.recv_from(&mut buf).await {
            let _ = s.send_to(&from.port().to_be_bytes(), from).await;
        }
    });
    addr
}

async fn session_port(s: &UdpSocket) -> Option<[u8; 2]> {
    s.send(b"hello").await.unwrap();
    let mut buf = [0_u8; 2];
    let r = tokio::time::timeout(Duration::from_millis(500), s.recv(&mut buf)).await;
    matches!(r, Ok(Ok(2))).then_some(buf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_udp_listener_kept_full_by_many_sources_still_admits_a_new_client() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.max_sessions = 20;
    w.settings.udp.max_sessions_per_source = 20;
    w.settings.udp.max_unconfirmed_sessions = Some(20);
    w.settings.udp.idle_ms = 16_000;
    let e = w.endpoints("echo", port_backend().await);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let refresh = Duration::from_secs(3);
    let active = udp_from(2, port).await;
    let own = session_port(&active).await;
    assert!(own.is_some());
    assert_eq!(session_port(&active).await, own);
    for i in 0..19_u8 {
        let s = udp_from(10 + i, port).await;
        assert!(session_port(&s).await.is_some());
        assert!(session_port(&s).await.is_some());
        tokio::spawn(async move {
            tokio::time::sleep(refresh * u32::from(i + 1) / 19).await;
            loop {
                let _ = s.send(b"x").await;
                tokio::time::sleep(refresh).await;
            }
        });
    }
    let newcomers = tokio::spawn(async move {
        for last in (40..240_u8).cycle() {
            let _ = udp_from(last, port).await.send(b"x").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let done = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&done);
    let keeps_talking = tokio::spawn(async move {
        while !stop.load(Ordering::Acquire) {
            assert_eq!(session_port(&active).await, own, "an active session stays");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let took = admitted_within(Duration::from_secs(30), || async {
        let s = udp_from(250, port).await;
        let Some(first) = session_port(&s).await else {
            return false;
        };
        tokio::time::sleep(Duration::from_millis(700)).await;
        session_port(&s).await == Some(first)
    })
    .await;
    eprintln!("NUMBERS full_udp_listener: a new client kept its session after {took:?}");
    done.store(true, Ordering::Release);
    keeps_talking.await.unwrap();
    newcomers.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfirmed_sessions_at_their_cap_replace_only_each_other_on_a_full_listener() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.max_sessions = 10;
    w.settings.udp.max_sessions_per_source = 10;
    w.settings.udp.max_unconfirmed_sessions = Some(3);
    w.settings.udp.idle_ms = 20_000;
    let e = w.endpoints("echo", port_backend().await);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut idle = Vec::new();
    for last in 2..10 {
        let s = udp_from(last, port).await;
        let own = session_port(&s).await;
        assert!(own.is_some());
        assert_eq!(session_port(&s).await, own);
        idle.push((s, own));
    }
    let m = &proxy.ctx.metrics;
    let mut sources = 20..=250_u8;
    let start = tokio::time::Instant::now();
    while m.closed_value("udp", "evicted_idle") == 0 {
        assert!(start.elapsed() < Duration::from_secs(12), "below the cap");
        let last = sources.next().unwrap();
        udp_from(last, port).await.send(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;
    }
    for last in sources.take(20) {
        udp_from(last, port).await.send(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(m.closed_value("udp", "evicted_idle"), 1);
    let mut kept = 0;
    for (s, own) in &idle {
        kept += usize::from(session_port(s).await == *own);
    }
    assert_eq!(kept, 7, "confirmed sessions stay at the cap");
}
