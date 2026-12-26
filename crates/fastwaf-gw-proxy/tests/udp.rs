#![allow(missing_docs)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::metrics::{l1, l2, l3};
use tokio::net::UdpSocket;

async fn client(port: u16) -> UdpSocket {
    let s = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    s.connect((LOCAL, port)).await.unwrap();
    s
}

async fn client_from(a: u8, b: u8, port: u16) -> UdpSocket {
    let s = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, a, b), 0))
        .await
        .unwrap();
    s.connect((LOCAL, port)).await.unwrap();
    s
}

async fn recv_all(s: &UdpSocket, ms: u64) -> usize {
    let mut buf = vec![0_u8; 65536];
    let mut total = 0;
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(ms), s.recv(&mut buf)).await {
        total += n;
    }
    total
}

async fn exchange(s: &UdpSocket, msg: &[u8]) -> usize {
    s.send(msg).await.unwrap();
    recv_all(s, 200).await
}

fn gauge(proxy: &fastwaf_gw_proxy::Proxy, name: &str, unconfirmed: bool) -> i64 {
    let m = &proxy.ctx.metrics;
    let family = if unconfirmed {
        &m.udp_unconfirmed
    } else {
        &m.udp_sessions
    };
    family.get_or_create(&l1("listener", name)).get()
}

fn datagrams(proxy: &fastwaf_gw_proxy::Proxy, name: &str, dir: &str, result: &str) -> u64 {
    proxy
        .ctx
        .metrics
        .udp_datagrams
        .get_or_create(&l3("listener", name, "direction", dir, "result", result))
        .get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_unconfirmed_flows_never_evict_or_lock_out_confirmed_sessions() {
    let (proxy, log) = start_proxy();
    let echo = udp_backend(1).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.max_sessions = 8;
    w.settings.udp.max_sessions_per_source = 2;
    w.settings.udp.max_unconfirmed_sessions = Some(2);
    let e = w.endpoints("echo", echo);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;

    let mut established = Vec::new();
    for i in 0..4 {
        let c = client_from(1, i + 1, port).await;
        assert_eq!(exchange(&c, format!("hello {i}").as_bytes()).await, 7);
        assert_eq!(exchange(&c, b"again").await, 5);
        established.push(c);
    }
    eventually("four confirmed sessions", Duration::from_secs(2), || {
        gauge(&proxy, "udp", false) == 4 && gauge(&proxy, "udp", true) == 0
    })
    .await;

    let mut flood = Vec::new();
    for i in 0..40 {
        let c = client_from(2, i + 1, port).await;
        c.send(b"x").await.unwrap();
        flood.push(c);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    eventually("flood handled", Duration::from_secs(2), || {
        proxy.ctx.metrics.closed_value("udp", "evicted") >= 38
    })
    .await;
    assert!(gauge(&proxy, "udp", true) <= 2);
    assert!(gauge(&proxy, "udp", false) <= 6);
    for (i, c) in established.iter().enumerate() {
        assert_eq!(
            exchange(c, b"still").await,
            5,
            "confirmed session {i} survives the flood"
        );
    }
    let newcomer = client_from(3, 1, port).await;
    assert_eq!(exchange(&newcomer, b"new").await, 3, "a new client gets in");
    assert_eq!(exchange(&newcomer, b"two").await, 3);
    eventually("newcomer confirmed", Duration::from_secs(2), || {
        gauge(&proxy, "udp", false) - gauge(&proxy, "udp", true) == 5
    })
    .await;

    let mut more = Vec::new();
    for i in 0..3 {
        let c = client_from(4, i + 1, port).await;
        assert!(
            exchange(&c, b"a").await > 0,
            "{}",
            proxy.ctx.metrics.render()
        );
        assert!(
            exchange(&c, b"b").await > 0,
            "{}",
            proxy.ctx.metrics.render()
        );
        more.push(c);
    }
    eventually(
        "listener full of confirmed sessions",
        Duration::from_secs(2),
        || gauge(&proxy, "udp", false) == 8 && gauge(&proxy, "udp", true) == 0,
    )
    .await;
    let late = client_from(5, 1, port).await;
    assert_eq!(
        exchange(&late, b"late").await,
        0,
        "no room and nothing to evict"
    );
    assert_eq!(datagrams(&proxy, "udp", "in", "listener_full"), 1);
    for c in established.iter().chain(more.iter()) {
        assert_eq!(exchange(c, b"ok").await, 2);
    }
    eventually("l4_refused", Duration::from_secs(5), || {
        audit_count(&log, "l4_refused") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_to_an_unconfirmed_client_are_capped_at_three_times_its_bytes() {
    let (proxy, _) = start_proxy();
    let amp = udp_backend(10).await;
    let small = udp_backend(2).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = World::new();
    w.settings.udp.reply_allowance = 4096;
    let e1 = w.endpoints("amp", amp);
    let e2 = w.endpoints("small", small);
    w.listener(1, "amp", p1, L4Protocol::Udp);
    w.listener(2, "small", p2, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e1, 1)], &[]);
    w.route(2, RouteKindIr::Udp, &[2], &[(e2, 1)], &[]);
    w.apply(&proxy).await;

    let c = client(p1).await;
    assert_eq!(
        exchange(&c, &[1_u8; 100]).await,
        0,
        "1000 B for 100 B: above 3x before the client is confirmed"
    );
    assert_eq!(datagrams(&proxy, "amp", "out", "amplification"), 1);
    assert_eq!(
        exchange(&c, &[1_u8; 100]).await,
        1000,
        "after the two-way exchange the allowance applies"
    );
    let d = client(p2).await;
    assert_eq!(
        exchange(&d, &[2_u8; 100]).await,
        200,
        "2x passes before confirmation"
    );
    eprintln!(
        "NUMBERS udp_unconfirmed_amplification: 100 B in, 1000 B reply dropped before confirmation, delivered after; 200 B reply delivered at once"
    );
}

async fn dead_port() -> SocketAddr {
    SocketAddr::new(LOCAL, free_port())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_task_survives_port_unreachable_while_the_backend_restarts() {
    let (proxy, _) = start_proxy();
    let backend = dead_port().await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("restarting", backend);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let c = client(port).await;
    for _ in 0..5 {
        c.send(b"anyone").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let m = &proxy.ctx.metrics;
    let errors = |r: &str| {
        m.udp_reply_errors
            .get_or_create(&l2("listener", "udp", "result", r))
            .get()
    };
    eventually("receive errors counted", Duration::from_secs(2), || {
        errors("retried") >= 1
    })
    .await;
    assert_eq!(errors("closed"), 0);
    let up = UdpSocket::bind(backend).await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        while let Ok((n, from)) = up.recv_from(&mut buf).await {
            let _ = up.send_to(&buf[..n], from).await;
        }
    });
    assert_eq!(
        exchange(&c, b"back").await,
        4,
        "the same session answers again"
    );
    assert_eq!(m.connections_value("udp", "accepted"), 1);
    eprintln!(
        "NUMBERS udp_reply_errors: {} retried, {} closed, then the restarted backend answered",
        errors("retried"),
        errors("closed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_upstream_keeps_failing_ends_and_the_next_datagram_opens_a_new_one() {
    let (proxy, _) = start_proxy();
    let backend = dead_port().await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("gone", backend);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let c = client(port).await;
    let m = &proxy.ctx.metrics;
    let closed = || {
        m.udp_reply_errors
            .get_or_create(&l2("listener", "udp", "result", "closed"))
            .get()
    };
    let mut sent = 0;
    while closed() == 0 && sent < 400 {
        c.send(b"x").await.unwrap();
        sent += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(closed(), 1, "after {sent} datagrams");
    eventually("session removed", Duration::from_secs(2), || {
        m.closed_value("udp", "upstream_error") == 1
    })
    .await;
    c.send(b"y").await.unwrap();
    eventually("a new session", Duration::from_secs(2), || {
        m.connections_value("udp", "accepted") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_deny_cidr_drops_open_udp_sessions_at_apply() {
    let (proxy, log) = start_proxy();
    let echo = udp_backend(1).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.idle_ms = 60_000;
    let e = w.endpoints("echo", echo);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let c = client(port).await;
    assert_eq!(exchange(&c, b"one").await, 3);
    w.listener_mut(1).limits.deny_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    w.apply(&proxy).await;
    eventually("session dropped", Duration::from_secs(2), || {
        proxy.ctx.metrics.closed_value("udp", "denied") == 1 && gauge(&proxy, "udp", false) == 0
    })
    .await;
    assert_eq!(exchange(&c, b"two").await, 0);
    assert_eq!(datagrams(&proxy, "udp", "in", "denied"), 1);
    assert!(audit_count(&log, "l4_refused") >= 1);
}
