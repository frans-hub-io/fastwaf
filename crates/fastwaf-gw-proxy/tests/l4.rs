#![allow(missing_docs)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, RouteKindIr};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_route_forwards_both_ways() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "tcp", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    assert!(w.apply(&proxy).await.is_empty());
    assert!(proxy.ctx.ready());
    let mut s = connect(port).await;
    for i in 0..50 {
        assert!(echo_roundtrip(&mut s, format!("message {i}").as_bytes()).await);
    }
    let big = vec![7_u8; 1 << 20];
    assert!(echo_roundtrip(&mut s, &big).await);
    s.shutdown().await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(3))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    eventually("close counted", Duration::from_secs(3), || {
        m.closed_value("tcp", "client") == 1
    })
    .await;
    assert_eq!(m.connections_value("tcp", "accepted"), 1);
    assert_eq!(proxy.ctx.conns.len(), 0);
    assert_eq!(proxy.ctx.budget.used(), 0, "every reservation is released");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_route_and_dead_backend_close_the_client() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let dead = free_port();
    let port2 = free_port();
    let mut w = World::new();
    w.settings.upstream.connect_timeout_ms = 200;
    w.settings.upstream.retry_budget_ms = 600;
    let e = w.endpoints("dead", (LOCAL, dead).into());
    w.listener(1, "noroute", port, L4Protocol::Tcp);
    w.listener(2, "dead", port2, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut s = connect(port).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    let mut s = connect(port2).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(3))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    eventually("labels", Duration::from_secs(3), || {
        m.closed_value("noroute", "no_route") == 1
            && m.closed_value("dead", "upstream_unavailable") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_terminate_selects_certificate_and_route_by_sni() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let b = backend(Some(b"BBBB")).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let eb = w.endpoints("b", b.addr);
    let ca = w.cert("a");
    let cb = w.cert("b");
    let cw = w.cert("wild");
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![ca, cb, cw]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &["a.example.com"]);
    w.route(2, RouteKindIr::Tls, &[1], &[(eb, 1)], &["*.example.com"]);
    w.apply(&proxy).await;
    let cfg = client_config(None);

    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(server_sans(&s), vec!["a.example.com"]);
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"AAAA");
    assert!(echo_roundtrip(&mut s, b"over tls").await);

    let mut s = tls_connect(port, "b.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(server_sans(&s), vec!["b.example.com"]);
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"BBBB");

    let mut s = tls_connect(port, "c.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(server_sans(&s), vec!["*.example.com"]);
    assert_eq!(
        read_tag(&mut s, 4).await.unwrap(),
        b"BBBB",
        "the wildcard route takes c"
    );

    let mut plain = connect(port).await;
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(
        closed_within(&mut plain, Duration::from_secs(2))
            .await
            .is_some()
    );
    let h = |r: &str| {
        proxy
            .ctx
            .metrics
            .handshakes
            .get_or_create(&fastwaf_gw_proxy::metrics::l2(
                "listener", "tls", "result", r,
            ))
            .get()
    };
    eventually("plaintext counted", Duration::from_secs(2), || {
        h("plaintext") == 1
    })
    .await;
    assert_eq!(h("ok"), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_without_matching_route_is_closed() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let cw = w.cert("wild");
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![cw]);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &["a.example.com"]);
    w.apply(&proxy).await;
    let mut s = tls_connect(port, "zzz.example.com", client_config(None))
        .await
        .unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    eventually("sni close", Duration::from_secs(2), || {
        proxy.ctx.metrics.closed_value("tls", "sni") == 1
    })
    .await;
    assert_eq!(a.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_passthrough_routes_by_peeked_sni() {
    let (proxy, _) = start_proxy();
    let a = tls_backend("a", b"AAAA").await;
    let b = tls_backend("b", b"BBBB").await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a);
    let eb = w.endpoints("b", b);
    w.listener(1, "pt", port, L4Protocol::Tls);
    w.passthrough(1);
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &["a.example.com"]);
    w.route(2, RouteKindIr::Tls, &[1], &[(eb, 1)], &["b.example.com"]);
    w.apply(&proxy).await;
    let cfg = client_config(None);
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(
        pem_leaf_der("a"),
        leaf_der(&s),
        "end-to-end TLS with the backend's own certificate"
    );
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"AAAA");
    assert!(echo_roundtrip(&mut s, b"passthrough").await);
    let mut s = tls_connect(port, "b.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"BBBB");
    let mut s = connect(port).await;
    s.write_all(&[0x16, 3, 1, 0, 4, 1, 0, 0, 0]).await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    assert!(tls_connect(port, "c.example.com", cfg).await.is_err());
    eventually(
        "bad hello and no-route counted",
        Duration::from_secs(2),
        || {
            let m = &proxy.ctx.metrics;
            m.closed_value("pt", "tls") == 1 && m.closed_value("pt", "sni") == 1
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mtls_client_ca_and_client_sans() {
    let (proxy, _) = start_proxy();
    let a = backend(Some(b"AAAA")).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let ca = w.cert("a");
    let client_ca = w.client_ca("client-ca");
    w.listener(1, "mtls", port, L4Protocol::Tls);
    w.terminate(1, vec![ca]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(client_ca);
        tls.client_auth = ClientAuth::Required;
        tls.client_sans = vec!["device1.example.com".into()];
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &[]);
    w.apply(&proxy).await;

    let mut ok = tls_connect(port, "a.example.com", client_config(Some("client")))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut ok, 4).await.unwrap(), b"AAAA");
    for client in [None, Some("client2")] {
        let r = tls_connect(port, "a.example.com", client_config(client)).await;
        if let Ok(mut s) = r {
            assert!(
                read_tag(&mut s, 4).await.is_none(),
                "{client:?} must not reach the backend"
            );
        }
    }
    w.listener_mut(1).tls.as_mut().unwrap().client_sans = vec!["device9.example.com".into()];
    w.apply(&proxy).await;
    if let Ok(mut s) = tls_connect(port, "a.example.com", client_config(Some("client"))).await {
        assert!(
            closed_within(&mut s, Duration::from_secs(2))
                .await
                .is_some()
        );
    }
    let h = |r: &str| {
        proxy
            .ctx
            .metrics
            .handshakes
            .get_or_create(&fastwaf_gw_proxy::metrics::l2(
                "listener", "mtls", "result", r,
            ))
            .get()
    };
    eventually("handshake results", Duration::from_secs(2), || {
        h("no_client_cert") == 1 && h("unknown_ca") == 1 && h("san_mismatch") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ticketer_survives_a_certificate_change_and_rotates_with_the_client_ca() {
    let (proxy, _) = start_proxy();
    let a = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let ea = w.endpoints("a", a.addr);
    let c1 = w.cert("a");
    let ca1 = w.client_ca("client-ca");
    w.listener(1, "res", port, L4Protocol::Tls);
    w.terminate(1, vec![c1]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca1);
        tls.client_auth = ClientAuth::Optional;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(ea, 1)], &[]);
    w.apply(&proxy).await;
    let cfg = client_config(None);
    let kind = |s: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>| {
        s.get_ref().1.handshake_kind().unwrap()
    };
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(kind(&s), rustls::HandshakeKind::Full);
    assert!(echo_roundtrip(&mut s, b"take the tickets").await);
    drop(s);
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(kind(&s), rustls::HandshakeKind::Resumed);
    assert!(echo_roundtrip(&mut s, b"more tickets").await);
    drop(s);

    let c2 = w.cert("a2");
    w.terminate(1, vec![c2]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca1);
        tls.client_auth = ClientAuth::Optional;
    }
    w.apply(&proxy).await;
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(
        kind(&s),
        rustls::HandshakeKind::Resumed,
        "a certificate-only change keeps the ticketer"
    );
    assert!(echo_roundtrip(&mut s, b"tickets again").await);
    drop(s);
    let fresh = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(
        leaf_der(&fresh),
        pem_leaf_der("a2"),
        "a full handshake gets the new certificate"
    );

    let old_client = client_config(Some("client"));
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&old_client))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut s, b"old CA ok").await);
    drop(s);
    let ca2 = w.client_ca("client-ca2");
    w.listener_mut(1).tls.as_mut().unwrap().client_ca = Some(ca2);
    w.apply(&proxy).await;
    let mut s = tls_connect(port, "a.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(
        kind(&s),
        rustls::HandshakeKind::Full,
        "a client CA change rotates the ticketer and clears the cache"
    );
    assert!(echo_roundtrip(&mut s, b"full").await);
    match tls_connect(port, "a.example.com", old_client).await {
        Err(_) => {}
        Ok(mut s) => assert!(
            !echo_roundtrip(&mut s, b"must fail").await,
            "a client certificate from the old CA is refused"
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cidr_deny_and_allow_before_any_read() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "deny", p1, L4Protocol::Tcp).limits.deny_cidrs =
        vec!["127.0.0.0/8".parse().unwrap()];
    w.listener(2, "allow", p2, L4Protocol::Tcp)
        .limits
        .allow_cidrs = vec!["198.51.100.0/24".parse().unwrap()];
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    for p in [p1, p2] {
        let mut s = connect(p).await;
        assert!(
            closed_within(&mut s, Duration::from_secs(2))
                .await
                .is_some()
        );
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("deny", "denied"), 1);
    assert_eq!(m.connections_value("allow", "denied"), 1);
    assert_eq!(be.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_source_rate_and_connection_caps() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "rate", p1, L4Protocol::Tcp)
        .limits
        .conn_rate_per_source = Some(fastwaf_core::RateLimitIr {
        name: "conn".into(),
        key: fastwaf_core::RateLimitKey::ClientIp,
        requests: 5,
        period_ms: 60_000,
        burst: 5,
    });
    w.listener(2, "cap", p2, L4Protocol::Tcp)
        .limits
        .max_connections_per_source = 3;
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut kept = Vec::new();
    let mut ok = 0;
    for _ in 0..8 {
        let mut s = connect(p1).await;
        if echo_roundtrip(&mut s, b"x").await {
            ok += 1;
        }
        kept.push(s);
    }
    assert_eq!(ok, 5);
    eventually("rate", Duration::from_secs(5), || {
        proxy.ctx.metrics.connections_value("rate", "limited") == 3
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = connect(p2).await;
        assert!(echo_roundtrip(&mut s, b"y").await);
        held.push(s);
    }
    let mut s = connect(p2).await;
    assert!(
        closed_within(&mut s, Duration::from_secs(2))
            .await
            .is_some()
    );
    eventually("cap", Duration::from_secs(5), || {
        proxy.ctx.metrics.connections_value("cap", "source_full") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_listener_evicts_the_oldest_silent_connection() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    {
        let l = w.listener(1, "full", port, L4Protocol::Tcp);
        l.limits.max_connections = 3;
        l.limits.max_connections_per_source = 1;
    }
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut talker = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut talker, b"talking").await);
    let mut silent1 = connect_from(3, port).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut silent2 = connect_from(4, port).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut newcomer = connect_from(5, port).await;
    assert!(echo_roundtrip(&mut newcomer, b"room made").await);
    assert!(
        closed_within(&mut silent1, Duration::from_secs(2))
            .await
            .is_some(),
        "oldest silent evicted"
    );
    assert!(echo_roundtrip(&mut talker, b"still here").await);
    assert!(echo_roundtrip(&mut silent2, b"and me").await);
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("full", "evicted") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_first_byte_and_handshake_timeouts_stop_slowloris() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.tls.first_byte_ms = 200;
    w.settings.tls.handshake_ms = 400;
    let e = w.endpoints("echo", be.addr);
    let c = w.cert("a");
    w.listener(1, "slow", port, L4Protocol::Tls);
    w.terminate(1, vec![c]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut idle = connect(port).await;
    let t_idle = closed_within(&mut idle, Duration::from_secs(3))
        .await
        .unwrap();
    let mut slow = connect(port).await;
    slow.write_all(&[0x16, 3, 1]).await.unwrap();
    let t_slow = closed_within(&mut slow, Duration::from_secs(3))
        .await
        .unwrap();
    eprintln!(
        "NUMBERS tls_timeouts: silent closed after {} ms (firstByteMs 200), partial hello closed after {} ms (handshakeMs 400)",
        t_idle.as_millis(),
        t_slow.as_millis()
    );
    assert!(t_idle >= Duration::from_millis(180) && t_idle < Duration::from_millis(800));
    assert!(t_slow >= Duration::from_millis(380) && t_slow < Duration::from_millis(1200));
    let h = proxy
        .ctx
        .metrics
        .handshakes
        .get_or_create(&fastwaf_gw_proxy::metrics::l2(
            "listener", "slow", "result", "timeout",
        ))
        .get();
    assert_eq!(h, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_handshake_slots_per_source() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.tls.max_handshakes = 4;
    w.settings.tls.max_handshakes_per_source = 2;
    w.settings.tls.first_byte_ms = 1000;
    let e = w.endpoints("echo", be.addr);
    let c = w.cert("a");
    w.listener(1, "hs", port, L4Protocol::Tls);
    w.terminate(1, vec![c]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = connect(port).await;
        s.write_all(&[0x16]).await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut third = connect(port).await;
    let t = closed_within(&mut third, Duration::from_millis(500)).await;
    assert!(
        t.is_some(),
        "third concurrent handshake from one source is refused"
    );
    let limited = proxy
        .ctx
        .metrics
        .handshakes
        .get_or_create(&fastwaf_gw_proxy::metrics::l2(
            "listener", "hs", "result", "limited",
        ))
        .get();
    assert_eq!(limited, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_sessions_limits_and_anti_amplification() {
    let (proxy, _) = start_proxy();
    let echo = udp_backend(1).await;
    let amp = udp_backend(10).await;
    let (p1, p2) = (free_port(), free_port());
    let mut w = World::new();
    w.settings.udp.max_sessions_per_source = 3;
    w.settings.udp.max_datagram = 1000;
    w.settings.udp.idle_ms = 1500;
    w.settings.udp.reply_allowance = 1000;
    let e1 = w.endpoints("echo", echo);
    let e2 = w.endpoints("amp", amp);
    w.listener(1, "udp", p1, L4Protocol::Udp);
    w.listener(2, "amp", p2, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e1, 1)], &[]);
    w.route(2, RouteKindIr::Udp, &[2], &[(e2, 1)], &[]);
    w.apply(&proxy).await;

    let recv = |s: Arc<UdpSocket>, ms: u64| async move {
        let mut buf = vec![0_u8; 65536];
        let mut total = 0;
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(ms), s.recv(&mut buf)).await
        {
            total += n;
        }
        total
    };
    let mut clients = Vec::new();
    for _ in 0..4 {
        let s = Arc::new(UdpSocket::bind((LOCAL, 0)).await.unwrap());
        s.connect((LOCAL, p1)).await.unwrap();
        clients.push(s);
    }
    let mut answered = 0;
    for c in &clients {
        c.send(b"ping").await.unwrap();
        if recv(Arc::clone(c), 150).await == 4 {
            answered += 1;
        }
    }
    assert_eq!(
        answered,
        3,
        "maxSessionsPerSource 3: {}",
        proxy.ctx.metrics.render()
    );
    clients[0].send(&vec![1_u8; 1001]).await.unwrap();
    assert_eq!(
        recv(Arc::clone(&clients[0]), 200).await,
        0,
        "oversize dropped"
    );
    clients[0].send(&vec![1_u8; 1000]).await.unwrap();
    assert_eq!(recv(Arc::clone(&clients[0]), 300).await, 1000);

    let a = Arc::new(UdpSocket::bind((LOCAL, 0)).await.unwrap());
    a.connect((LOCAL, p2)).await.unwrap();
    let mut sent = 0;
    for _ in 0..10 {
        a.send(&[9_u8; 100]).await.unwrap();
        sent += 100;
    }
    let got = recv(Arc::clone(&a), 400).await;
    let cap = 3 * sent + 1000;
    eprintln!(
        "NUMBERS udp_amplification: sent {sent} B, backend replied {} B, client got {got} B, cap {cap} B",
        sent * 10
    );
    assert!(got <= cap && got >= 3 * 100, "got {got}");

    let m = &proxy.ctx.metrics;
    let dg = |l: &str, d: &str, r: &str| {
        m.udp_datagrams
            .get_or_create(&fastwaf_gw_proxy::metrics::l3(
                "listener",
                l,
                "direction",
                d,
                "result",
                r,
            ))
            .get()
    };
    assert_eq!(dg("udp", "in", "oversize"), 1);
    assert_eq!(dg("udp", "in", "source_full"), 1);
    assert!(dg("amp", "out", "amplification") > 0);
    let gauge = |l: &str| {
        m.udp_sessions
            .get_or_create(&fastwaf_gw_proxy::metrics::l1("listener", l))
            .get()
    };
    eventually("idle sessions swept", Duration::from_secs(5), || {
        gauge("udp") == 0
    })
    .await;
    assert!(m.closed_value("udp", "idle") >= 3);
    let s = Instant::now();
    clients[3].send(b"after").await.unwrap();
    assert_eq!(
        recv(Arc::clone(&clients[3]), 300).await,
        5,
        "a fresh session after the sweep ({:?})",
        s.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_unresolved_backend_rejects_its_share_of_sessions() {
    let (proxy, _) = start_proxy();
    let echo = udp_backend(1).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.max_sessions_per_source = 1000;
    let ok = w.endpoints("echo", echo);
    let bad = w.unresolved("missing", 5353);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(ok, 1), (bad, 3)], &[]);
    w.apply(&proxy).await;
    let n: u64 = 200;
    let mut clients = Vec::new();
    for _ in 0..n {
        let s = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        s.connect((LOCAL, port)).await.unwrap();
        s.send(b"q").await.unwrap();
        clients.push(s);
    }
    let mut set = tokio::task::JoinSet::new();
    for s in clients {
        set.spawn(async move {
            let mut buf = [0_u8; 16];
            matches!(
                tokio::time::timeout(Duration::from_millis(1500), s.recv(&mut buf)).await,
                Ok(Ok(1))
            )
        });
    }
    let mut answered = 0;
    while let Some(r) = set.join_next().await {
        answered += u64::from(r.unwrap());
    }
    let m = &proxy.ctx.metrics;
    let rejected = m
        .udp_datagrams
        .get_or_create(&fastwaf_gw_proxy::metrics::l3(
            "listener",
            "udp",
            "direction",
            "in",
            "result",
            "backend_invalid",
        ))
        .get();
    eprintln!(
        "NUMBERS udp unresolved backend with weight 3 of 4: {rejected} of {n} sessions rejected, {answered} answered"
    );
    assert!((120..=180).contains(&rejected), "{rejected} of {n}");
    assert_eq!(m.connections_value("udp", "backend_invalid"), rejected);
    assert_eq!(m.connections_value("udp", "accepted"), n - rejected);
    assert_eq!(answered, n - rejected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_silent_cap_from_its_limits_evicts_the_sources_oldest_silent() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "quiet", port, L4Protocol::Tcp)
        .limits
        .max_silent_per_source = Some(2);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut talker = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut talker, b"talking").await);
    let mut first = connect_from(2, port).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut second = connect_from(2, port).await;
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    let mut third = connect_from(2, port).await;
    assert!(
        closed_within(&mut first, Duration::from_secs(2))
            .await
            .is_some(),
        "the source's oldest silent connection goes once a third is silent"
    );
    assert!(echo_roundtrip(&mut second, b"second").await);
    assert!(echo_roundtrip(&mut third, b"third").await);
    assert!(echo_roundtrip(&mut talker, b"still talking").await);
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("quiet", "evicted") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_listener_does_not_evict_connections_whose_backend_spoke_first() {
    let (proxy, log) = start_proxy();
    let banner = backend(Some(b"220 ready\r\n")).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("banner", banner.addr);
    {
        let l = w.listener(1, "full", port, L4Protocol::Tcp);
        l.limits.max_connections = 2;
        l.limits.max_connections_per_source = 1;
    }
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut readers = Vec::new();
    for last in [2, 3] {
        let mut s = connect_from(last, port).await;
        assert_eq!(
            read_tag(&mut s, 11).await.as_deref(),
            Some(&b"220 ready\r\n"[..])
        );
        readers.push(s);
    }
    let mut newcomer = connect_from(4, port).await;
    assert!(
        closed_within(&mut newcomer, Duration::from_secs(2))
            .await
            .is_some(),
        "no silent connection to evict: the newcomer is refused"
    );
    for s in &mut readers {
        assert!(echo_roundtrip(s, b"still served").await);
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("full", "listener_full"), 1);
    assert_eq!(m.closed_value("full", "evicted"), 0);
    eventually("l4_refused", Duration::from_secs(5), || {
        audit_count(&log, "l4_refused") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_handshake_slots_admit_eight_per_source() {
    let defaults = fastwaf_gw_model::ir::TlsTimeoutsIr::default();
    assert_eq!(defaults.max_handshakes_per_source, 8);
    assert!(8 * defaults.max_handshakes_per_source < defaults.max_handshakes);
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let c = w.cert("a");
    w.listener(1, "hs", port, L4Protocol::Tls);
    w.terminate(1, vec![c]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut s = connect_from(9, port).await;
        s.write_all(&[0x16]).await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut ninth = connect_from(9, port).await;
    ninth.write_all(&[0x16]).await.unwrap();
    assert!(
        closed_within(&mut ninth, Duration::from_millis(800))
            .await
            .is_some(),
        "the ninth concurrent handshake of one source is refused"
    );
    let mut s = connect_from(10, port).await;
    s.write_all(&[0x16]).await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_millis(300))
            .await
            .is_none(),
        "another source still gets a slot"
    );
    let limited = proxy
        .ctx
        .metrics
        .handshakes
        .get_or_create(&fastwaf_gw_proxy::metrics::l2(
            "listener", "hs", "result", "limited",
        ))
        .get();
    assert_eq!(limited, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_deny_cidr_closes_open_connections_at_apply() {
    let (proxy, log) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut blocked = connect_from(2, port).await;
    let mut kept = connect_from(3, port).await;
    assert!(echo_roundtrip(&mut blocked, b"before").await);
    assert!(echo_roundtrip(&mut kept, b"before").await);
    w.listener_mut(1).limits.deny_cidrs = vec!["127.0.0.2/32".parse().unwrap()];
    w.apply(&proxy).await;
    assert!(
        closed_within(&mut blocked, Duration::from_secs(2))
            .await
            .is_some()
    );
    assert!(echo_roundtrip(&mut kept, b"after").await);
    let m = &proxy.ctx.metrics;
    eventually("denied close", Duration::from_secs(2), || {
        m.closed_value("l", "denied") == 1
    })
    .await;
    let events = log.lock().unwrap().clone();
    assert!(events.iter().any(|e| e.kind == "l4_refused"
        && e.mode == Some("close")
        && e.source == Some("127.0.0.2".parse().unwrap())));
}

#[test]
fn client_certificate_names_are_read_from_the_leaf() {
    let c = fastwaf_gw_proxy::certid::peer_cert(&pem_leaf_der("client3"));
    assert_eq!(c.common_names, ["device3"]);
    assert_eq!(c.dns, ["device3.example.com"]);
    assert_eq!(c.uris, ["spiffe://example.com/device/3"]);
    let c = fastwaf_gw_proxy::certid::peer_cert(&pem_leaf_der("client"));
    assert_eq!(c.common_names, ["device1.example.com"]);
    assert_eq!(c.dns, ["device1.example.com"]);
    assert!(c.uris.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backend_with_tls_is_verified_and_never_reached_without_it() {
    let (proxy, _) = start_proxy();
    let tls = tls_backend("a", b"TLS!").await;
    let plain = backend(Some(b"PLAIN")).await;
    let port = free_port();
    let mut w = World::new();
    let good = w.endpoints("good", tls);
    let bare = w.endpoints("bare", plain.addr);
    let ca = w.client_ca("ca");
    let cert = w.cert("wild");
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    for (id, endpoints, host, name) in [
        (1, good, "good.example.com", "a.example.com"),
        (2, good, "wrong.example.com", "b.example.com"),
        (3, bare, "bare.example.com", "a.example.com"),
    ] {
        w.route(id, RouteKindIr::Tls, &[1], &[(endpoints, 1)], &[host])
            .backends[0]
            .tls = Some(fastwaf_gw_model::http::BackendTlsIr {
            ca,
            hostname: name.into(),
            sans: Vec::new(),
        });
    }
    w.apply(&proxy).await;
    let cfg = client_config(None);

    let mut s = tls_connect(port, "good.example.com", Arc::clone(&cfg))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut s, 4).await.unwrap(), b"TLS!");
    assert!(echo_roundtrip(&mut s, &[7; 100_000]).await);
    for host in ["wrong.example.com", "bare.example.com"] {
        let mut s = tls_connect(port, host, Arc::clone(&cfg)).await.unwrap();
        let _ = s.write_all(b"secret").await;
        assert!(
            read_tag(&mut s, 1).await.is_none_or(|t| t.is_empty()),
            "{host}"
        );
    }
    eventually("upstream_tls label", Duration::from_secs(5), || {
        proxy.ctx.metrics.closed_value("tls", "upstream_tls") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watcher_sees_served_and_refused_connections() {
    use fastwaf_dataplane::live::Received;
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (port, port2) = (free_port(), free_port());
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "tcp", port, L4Protocol::Tcp);
    w.listener(2, "noroute", port2, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    assert!(w.apply(&proxy).await.is_empty());
    let mut watcher = proxy.ctx.http.live().watch().expect("a watcher");
    let mut next = async || {
        let next = tokio::time::timeout(Duration::from_secs(5), watcher.next());
        match next.await.expect("an event in time") {
            Some(Received::Event(e)) => e,
            other => panic!("{other:?}"),
        }
    };

    let mut s = connect(port).await;
    assert!(echo_roundtrip(&mut s, b"hello").await);
    let served = next().await;
    assert_eq!((served.kind, served.action), ("connection", "allow"));
    assert_eq!(served.listener.as_deref(), Some("tcp"));
    let binding = served.binding.as_deref().expect("a route");
    assert!(binding.starts_with("tcproute/"), "{binding}");

    let _refused = connect(port2).await;
    let refused = next().await;
    assert_eq!((refused.kind, refused.action), ("connection", "block"));
    assert_eq!(refused.reason, "no_route");
    assert_eq!(refused.listener.as_deref(), Some("noroute"));
    assert_eq!(refused.client_ip, Some(LOCAL));
}
