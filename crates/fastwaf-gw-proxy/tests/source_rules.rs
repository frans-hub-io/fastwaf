//! Rules of a listener on the country and the network of its clients, with a real database.

mod common;

use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr, TlsMode};
use tokio::net::UdpSocket;

const SOON: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_connections_follow_the_rules() {
    let (proxy, log) = start_proxy_with_places();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "tcp", port, L4Protocol::Tcp)
        .limits
        .source_rules = vec![source_rule("home", &["UA"], &[], true)];
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;

    let mut home = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut home, b"home").await);
    let mut away = connect_from(3, port).await;
    assert!(closed_within(&mut away, SOON).await.is_some());
    assert_eq!(proxy.ctx.metrics.connections_value("tcp", "denied"), 1);
    let refused = log
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.kind == "l4_refused")
        .cloned();
    let refused = refused.unwrap();
    assert_eq!(refused.rule.as_deref(), Some("home"));
    assert_eq!(refused.reason.as_deref(), Some("denied"));
    assert_eq!((refused.country, refused.asn), (None, None));

    // A rule that only logs lets the connection through and names what it matched.
    w.listener_mut(1).limits.source_rules = vec![source_rule("hosting", &[], &[64496], false)];
    w.apply(&proxy).await;
    assert!(echo_roundtrip(&mut home, b"still").await);
    let mut logged = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut logged, b"logged").await);
    let mut other = connect_from(3, port).await;
    assert!(echo_roundtrip(&mut other, b"other").await);
    let events: Vec<_> = {
        let log = log.lock().unwrap();
        log.iter()
            .filter(|e| e.kind == "l4_source_rule")
            .cloned()
            .collect()
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule.as_deref(), Some("hosting"));
    assert_eq!(
        events[0].country.map(|c| c.to_string()).as_deref(),
        Some("UA")
    );
    assert_eq!(
        (events[0].asn, events[0].enforced),
        (Some(64496), Some(false))
    );

    // A new rule also closes the open connections it refuses.
    w.listener_mut(1).limits.source_rules = vec![source_rule("hosting", &[], &[64496], true)];
    w.apply(&proxy).await;
    assert!(closed_within(&mut home, SOON).await.is_some());
    assert!(echo_roundtrip(&mut other, b"kept").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_listeners_on_one_port_have_their_own_rules() {
    let (proxy, log) = start_proxy_with_places();
    let (a, b) = (
        tls_backend("a", b"aaa").await,
        tls_backend("b", b"bbb").await,
    );
    let port = free_port();
    let mut w = World::new();
    for (id, name, to) in [(1, "a", a), (2, "b", b)] {
        let host = format!("{name}.example.com");
        w.listener(id, name, port, L4Protocol::Tls).hostname = Some(host.clone());
        w.passthrough(id);
        let to = w.endpoints(name, to);
        w.route(id, RouteKindIr::Tls, &[id], &[(to, 1)], &[&host]);
    }
    assert_eq!(
        w.listener_mut(1).tls.as_ref().unwrap().mode,
        TlsMode::Passthrough
    );
    w.listener_mut(1).limits.source_rules = vec![source_rule("known", &["ZZ"], &[], false)];
    w.listener_mut(2).limits.source_rules = vec![source_rule("home", &["UA"], &[], true)];
    w.apply(&proxy).await;
    // This client is unknown: the first listener serves it, the second does not.
    let mut tls = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut tls, 3).await.unwrap(), b"aaa");
    assert!(
        tls_connect(port, "b.example.com", client_config(None))
            .await
            .is_err()
    );
    assert_eq!(audit_count(&log, "l4_refused"), 1);
    assert_eq!(audit_count(&log, "l4_source_rule"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_sessions_follow_the_rules() {
    let (proxy, log) = start_proxy_with_places();
    let echo = udp_backend(1).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.udp.idle_ms = 60_000;
    let e = w.endpoints("echo", echo);
    w.listener(1, "udp", port, L4Protocol::Udp)
        .limits
        .source_rules = vec![source_rule("home", &["UA"], &[], true)];
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let answered = async |s: &UdpSocket| {
        s.send(b"ping").await.unwrap();
        let mut buf = [0; 16];
        tokio::time::timeout(Duration::from_millis(500), s.recv(&mut buf))
            .await
            .is_ok()
    };
    let from = async |last: u8| {
        let s = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, last), 0))
            .await
            .unwrap();
        s.connect((LOCAL, port)).await.unwrap();
        s
    };
    let (home, away) = (from(2).await, from(3).await);
    assert!(answered(&home).await);
    assert!(!answered(&away).await);
    assert_eq!(audit_count(&log, "l4_refused"), 1);

    w.listener_mut(1).limits.source_rules = vec![source_rule("hosting", &[], &[64496], true)];
    w.apply(&proxy).await;
    eventually("the session is dropped", SOON, || {
        proxy.ctx.metrics.closed_value("udp", "denied") == 1
    })
    .await;
    assert!(!answered(&home).await);
    assert!(answered(&away).await);
}
