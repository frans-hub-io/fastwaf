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
