#![allow(missing_docs)]

//! What is left of a connection once both sides are done: it stays counted until the peer has
//! taken the data the proxy sent, or is reset.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, ListenerLimitsIr, RouteKindIr};
use fastwaf_gw_proxy::Proxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const RESERVE: u64 = 32 * 1024;
const PAGE: usize = 20_000;

/// A backend that answers the first bytes with `size` bytes and closes.
async fn pages(size: usize) -> SocketAddr {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0_u8; 64];
                if s.read(&mut request).await.is_ok() {
                    let _ = s.write_all(&vec![7_u8; size]).await;
                }
            });
        }
    });
    addr
}

async fn world(proxy: &Proxy, be: SocketAddr, limits: impl Fn(&mut ListenerLimitsIr)) -> u16 {
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("be", be);
    let l = w.listener(1, "tcp", port, L4Protocol::Tcp);
    l.limits.write_stall_ms = 1_500;
    limits(&mut l.limits);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
    port
}

/// A client with a small receive window that asks for a page.
async fn ask(port: u16, fin: bool) -> TcpStream {
    let sock = TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4_096).unwrap();
    let mut s = sock.connect((LOCAL, port).into()).await.unwrap();
    s.write_all(b"GET").await.unwrap();
    if fin {
        s.shutdown().await.unwrap();
    }
    s
}

/// The sockets with local port `port` that no process holds and that have unsent data.
fn leftovers(port: u16) -> usize {
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let local = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f[1].ends_with(&local) && f[9] == "0" && !f[4].starts_with("00000000"))
        .count()
}

fn was_reset(s: &TcpStream) -> bool {
    matches!(s.take_error(), Ok(Some(e)) if e.kind() == std::io::ErrorKind::ConnectionReset)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_never_reads_keeps_its_slot_until_it_is_reset() {
    for fin in [true, false] {
        let (proxy, _) = start_proxy();
        let port = world(&proxy, pages(PAGE).await, |l| {
            if !fin {
                l.idle_timeout_ms = 300;
            }
        })
        .await;
        let s = ask(port, fin).await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(leftovers(port), 0, "fin {fin}: nothing is uncounted");
        assert_eq!(proxy.ctx.conns.len(), 1, "fin {fin}: it holds its slot");
        assert_eq!(proxy.ctx.budget.used(), RESERVE, "fin {fin}");
        let m = &proxy.ctx.metrics;
        eventually("the reset", Duration::from_secs(5), || {
            m.closed_value("tcp", "stalled") == 1
        })
        .await;
        eventually("the end", Duration::from_secs(1), || {
            proxy.ctx.conns.is_empty() && proxy.ctx.budget.used() == 0
        })
        .await;
        assert!(was_reset(&s), "fin {fin}");
        assert_eq!(leftovers(port), 0, "fin {fin}");
        assert_eq!(m.closed_total("tcp"), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finished_connections_with_unread_data_count_for_their_source() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, pages(PAGE).await, |l| {
        l.max_connections_per_source = 3;
        l.write_stall_ms = 5_000;
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(ask(port, true).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut more = connect(port).await;
    assert!(
        closed_within(&mut more, Duration::from_secs(2))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("tcp", "source_full"), 1);
    held.clear();
    eventually("the clients are gone", Duration::from_secs(3), || {
        proxy.ctx.conns.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_probe_the_connection_stays_counted_until_the_peer_closes_or_is_reset() {
    let (proxy, _) = start_proxy();
    proxy.ctx.conns.probe.turn_off();
    let port = world(&proxy, pages(PAGE).await, |_| {}).await;
    let m = &proxy.ctx.metrics;
    for _ in 0..5 {
        let mut s = connect(port).await;
        s.write_all(b"GET").await.unwrap();
        let mut page = Vec::new();
        s.read_to_end(&mut page).await.unwrap();
        assert_eq!(page.len(), PAGE);
        drop(s);
        eventually("the end", Duration::from_secs(1), || {
            proxy.ctx.conns.is_empty()
        })
        .await;
    }
    assert_eq!(m.closed_value("tcp", "stalled"), 0);
    let mut s = ask(port, true).await;
    let start = Instant::now();
    let mut byte = [0_u8; 1];
    while !was_reset(&s) && start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if start.elapsed() < Duration::from_millis(1_000) {
            assert_eq!(proxy.ctx.conns.len(), 1, "it holds its slot");
            assert_eq!(proxy.ctx.budget.used(), RESERVE);
        }
        if s.read(&mut byte).await.is_err() {
            break;
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "reading a little does not keep it"
    );
    eventually("the end", Duration::from_secs(1), || {
        proxy.ctx.conns.is_empty() && proxy.ctx.budget.used() == 0
    })
    .await;
    assert_eq!(m.closed_value("tcp", "stalled"), 1);
    assert_eq!(leftovers(port), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_reads_gets_all_and_an_orderly_close_at_once() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, pages(PAGE).await, |_| {}).await;
    for fin in [true, false] {
        for _ in 0..20 {
            let start = Instant::now();
            let mut s = connect(port).await;
            s.write_all(b"GET").await.unwrap();
            if fin {
                s.shutdown().await.unwrap();
            }
            let mut page = Vec::new();
            s.read_to_end(&mut page).await.unwrap();
            assert_eq!(page.len(), PAGE);
            assert!(s.take_error().unwrap().is_none());
            drop(s);
            eventually("the end", Duration::from_secs(1), || {
                proxy.ctx.conns.is_empty()
            })
            .await;
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("tcp", "stalled"), 0);
    assert_eq!(m.closed_total("tcp"), 40);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_client_gets_the_whole_answer() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, pages(PAGE).await, |l| l.write_stall_ms = 1_000).await;
    let mut s = ask(port, true).await;
    let start = Instant::now();
    let mut got = 0;
    let mut buf = [0_u8; 1_000];
    loop {
        tokio::time::sleep(Duration::from_millis(125)).await;
        match s.read(&mut buf).await.expect("no reset") {
            0 => break,
            n => got += n,
        }
    }
    assert_eq!(got, PAGE);
    assert!(start.elapsed() > Duration::from_millis(2_000));
    eventually("the end", Duration::from_secs(2), || {
        proxy.ctx.conns.is_empty()
    })
    .await;
    assert_eq!(proxy.ctx.metrics.closed_value("tcp", "stalled"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_connection_makes_room_first() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, pages(PAGE).await, |l| {
        l.max_connections = 2;
        l.max_connections_per_source = 2;
        l.write_stall_ms = 20_000;
    })
    .await;
    let mut silent = connect_from(3, port).await;
    let left = ask(port, true).await;
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let mut s = connect_from(2, port).await;
    s.write_all(b"GET").await.unwrap();
    let mut page = Vec::new();
    s.read_to_end(&mut page).await.unwrap();
    assert_eq!(page.len(), PAGE);
    assert!(was_reset(&left));
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_value("tcp", "evicted"), 1);
    silent.write_all(b"GET").await.unwrap();
    page.clear();
    silent.read_to_end(&mut page).await.unwrap();
    assert_eq!(page.len(), PAGE, "the silent one stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_that_never_reads_is_reset_too() {
    let (proxy, _) = start_proxy();
    let sock = TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4_096).unwrap();
    sock.bind((LOCAL, 0).into()).unwrap();
    let be = sock.local_addr().unwrap();
    let l = sock.listen(1).unwrap();
    let port = world(&proxy, be, |_| {}).await;
    let mut s = connect(port).await;
    let (mut backend, _) = l.accept().await.unwrap();
    backend.shutdown().await.unwrap();
    s.write_all(&vec![7_u8; PAGE]).await.unwrap();
    s.shutdown().await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(1))
            .await
            .is_some()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(proxy.ctx.conns.len(), 1);
    eventually("the end", Duration::from_secs(5), || {
        proxy.ctx.conns.is_empty()
    })
    .await;
    assert!(was_reset(&backend));
    eventually("tcp", Duration::from_secs(5), || {
        proxy.ctx.metrics.closed_value("tcp", "stalled") == 1
    })
    .await;
}
