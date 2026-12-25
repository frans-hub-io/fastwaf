#![allow(missing_docs)]

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::forward::{LARGE_BUF, SMALL_BUF};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RESERVE: u64 = 32 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_budget_n_fit_and_n_plus_one_is_refused() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.budget.pod_bytes = Some(10 * RESERVE);
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut held = Vec::new();
    for i in 0..10 {
        let mut s = connect(port).await;
        assert!(echo_roundtrip(&mut s, format!("conn {i}").as_bytes()).await);
        held.push(s);
    }
    assert_eq!(proxy.ctx.budget.used(), 10 * RESERVE);
    let mut extra = connect(port).await;
    assert!(
        closed_within(&mut extra, Duration::from_secs(2))
            .await
            .is_some(),
        "N+1 refused right after accept"
    );
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("l", "admission"), 1);
    assert_eq!(
        m.admission_refused
            .get_or_create(&fastwaf_gw_proxy::metrics::l1("listener", "l"))
            .get(),
        1
    );
    drop(held.pop());
    eventually("reservation released", Duration::from_secs(2), || {
        proxy.ctx.budget.used() == 9 * RESERVE
    })
    .await;
    let mut again = connect(port).await;
    assert!(echo_roundtrip(&mut again, b"room again").await);
    eprintln!(
        "NUMBERS admission: budget {} B, reserve {} B, admitted 10, refused the 11th",
        10 * RESERVE,
        RESERVE
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_transfer_grows_buffers_within_the_budget() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut s = connect(port).await;
    let data = vec![3_u8; 16 << 20];
    let started = Instant::now();
    let (mut r, mut wr) = s.split();
    let send = async {
        wr.write_all(&data).await.unwrap();
    };
    let recv = async {
        let mut got = vec![0_u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let (_, got) = tokio::join!(send, recv);
    let elapsed = started.elapsed();
    assert_eq!(got.len(), data.len());
    let conn = proxy.ctx.conns.all().pop().unwrap();
    let peak = conn.buffered_peak();
    let bound = 2 * LARGE_BUF as u64;
    eprintln!(
        "NUMBERS bulk: 16 MiB echoed in {} ms ({:.0} MiB/s each way, debug build); peak live accounting {peak} B, bound {bound} B; reserved now {} B",
        elapsed.as_millis(),
        16.0 / elapsed.as_secs_f64(),
        proxy.ctx.budget.used()
    );
    assert!(peak <= bound, "GW-9: {peak} > {bound}");
    assert!(proxy.ctx.budget.used() <= RESERVE + 2 * (LARGE_BUF - SMALL_BUF) as u64);
    drop(s);
    eventually("released", Duration::from_secs(2), || {
        proxy.ctx.budget.used() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tight_budget_keeps_small_buffers_and_never_overshoots() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    w.settings.budget.pod_bytes = Some(RESERVE + 16 * 1024);
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut s = connect(port).await;
    let data = vec![9_u8; 2 << 20];
    let (mut r, mut wr) = s.split();
    let budget = proxy.ctx.budget.clone();
    let max_used = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mu = max_used.clone();
    let probe = tokio::spawn(async move {
        for _ in 0..400 {
            mu.fetch_max(budget.used(), Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let send = async { wr.write_all(&data).await.unwrap() };
    let recv = async {
        let mut got = vec![0_u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
    };
    tokio::join!(send, recv);
    probe.abort();
    let peak = proxy.ctx.conns.all()[0].buffered_peak();
    eprintln!(
        "NUMBERS tight_budget: limit {} B, max reserved seen {} B, 2 MiB echoed with peak live accounting {peak} B",
        RESERVE + 16 * 1024,
        max_used.load(Ordering::SeqCst)
    );
    assert!(max_used.load(Ordering::SeqCst) <= RESERVE + 16 * 1024);
    assert!(peak <= 2 * SMALL_BUF as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn slow_readers_are_bounded_and_closed_as_stalled() {
    let (proxy, _) = start_proxy();
    let (fire, written) = firehose().await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("fire", fire);
    let l = w.listener(1, "l", port, L4Protocol::Tcp);
    l.limits.write_stall_ms = 1000;
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let rss_before = fastwaf_gw_proxy::metrics::resident_memory().unwrap_or(0);
    let n = 20;
    let mut stalled = Vec::new();
    for _ in 0..n {
        let s = connect(port).await;
        s.set_nodelay(true).unwrap();
        stalled.push(s);
    }
    eventually("every client is accepted", Duration::from_secs(1), || {
        proxy.ctx.metrics.connections_value("l", "accepted") == n as u64
    })
    .await;
    let started = Instant::now();
    let mut max_reserved = 0;
    let mut max_live = 0;
    while !proxy.ctx.conns.is_empty() && started.elapsed() < Duration::from_secs(20) {
        max_reserved = max_reserved.max(proxy.ctx.budget.used());
        max_live = max_live.max(
            proxy
                .ctx
                .conns
                .all()
                .iter()
                .map(|c| c.buffered())
                .max()
                .unwrap_or(0),
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let took = started.elapsed();
    let rss_after = fastwaf_gw_proxy::metrics::resident_memory().unwrap_or(0);
    let peak = proxy.ctx.conns.peak_buffered();
    let per_conn_bound = RESERVE + 2 * LARGE_BUF as u64;
    eprintln!(
        "NUMBERS slow_reader: {n} clients that never read; backend wrote {} KiB in total before the stall (kernel buffers); all closed as stalled after {} ms (writeStallMs 1000); peak live accounting per connection {peak} B (bound {} B); max live {max_live} B; max reserved {max_reserved} B for {n} connections ({} B each, GW-9 bound {per_conn_bound} B); RSS before {} KiB, after {} KiB",
        written.load(Ordering::SeqCst) / 1024,
        took.as_millis(),
        2 * LARGE_BUF,
        max_reserved / n as u64,
        rss_before / 1024,
        rss_after / 1024
    );
    assert_eq!(proxy.ctx.conns.len(), 0);
    assert_eq!(proxy.ctx.metrics.closed_value("l", "stalled"), n as u64);
    assert!(peak <= 2 * LARGE_BUF as u64);
    assert!(max_reserved <= n as u64 * per_conn_bound);
    assert!(took < Duration::from_secs(10));
    for s in &stalled {
        let e = s.take_error().unwrap().expect("reset, not closed in order");
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminate_connections_reserve_the_rustls_share() {
    use fastwaf_gw_proxy::tls::TLS_CONN_RESERVE;
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let (tls_port, tcp_port) = (free_port(), free_port());
    let mut w = World::new();
    w.settings.budget.pod_bytes = Some(RESERVE + TLS_CONN_RESERVE - 1);
    let e = w.endpoints("echo", be.addr);
    let cert = w.cert("a");
    w.listener(1, "tls", tls_port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    w.listener(2, "tcp", tcp_port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let refused = tls_connect(tls_port, "a.example.com", client_config(None)).await;
    assert!(refused.is_err(), "no budget for the rustls share");
    let m = &proxy.ctx.metrics;
    eventually("admission close", Duration::from_secs(2), || {
        m.closed_value("tls", "admission") == 1
    })
    .await;
    let mut plain = connect(tcp_port).await;
    assert!(echo_roundtrip(&mut plain, b"plain fits").await);
    drop(plain);
    eventually("plain closed", Duration::from_secs(2), || {
        proxy.ctx.budget.used() == 0
    })
    .await;

    w.settings.budget.pod_bytes = Some(RESERVE + TLS_CONN_RESERVE);
    w.apply(&proxy).await;
    let mut tls = tls_connect(tls_port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut tls, b"fits").await);
    assert_eq!(proxy.ctx.budget.used(), RESERVE + TLS_CONN_RESERVE);
    drop(tls);
    eventually("released", Duration::from_secs(2), || {
        proxy.ctx.budget.used() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_connection_returns_its_grown_buffers() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "l", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut s = connect(port).await;
    assert!(echo_roundtrip(&mut s, &[7; SMALL_BUF]).await);
    assert!(proxy.ctx.budget.used() > RESERVE, "a full read grows");
    eventually("the growth is returned", Duration::from_secs(8), || {
        proxy.ctx.budget.used() == RESERVE
    })
    .await;
    assert_eq!(proxy.ctx.conns.capacity_totals().0, 2 * SMALL_BUF as u64);
    assert!(echo_roundtrip(&mut s, &[7; 3 * SMALL_BUF]).await);
}
