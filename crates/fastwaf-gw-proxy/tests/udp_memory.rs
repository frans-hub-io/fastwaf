#![allow(missing_docs)]

mod common;

use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::udp::{UDP_SESSION_HEAP, UDP_SESSION_RESERVE};
use tokio::net::UdpSocket;

#[global_allocator]
static HEAP: fastwaf_heapstats::Counting = fastwaf_heapstats::Counting;

fn live() -> i64 {
    fastwaf_heapstats::live().0 as i64
}

async fn round_trip(sockets: &[UdpSocket]) -> usize {
    let mut answered = 0;
    for batch in sockets.chunks(50) {
        for s in batch {
            s.send(b"q").await.unwrap();
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut pending: Vec<&UdpSocket> = batch.iter().collect();
        while !pending.is_empty() && tokio::time::Instant::now() < until {
            let mut buf = [0_u8; 8];
            pending.retain(|s| !matches!(s.try_recv(&mut buf), Ok(1)));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        answered += batch.len() - pending.len();
    }
    answered
}

async fn clients(n: usize, port: u16) -> Vec<UdpSocket> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let s = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        s.connect((LOCAL, port)).await.unwrap();
        out.push(s);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n_udp_sessions_fit_their_reservation_and_the_budget() {
    let (proxy, _) = start_proxy();
    let echo = udp_backend(1).await;
    let port = free_port();
    let warm = 64_usize;
    let n = 1000_usize;
    let mut w = World::new();
    w.settings.udp.max_sessions = 4000;
    w.settings.udp.max_sessions_per_source = 4000;
    w.settings.udp.max_unconfirmed_sessions = Some(4000);
    w.settings.budget.pod_bytes = Some((warm + n) as u64 * UDP_SESSION_RESERVE);
    let e = w.endpoints("echo", echo);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;

    let first = clients(warm, port).await;
    let answered = round_trip(&first).await;
    assert_eq!(answered, warm, "{}", proxy.ctx.metrics.render());
    let rest = clients(n, port).await;
    let extra = clients(1, port).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = live();
    let answered = round_trip(&rest).await;
    assert_eq!(answered, n, "{}", proxy.ctx.metrics.render());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let per_session = (live() - before) / n as i64;
    let used = proxy.ctx.budget.used();
    eprintln!(
        "NUMBERS udp_memory: {n} sessions, heap {per_session} B per session (bound {UDP_SESSION_HEAP} B), reserved {} B per session, budget used {used} of {} B",
        UDP_SESSION_RESERVE,
        proxy.ctx.budget.limit()
    );
    assert!(
        per_session <= UDP_SESSION_HEAP as i64,
        "{per_session} B of heap per UDP session"
    );
    assert_eq!(used, (warm + n) as u64 * UDP_SESSION_RESERVE);
    assert!(used <= proxy.ctx.budget.limit());
    assert_eq!(
        round_trip(&extra).await,
        1,
        "session N+1 replaces the oldest unconfirmed one"
    );
    eventually("udp", Duration::from_secs(5), || {
        proxy.ctx.metrics.closed_value("udp", "evicted") == 1
    })
    .await;
    assert_eq!(
        proxy.ctx.budget.used(),
        (warm + n) as u64 * UDP_SESSION_RESERVE
    );
}
