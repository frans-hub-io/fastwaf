#![allow(missing_docs)]

//! The memory guard over real sockets, with injected cgroup files.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::Proxy;
use fastwaf_gw_proxy::memguard::{self, TICK};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const MIB: u64 = 1024 * 1024;
const GROWN: u64 = 32 * 1024 + 60 * 1024;

/// Cgroup files of a container with a limit of 100 MiB.
struct Cgroup(PathBuf);

impl Cgroup {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "memguard-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Cgroup(dir);
        c.write("memory.max", &(100 * MIB).to_string());
        c.write("memory.stat", "anon 0\nactive_file 0\ninactive_file 0\n");
        c.usage(10);
        c
    }

    fn write(&self, name: &str, text: &str) {
        let tmp = self.0.join("tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, self.0.join(name)).unwrap();
    }

    fn usage(&self, mib: u64) {
        self.write("memory.current", &(mib * MIB).to_string());
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn guard(proxy: &Proxy, cgroup: &Cgroup) {
    tokio::spawn(memguard::run(Arc::clone(&proxy.ctx), cgroup.0.clone()));
}

async fn state(proxy: &Proxy, want: i64) {
    eventually("memory guard state", Duration::from_secs(3), || {
        proxy.ctx.metrics.memory_guard_state.get() == want
    })
    .await;
}

async fn world(proxy: &Proxy, be: std::net::SocketAddr, idle_ms: u32) -> u16 {
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("be", be);
    let l = w.listener(1, "tcp", port, L4Protocol::Tcp);
    l.limits.max_connections_per_source = 1_000;
    l.limits.idle_timeout_ms = idle_ms;
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    // The injected use is far more than the buffers of a few connections. A listener with large
    // ones makes the guard accept it as theirs.
    let large = w.listener(2, "large", free_port(), L4Protocol::Tcp);
    large.limits.socket_buffer_bytes = Some(fastwaf_gw_model::ir::MAX_SOCKET_BUFFER_BYTES);
    w.apply(proxy).await;
    port
}

/// A client of a backend that always has data, that reads nothing.
async fn stuck(last: u8, port: u16) -> TcpStream {
    let mut s = connect_from(last, port).await;
    s.write_all(b"x").await.unwrap();
    s
}

/// Sends `size` bytes and reads them back.
async fn bulk(s: &mut TcpStream, size: usize) {
    let (mut r, mut w) = s.split();
    let data = vec![7_u8; size];
    let mut back = vec![0_u8; size];
    let (a, b) = tokio::join!(w.write_all(&data), r.read_exact(&mut back));
    a.unwrap();
    b.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buffers_do_not_grow_from_the_first_mark_until_memory_is_free_again() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 4_000).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    state(&proxy, 0).await;
    let mut s = connect_from(2, port).await;
    cgroup.usage(82);
    state(&proxy, 1).await;
    bulk(&mut s, 4 * 1024 * 1024).await;
    assert_eq!(proxy.ctx.budget.used(), 32 * 1024, "no larger buffer");
    cgroup.usage(77);
    tokio::time::sleep(3 * TICK).await;
    assert_eq!(proxy.ctx.metrics.memory_guard_state.get(), 1, "hysteresis");
    cgroup.usage(70);
    state(&proxy, 0).await;
    bulk(&mut s, 4 * 1024 * 1024).await;
    assert!(proxy.ctx.budget.used() >= GROWN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_the_first_mark_a_newcomer_makes_room_or_is_refused() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 4_000).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    let mut held = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut held, b"hello").await);
    cgroup.usage(82);
    state(&proxy, 1).await;
    let mut refused = connect_from(3, port).await;
    assert!(
        closed_within(&mut refused, Duration::from_secs(2))
            .await
            .is_some()
    );
    let m = &proxy.ctx.metrics;
    assert_eq!(m.connections_value("tcp", "admission"), 1);
    assert!(echo_roundtrip(&mut held, b"still here").await);
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    let mut newcomer = connect_from(3, port).await;
    assert!(echo_roundtrip(&mut newcomer, b"in its place").await);
    eventually("the idle one is closed", Duration::from_secs(2), || {
        m.closed_value("tcp", "evicted_idle") == 1
    })
    .await;
    assert!(was_reset(&held), "nothing of it stays in the kernel");
    assert_eq!(m.closed_value("tcp", "memory"), 0);
    cgroup.usage(70);
    state(&proxy, 0).await;
    let mut more = connect_from(4, port).await;
    assert!(echo_roundtrip(&mut more, b"free again").await);
    assert!(echo_roundtrip(&mut newcomer, b"both").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_the_first_mark_a_udp_session_is_refused() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", udp_backend(1).await);
    w.listener(1, "udp", port, L4Protocol::Udp);
    w.route(1, RouteKindIr::Udp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    cgroup.usage(82);
    state(&proxy, 1).await;
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    client.connect((LOCAL, port)).await.unwrap();
    client.send(b"hello").await.unwrap();
    let m = &proxy.ctx.metrics;
    eventually("refused", Duration::from_secs(2), || {
        m.connections_value("udp", "admission") == 1
    })
    .await;
    cgroup.usage(70);
    state(&proxy, 0).await;
    client.send(b"hello").await.unwrap();
    let mut buf = [0_u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello");
}

/// Whether the socket was reset. An orderly close leaves no error, and the data the proxy could
/// not send stays in the kernel.
fn was_reset(s: &TcpStream) -> bool {
    matches!(s.take_error(), Ok(Some(e)) if e.kind() == std::io::ErrorKind::ConnectionReset)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_the_second_mark_slow_readers_are_reset_and_an_active_client_stays() {
    let (proxy, log) = start_proxy();
    let (be, _) = firehose().await;
    let port = world(&proxy, be, 60_000).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    let mut reader = stuck(2, port).await;
    let bytes = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let (count, stop) = (Arc::clone(&bytes), Arc::clone(&done));
    let active = tokio::spawn(async move {
        let mut buf = vec![0_u8; 65_536];
        while !stop.load(Ordering::Acquire) {
            let n = reader
                .read(&mut buf)
                .await
                .expect("the active client stays");
            assert!(n > 0, "the active client stays");
            count.fetch_add(n, Ordering::AcqRel);
        }
    });
    let single = stuck(3, port).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut slow = Vec::new();
    for _ in 0..8 {
        slow.push(stuck(4, port).await);
    }
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let m = &proxy.ctx.metrics;
    assert_eq!(m.closed_total("tcp"), 0);

    cgroup.usage(88);
    eventually("one is closed", Duration::from_secs(3), || {
        m.closed_value("tcp", "memory") == 1
    })
    .await;
    cgroup.usage(70);
    state(&proxy, 0).await;
    assert_eq!(m.closed_value("tcp", "memory"), 1, "8 MiB of 8.8 each");
    assert_eq!(
        slow.iter().filter(|s| was_reset(s)).count(),
        1,
        "one of the largest source"
    );

    cgroup.usage(88);
    eventually("every slow reader", Duration::from_secs(20), || {
        m.closed_value("tcp", "memory") == 9
    })
    .await;
    assert_eq!(slow.iter().filter(|s| was_reset(s)).count(), 7);
    assert!(was_reset(&single));
    eventually("l4_evicted", Duration::from_secs(5), || {
        audit_count(&log, "l4_evicted") == 9
    })
    .await;
    let before = bytes.load(Ordering::Acquire);
    cgroup.usage(79);
    state(&proxy, 1).await;
    eventually("the active client reads on", Duration::from_secs(2), || {
        bytes.load(Ordering::Acquire) > before + 1_000_000
    })
    .await;
    assert_eq!(m.closed_total("tcp"), 9, "only the slow readers");
    done.store(true, Ordering::Release);
    active.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_readable_files_the_guard_is_off() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 4_000).await;
    let cgroup = Cgroup::new();
    cgroup.write("memory.max", "max");
    cgroup.usage(99);
    guard(&proxy, &cgroup);
    state(&proxy, -1).await;
    let mut s = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut s, b"hello").await);
    cgroup.write("memory.max", &(100 * MIB).to_string());
    cgroup.usage(82);
    state(&proxy, 1).await;
    std::fs::remove_file(cgroup.0.join("memory.current")).unwrap();
    state(&proxy, -1).await;
    let mut more = connect_from(3, port).await;
    assert!(echo_roundtrip(&mut more, b"no longer held").await);
    assert_eq!(proxy.ctx.metrics.closed_total("tcp"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_with_many_connections_pay_before_single_quiet_clients() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 60_000).await;
    let mut quiet = Vec::new();
    for source in 100..200 {
        quiet.push(connect_from(source, port).await);
    }
    let done = Arc::new(AtomicBool::new(false));
    let mut busy = Vec::new();
    for source in [2, 3] {
        for _ in 0..100 {
            let mut s = connect_from(source, port).await;
            assert!(echo_roundtrip(&mut s, b"x").await);
            let stop = Arc::clone(&done);
            busy.push(tokio::spawn(async move {
                while !stop.load(Ordering::Acquire) && echo_roundtrip(&mut s, b"x").await {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }));
        }
    }
    let open = |crowd: bool| {
        let all = proxy.ctx.conns.all();
        all.iter()
            .filter(|c| c.source < std::net::IpAddr::from([127, 0, 0, 100]))
            .count()
            .abs_diff(if crowd { 0 } else { all.len() })
    };
    assert_eq!((open(false), open(true)), (100, 200));
    let cgroup = Cgroup::new();
    let usage = |crowd: usize| {
        cgroup.write(
            "memory.current",
            &(60 * MIB + crowd as u64 * 145 * 1024).to_string(),
        );
    };
    usage(200);
    guard(&proxy, &cgroup);
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        usage(open(true));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(open(false), 100, "the single clients stay");
    let left = open(true);
    assert!((100..200).contains(&left), "{left} of the crowd are left");
    assert_eq!(
        proxy.ctx.metrics.memory_guard_state.get(),
        1,
        "below the second mark the guard only holds"
    );
    done.store(true, Ordering::Release);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_is_served_although_the_heap_alone_is_above_the_second_mark() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 4_000).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    eventually("the first reading", Duration::from_secs(3), || {
        let usage = fastwaf_gw_proxy::metrics::l1("kind", "usage");
        let gauge = &proxy.ctx.metrics.memory_guard_bytes;
        gauge.get_or_create(&usage).get() > 0
    })
    .await;
    let heap = 88 * MIB;
    cgroup.write(
        "memory.stat",
        &format!("anon {heap}\nactive_file 0\ninactive_file 0\n"),
    );
    cgroup.usage(88);
    eventually("the guard acts", Duration::from_secs(3), || {
        proxy.ctx.metrics.memory_guard_state.get() > 0
    })
    .await;
    let mut s = connect_from(2, port).await;
    assert!(echo_roundtrip(&mut s, b"hello").await);
    tokio::time::sleep(4 * TICK).await;
    assert!(echo_roundtrip(&mut s, b"still here").await);
    assert_eq!(proxy.ctx.metrics.memory_guard_state.get(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_reading_does_not_end_the_hold() {
    let (proxy, _) = start_proxy();
    let port = world(&proxy, backend(None).await.addr, 4_000).await;
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    cgroup.usage(82);
    state(&proxy, 1).await;
    loop {
        let start = std::time::Instant::now();
        std::fs::remove_file(cgroup.0.join("memory.current")).unwrap();
        tokio::time::sleep(TICK + TICK / 2).await;
        let state = proxy.ctx.metrics.memory_guard_state.get();
        let mut refused = connect_from(2, port).await;
        let closed = closed_within(&mut refused, TICK).await.is_some();
        cgroup.usage(82);
        if start.elapsed() < 3 * TICK + TICK / 2 {
            assert_eq!((state, closed), (1, true));
            break;
        }
        tokio::time::sleep(2 * TICK).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_that_a_few_connections_cannot_hold_does_not_close_them() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("be", backend(None).await.addr);
    w.listener(1, "tcp", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let mut open = Vec::new();
    for _ in 0..30 {
        let mut s = connect_from(2, port).await;
        assert!(echo_roundtrip(&mut s, b"hello").await);
        open.push(s);
    }
    let cgroup = Cgroup::new();
    guard(&proxy, &cgroup);
    cgroup.usage(95);
    state(&proxy, 1).await;
    tokio::time::sleep(6 * TICK).await;
    for s in &mut open {
        assert!(echo_roundtrip(s, b"still here").await);
    }
    assert_eq!(proxy.ctx.metrics.closed_total("tcp"), 0);
}
