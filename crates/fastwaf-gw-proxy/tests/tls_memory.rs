#![allow(missing_docs)]

mod common;

use std::sync::Arc;

use common::*;
use fastwaf_gw_model::ListenerId;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::tls::TLS_CONN_RESERVE;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection};

#[global_allocator]
static HEAP: fastwaf_heapstats::Counting = fastwaf_heapstats::Counting;

macro_rules! move_tls {
    ($from:expr, $to:expr) => {{
        let mut wire = Vec::new();
        while $from.wants_write() {
            $from.write_tls(&mut wire).unwrap();
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            $to.read_tls(&mut rd).unwrap();
            $to.process_new_packets().unwrap();
        }
        wire.len()
    }};
}

fn live() -> i64 {
    fastwaf_heapstats::live().0 as i64
}

fn pair(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> (ServerConnection, ClientConnection) {
    let name = ServerName::try_from("a.example.com").unwrap();
    (
        ServerConnection::new(Arc::clone(server)).unwrap(),
        ClientConnection::new(Arc::clone(client), name).unwrap(),
    )
}

fn handshaking(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> ServerConnection {
    let (mut s, mut c) = pair(server, client);
    move_tls!(c, s);
    s
}

fn established(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
    traffic: usize,
) -> ServerConnection {
    use std::io::{Read, Write};
    let (mut s, mut c) = pair(server, client);
    while c.is_handshaking() || s.is_handshaking() || s.wants_write() || c.wants_write() {
        move_tls!(c, s);
        move_tls!(s, c);
    }
    if traffic > 0 {
        let data = vec![7_u8; traffic];
        c.writer().write_all(&data).unwrap();
        move_tls!(c, s);
        let mut got = vec![0_u8; traffic];
        s.reader().read_exact(&mut got).unwrap();
        s.writer().write_all(&data).unwrap();
        move_tls!(s, c);
        c.reader().read_exact(&mut got).unwrap();
    }
    s
}

struct Figures {
    handshake: i64,
    session_idle: i64,
    session_after_traffic: i64,
}

fn measure(server: &Arc<rustls::ServerConfig>, client: &Arc<rustls::ClientConfig>) -> Figures {
    const N: i64 = 256;
    drop(
        (0..32)
            .map(|_| established(server, client, 16 * 1024))
            .collect::<Vec<_>>(),
    );
    let base = live();
    let held: Vec<_> = (0..N).map(|_| handshaking(server, client)).collect();
    let handshake = (live() - base) / N;
    drop(held);
    let base = live();
    let held: Vec<_> = (0..N).map(|_| established(server, client, 0)).collect();
    let session_idle = (live() - base) / N;
    drop(held);
    let base = live();
    let held: Vec<_> = (0..N)
        .map(|_| established(server, client, 16 * 1024))
        .collect();
    let session_after_traffic = (live() - base) / N;
    drop(held);
    Figures {
        handshake,
        session_idle,
        session_after_traffic,
    }
}

struct Resident {
    rss: i64,
    heap: i64,
}

fn resident(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
    keep: &mut Vec<ServerConnection>,
) -> Resident {
    const R: i64 = 2000;
    let rss = || fastwaf_gw_proxy::metrics::anon_resident_memory().unwrap_or(0) as i64;
    let (heap_base, rss_base) = (live(), rss());
    keep.extend((0..R).map(|_| established(server, client, 16 * 1024)));
    Resident {
        rss: (rss() - rss_base) / R,
        heap: (live() - heap_base) / R,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn rustls_share_of_a_tls_connection_fits_the_tls_reserve() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let cert = w.cert("a");
    let ca = w.client_ca("client-ca");
    w.listener(1, "tls", free_port(), L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    w.listener(2, "mtls", free_port(), L4Protocol::Tls);
    w.terminate(2, vec![cert]);
    {
        let tls = w.listener_mut(2).tls.as_mut().unwrap();
        tls.client_ca = Some(ca);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1, 2], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let snap = proxy.ctx.store.load().unwrap();
    let plain = snap.listener(ListenerId(1)).unwrap().tls.clone().unwrap();
    let mutual = snap.listener(ListenerId(2)).unwrap().tls.clone().unwrap();
    drop(snap);
    fastwaf_gw_proxy::budget::disable_transparent_huge_pages();
    let configs = [
        ("server auth", plain, client_config(None)),
        ("mutual", mutual, client_config(Some("client"))),
    ];
    let mut keep = Vec::new();
    let resident: Vec<Resident> = configs
        .iter()
        .map(|(_, server, client)| resident(server, client, &mut keep))
        .collect();
    drop(keep);
    for ((label, server, client), r) in configs.iter().zip(resident) {
        let f = measure(server, client);
        eprintln!(
            "NUMBERS rustls {label}: Rust heap per server connection: handshake (ClientHello processed, flight not yet written) {} B, established idle {} B, established after 16 KiB each way {} B; fresh process, 2000 connections after 16 KiB each way: anonymous RSS {} B and Rust heap {} B per connection (the difference is aws-lc memory outside the Rust heap and allocator overhead); TLS reserve {TLS_CONN_RESERVE} B",
            f.handshake, f.session_idle, f.session_after_traffic, r.rss, r.heap
        );
        assert!(f.handshake <= TLS_CONN_RESERVE as i64);
        assert!(f.session_after_traffic <= TLS_CONN_RESERVE as i64);
        assert!(r.rss <= TLS_CONN_RESERVE as i64);
        assert!(f.session_idle <= f.session_after_traffic);
    }
}
