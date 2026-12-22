#![allow(missing_docs)]

//! The heap held for a client certificate chain against what is reserved for it. Alone in its
//! binary, because the figures come from the process-wide allocator counters.

mod common;
#[path = "common/pki.rs"]
mod pki;

use std::sync::Arc;

use common::*;
use fastwaf_gw_model::ListenerId;
use fastwaf_gw_model::client_chain::MAX_CLIENT_CHAIN_BYTES;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::tls::{
    CLIENT_AUTH_HANDSHAKE_RESERVE, TLS_CONN_RESERVE, client_chain_reserve,
};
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

fn holding_part_of_a_certificate_message(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> ServerConnection {
    let (mut s, mut c) = pair(server, client);
    move_tls!(c, s);
    move_tls!(s, c);
    let mut wire = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut wire).unwrap();
    }
    assert!(wire.len() > 48 * 1024, "{} B", wire.len());
    let mut rd = &wire[..48 * 1024];
    while !rd.is_empty() {
        s.read_tls(&mut rd).unwrap();
        s.process_new_packets().unwrap();
    }
    assert!(s.is_handshaking());
    s
}

#[tokio::test(flavor = "current_thread")]
async fn a_client_chain_fits_what_is_reserved_for_it() {
    const N: i64 = 64;
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let cert = w.cert("a");
    let pki = pki::ClientPki::new();
    let ca = pki.add_to(&mut w);
    w.listener(1, "mtls", free_port(), L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let snap = proxy.ctx.store.load().unwrap();
    let server = snap.listener(ListenerId(1)).unwrap().tls.clone().unwrap();
    drop(snap);
    let leaf = pki.issue("device", pki::NEVER);
    let largest = leaf.padded(3, (MAX_CLIENT_CHAIN_BYTES - leaf.chain_bytes()) / 3);
    let names = fastwaf_gw_proxy::certid::names_kept(&largest.chain[0]).unwrap();
    let reserved = (TLS_CONN_RESERVE + client_chain_reserve(&largest.chain, names)) as i64;
    let handshake = (TLS_CONN_RESERVE + CLIENT_AUTH_HANDSHAKE_RESERVE) as i64;
    for v in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let client = largest.config(&[v]);
        drop(established(&server, &client, 16 * 1024));
        let base = live();
        let held: Vec<_> = (0..N)
            .map(|_| {
                let s = established(&server, &client, 16 * 1024);
                let copy = s.peer_certificates().unwrap().to_vec();
                assert_eq!(copy.len(), 4);
                (s, copy)
            })
            .collect();
        let per_conn = (live() - base) / N;
        drop(held);
        eprintln!(
            "NUMBERS client_chain {v:?}: {} B chain, both copies and the session after 16 KiB each way {per_conn} B, reserved {reserved} B",
            largest.chain_bytes()
        );
        assert!(
            per_conn <= reserved,
            "{per_conn} B held, {reserved} B reserved"
        );
    }
    let oversized = leaf.padded(15, 4096).config(&[&rustls::version::TLS13]);
    drop(holding_part_of_a_certificate_message(&server, &oversized));
    let base = live();
    let held: Vec<_> = (0..N)
        .map(|_| holding_part_of_a_certificate_message(&server, &oversized))
        .collect();
    let per_conn = (live() - base) / N;
    drop(held);
    eprintln!(
        "NUMBERS client_chain unfinished certificate message: {per_conn} B, reserved during the handshake {handshake} B"
    );
    assert!(
        per_conn <= handshake,
        "{per_conn} B held, {handshake} B reserved"
    );
}
