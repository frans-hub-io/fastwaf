#![allow(missing_docs)]

//! Client certificates on Terminate listeners: the size of the presented chain and what is
//! reserved for it.

mod common;
#[path = "common/pki.rs"]
mod pki;

use common::*;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::metrics::l2;
use fastwaf_gw_proxy::tls::TLS_CONN_RESERVE;
use pki::*;
use rcgen::{KeyPair, PKCS_RSA_SHA256, RsaKeySize};
use rustls::version::{TLS12, TLS13};

const SNI: &str = "a.example.com";

async fn mtls_world(proxy: &fastwaf_gw_proxy::Proxy, port: u16, ca: &ClientPki) -> World {
    let be = backend(None).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    let cert = w.cert("a");
    let ca = ca.add_to(&mut w);
    w.listener(1, "mtls", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(proxy).await;
    w
}

async fn admitted(port: u16, config: std::sync::Arc<rustls::ClientConfig>) -> bool {
    match tls_connect(port, SNI, config).await {
        Ok(mut s) => echo_roundtrip(&mut s, b"hello").await,
        Err(_) => false,
    }
}

fn handshakes(proxy: &fastwaf_gw_proxy::Proxy, result: &str) -> u64 {
    proxy
        .ctx
        .metrics
        .handshakes
        .get_or_create(&l2("listener", "mtls", "result", result))
        .get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_chain_over_the_size_or_count_cap_is_refused_in_the_handshake() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    mtls_world(&proxy, port, &ca).await;
    let client = ca.issue("device", NEVER);
    for v in [&TLS12, &TLS13] {
        assert!(admitted(port, client.config(&[v])).await);
        assert!(
            !admitted(port, client.padded(15, 4096).config(&[v])).await,
            "60 KiB after the leaf"
        );
        assert!(
            !admitted(port, client.padded(8, 16).config(&[v])).await,
            "nine entries"
        );
    }
    assert_eq!(handshakes(&proxy, "cert_chain_too_large"), 4);
    assert_eq!(handshakes(&proxy, "ok"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_rsa_4096_leaf_with_four_intermediates_is_accepted() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_4096).unwrap();
    let ca = ClientPki::with(&key, 4, NEVER);
    mtls_world(&proxy, port, &ca).await;
    let client = ca.issue_for(&key, "device", NEVER);
    eprintln!(
        "NUMBERS client_chain: {} RSA-4096 certificates, {} B",
        client.chain.len(),
        client.chain_bytes()
    );
    for v in [&TLS12, &TLS13] {
        assert!(admitted(port, client.config(&[v])).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_presented_chain_is_reserved_for_the_life_of_the_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    let w = mtls_world(&proxy, port, &ca).await;
    let fixed = u64::from(w.settings.budget.conn_reserve_bytes) + TLS_CONN_RESERVE;
    let client = ca.issue("device", NEVER).padded(3, 4096);
    let config = client.config(&[&TLS13]);
    for attempt in ["full", "resumed"] {
        let mut s = tls_connect(port, SNI, config.clone()).await.unwrap();
        assert!(echo_roundtrip(&mut s, b"hello").await);
        let used = proxy.ctx.budget.used();
        assert!(
            used >= fixed + 2 * client.chain_bytes() as u64,
            "{attempt}: {used} B reserved for a chain of {} B",
            client.chain_bytes()
        );
        assert!(
            used <= fixed + 2 * client.chain_bytes() as u64 + 4096,
            "{attempt}: {used}"
        );
        drop(s);
        eventually("released", std::time::Duration::from_secs(2), || {
            proxy.ctx.budget.used() == 0
        })
        .await;
    }
}
