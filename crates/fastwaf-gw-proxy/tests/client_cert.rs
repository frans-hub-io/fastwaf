#![allow(missing_docs)]

//! Client certificates on Terminate listeners: the size of the presented chain, what is
//! reserved for it, and the end of access when the certificate expires.

mod common;
#[path = "common/pki.rs"]
mod pki;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use fastwaf_gw_model::ir::{ClientAuth, L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::metrics::l2;
use fastwaf_gw_proxy::tls::{CLIENT_CHAIN_INCLUDED, TLS_CONN_RESERVE};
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

async fn admitted(port: u16, config: Arc<rustls::ClientConfig>) -> bool {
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
    eventually("cert_chain_too_large", Duration::from_secs(5), || {
        handshakes(&proxy, "cert_chain_too_large") == 4
    })
    .await;
    eventually("ok", Duration::from_secs(5), || {
        handshakes(&proxy, "ok") == 2
    })
    .await;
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
    let small = ca.issue("device", NEVER);
    let large = small.padded(3, 4096);
    for (client, extra) in [
        (&small, 0),
        (
            &large,
            2 * large.chain_bytes() as u64 - CLIENT_CHAIN_INCLUDED,
        ),
    ] {
        let config = client.config(&[&TLS13]);
        for attempt in ["full", "resumed"] {
            let mut s = tls_connect(port, SNI, config.clone()).await.unwrap();
            assert!(echo_roundtrip(&mut s, b"hello").await);
            let used = proxy.ctx.budget.used();
            assert!(
                (fixed + extra..=fixed + extra + 256).contains(&used),
                "{attempt}: {used} B reserved for a chain of {} B",
                client.chain_bytes()
            );
            drop(s);
            eventually("released", Duration::from_secs(2), || {
                proxy.ctx.budget.used() == 0
            })
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_certificate_with_too_many_names_is_refused_and_the_rest_is_reserved() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    let w = mtls_world(&proxy, port, &ca).await;
    let names = |n: usize, pad: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("{}n{i}.example.com", "x".repeat(pad)))
            .collect()
    };
    let key = KeyPair::generate().unwrap();
    let many = ca.issue_named(&key, "device", &names(300, 0), NEVER);
    let long = ca.issue_named(&key, "device", &names(180, 40), NEVER);
    assert!(many.chain_bytes() < 16 * 1024 && long.chain_bytes() < 16 * 1024);
    for v in [&TLS12, &TLS13] {
        assert!(!admitted(port, many.config(&[v])).await, "300 names");
        assert!(!admitted(port, long.config(&[v])).await, "over 8 KiB");
    }
    eventually("cert_names_too_many", Duration::from_secs(5), || {
        handshakes(&proxy, "cert_names_too_many") == 4
    })
    .await;
    assert_eq!(handshakes(&proxy, "ok"), 0);
    let client = ca.issue_named(&key, "device", &names(200, 0), NEVER);
    let fixed = u64::from(w.settings.budget.conn_reserve_bytes) + TLS_CONN_RESERVE;
    let chain = 2 * client.chain_bytes() as u64 - CLIENT_CHAIN_INCLUDED;
    let mut s = tls_connect(port, SNI, client.config(&[&TLS13]))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut s, b"hello").await);
    let used = proxy.ctx.budget.used();
    let bytes: usize = names(200, 0).iter().map(String::len).sum();
    assert!(
        used >= fixed + chain + 2 * bytes as u64,
        "{used} B reserved with {bytes} B of names"
    );
}

/// Sleeps until `not_after` (unix seconds) is in the past.
async fn past(not_after: u64) {
    while now_s() <= not_after {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn closed(proxy: &fastwaf_gw_proxy::Proxy, reason: &str) -> u64 {
    proxy.ctx.metrics.closed_value("mtls", reason)
}

fn kind(s: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> rustls::HandshakeKind {
    s.get_ref().1.handshake_kind().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_client_certificate_does_not_resume() {
    let (proxy, log) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    mtls_world(&proxy, port, &ca).await;
    let until = now_s() + 3;
    let client = ca.issue("device", until);
    let configs = [client.config(&[&TLS12]), client.config(&[&TLS13])];
    for config in &configs {
        assert!(admitted(port, Arc::clone(config)).await);
        let mut s = tls_connect(port, SNI, Arc::clone(config)).await.unwrap();
        assert_eq!(kind(&s), rustls::HandshakeKind::Resumed);
        assert!(
            echo_roundtrip(&mut s, b"valid").await,
            "a valid certificate resumes"
        );
    }
    past(until).await;
    for config in &configs {
        assert!(!admitted(port, Arc::clone(config)).await);
    }
    eventually("closes counted", Duration::from_secs(2), || {
        closed(&proxy, "client_cert_expired") == 2
    })
    .await;
    eventually("expired", Duration::from_secs(5), || {
        handshakes(&proxy, "expired") == 2
    })
    .await;
    eventually("client_cert_expired", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_expired") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_with_an_expired_intermediate_does_not_resume() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let until = now_s() + 3;
    let ca = ClientPki::with(&KeyPair::generate().unwrap(), 1, until);
    mtls_world(&proxy, port, &ca).await;
    let config = ca.issue("device", NEVER).config(&[&TLS13]);
    assert!(admitted(port, Arc::clone(&config)).await);
    past(until).await;
    assert!(!admitted(port, config).await);
    eventually("close counted", Duration::from_secs(2), || {
        closed(&proxy, "client_cert") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_connection_closes_when_its_client_certificate_expires() {
    let (proxy, log) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    let mut w = mtls_world(&proxy, port, &ca).await;
    w.listener_mut(1).tls.as_mut().unwrap().client_auth = ClientAuth::Optional;
    w.apply(&proxy).await;
    let until = now_s() + 3;
    let mut lasting = tls_connect(port, SNI, ca.issue("lasting", NEVER).config(&[&TLS13]))
        .await
        .unwrap();
    let mut anonymous = tls_connect(port, SNI, client_config(None)).await.unwrap();
    let mut expiring = tls_connect(port, SNI, ca.issue("expiring", until).config(&[&TLS13]))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut expiring, b"valid").await);
    let ended = async {
        while echo_roundtrip(&mut expiring, b"busy").await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("a connection that keeps sending closes too");
    assert!(now_s() > until, "not before the certificate expires");
    assert!(now_s() <= until + 3);
    eventually("close counted", Duration::from_secs(2), || {
        closed(&proxy, "client_cert_expired") == 1
    })
    .await;
    eventually("client_cert_expired", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_expired") == 1
    })
    .await;
    assert!(echo_roundtrip(&mut lasting, b"still valid").await);
    assert!(echo_roundtrip(&mut anonymous, b"no certificate").await);
    drop(anonymous);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_is_closed_at_expiry_too() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    let mut w = mtls_world(&proxy, port, &ca).await;
    let (firehose, _) = firehose().await;
    let e = w.endpoints("firehose", firehose);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    w.apply(&proxy).await;
    let until = now_s() + 3;
    let s = tls_connect(port, SNI, ca.issue("device", until).config(&[&TLS13]))
        .await
        .unwrap();
    past(until).await;
    eventually("close counted", Duration::from_secs(4), || {
        closed(&proxy, "client_cert_expired") == 1
    })
    .await;
    assert!(proxy.ctx.conns.is_empty());
    drop(s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_is_ignored_once_the_listener_asks_for_no_client_certificate() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let ca = ClientPki::new();
    let mut w = mtls_world(&proxy, port, &ca).await;
    let until = now_s() + 3;
    let mut s = tls_connect(port, SNI, ca.issue("device", until).config(&[&TLS13]))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut s, b"valid").await);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = None;
        tls.client_auth = ClientAuth::None;
    }
    w.apply(&proxy).await;
    past(until).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(echo_roundtrip(&mut s, b"open to anyone").await);
    let config = client_config(None);
    assert!(admitted(port, Arc::clone(&config)).await);
    let s = tls_connect(port, SNI, config).await.unwrap();
    assert_eq!(kind(&s), rustls::HandshakeKind::Resumed);
}
