use std::path::PathBuf;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::*;

fn certs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/certs/gateway")
}

fn cert(name: &str) -> PathBuf {
    certs_dir().join(name)
}

fn config(ca: Option<&str>) -> GatewayTlsConfig {
    GatewayTlsConfig {
        enabled: true,
        cert_file: Some(cert("server.crt")),
        key_file: Some(cert("server.key")),
        client_ca_file: ca.map(cert),
        reload_seconds: 1,
        handshake_timeout_seconds: 1,
        ..GatewayTlsConfig::default()
    }
}

fn client_config(client: Option<&str>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(cert("ca.crt")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client {
        Some(name) => {
            let chain = CertificateDer::pem_file_iter(cert(&format!("{name}.crt")))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let key = PrivateKeyDer::from_pem_file(cert(&format!("{name}.key"))).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

/// Runs one handshake between a client presenting `client` and the server; returns the server
/// result and the leaf certificate the client saw.
async fn exchange(
    tls: &GatewayTls,
    client: Option<&str>,
) -> (Result<HandshakeResult, HandshakeResult>, Option<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = TlsConnector::from(client_config(client));
    let client_task = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("fastwaf-dataplane.fastwaf-system.svc").unwrap();
        match connector.connect(name, tcp).await {
            Ok(mut s) => {
                let leaf = s
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| c.to_vec());
                // TLS 1.3 reports a refused client certificate only on the first read.
                let _ = s.write_all(b"x").await;
                let mut buf = [0_u8; 1];
                let _ = tokio::time::timeout(Duration::from_millis(300), s.read(&mut buf)).await;
                leaf
            }
            Err(_) => None,
        }
    });
    let (stream, _) = listener.accept().await.unwrap();
    let server = tls
        .handshake(stream, TlsListener::Grpc)
        .await
        .map(|(mut s, r)| {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1];
                let _ = s.read(&mut buf).await;
                let _ = s.shutdown().await;
            });
            r
        });
    let leaf = client_task.await.unwrap();
    (server, leaf)
}

fn metrics() -> Arc<Metrics> {
    Arc::new(Metrics::new("community"))
}

#[tokio::test]
async fn mutual_tls_required() {
    let tls = GatewayTls::load(&config(Some("ca.crt")), metrics()).unwrap();
    let (r, leaf) = exchange(&tls, Some("client")).await;
    assert_eq!(r, Ok(HandshakeResult::Ok));
    assert_eq!(
        leaf.unwrap(),
        CertificateDer::from_pem_file(cert("server.crt"))
            .unwrap()
            .to_vec()
    );
    assert_eq!(
        exchange(&tls, None).await.0,
        Err(HandshakeResult::NoClientCert)
    );
    assert_eq!(
        exchange(&tls, Some("rogue-client")).await.0,
        Err(HandshakeResult::UnknownCa)
    );
    assert_eq!(
        exchange(&tls, Some("client-ca2")).await.0,
        Err(HandshakeResult::UnknownCa)
    );
}

#[tokio::test]
async fn optional_client_auth_and_server_only() {
    let mut cfg = config(Some("ca.crt"));
    cfg.client_auth = ClientAuth::Optional;
    let tls = GatewayTls::load(&cfg, metrics()).unwrap();
    assert_eq!(
        exchange(&tls, None).await.0,
        Ok(HandshakeResult::OkNoClientCert)
    );
    assert_eq!(
        exchange(&tls, Some("client")).await.0,
        Ok(HandshakeResult::Ok)
    );
    assert_eq!(
        exchange(&tls, Some("rogue-client")).await.0,
        Err(HandshakeResult::UnknownCa),
        "a presented certificate must still verify"
    );
    let server_only = GatewayTls::load(&config(None), metrics()).unwrap();
    assert_eq!(
        exchange(&server_only, None).await.0,
        Ok(HandshakeResult::Ok)
    );
}

#[tokio::test]
async fn client_sans_limit_certificates() {
    let mut cfg = config(Some("ca.crt"));
    cfg.client_sans = vec!["FASTWAF-GATEWAY-CLIENT".into()];
    let tls = GatewayTls::load(&cfg, metrics()).unwrap();
    assert_eq!(
        exchange(&tls, Some("client")).await.0,
        Ok(HandshakeResult::Ok)
    );
    assert_eq!(
        exchange(&tls, Some("client-other")).await.0,
        Err(HandshakeResult::SanMismatch)
    );
}

#[tokio::test]
async fn plaintext_and_silent_clients() {
    let tls = GatewayTls::load(&config(Some("ca.crt")), metrics()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    let (s, _) = listener.accept().await.unwrap();
    assert_eq!(
        tls.handshake(s, TlsListener::Grpc).await.err(),
        Some(HandshakeResult::Plaintext)
    );
    let _silent = TcpStream::connect(addr).await.unwrap();
    let (s, _) = listener.accept().await.unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        tls.handshake(s, TlsListener::Grpc).await.err(),
        Some(HandshakeResult::Timeout)
    );
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn invalid_files_fail_start_up() {
    let mut cfg = config(Some("ca.crt"));
    cfg.key_file = Some(cert("server2.key"));
    assert!(
        GatewayTls::load(&cfg, metrics()).is_err(),
        "key does not match the certificate"
    );
    let mut cfg = config(Some("server.key"));
    cfg.client_ca_file = Some(cert("server.key"));
    assert!(
        GatewayTls::load(&cfg, metrics()).is_err(),
        "CA file without certificates"
    );
    let mut cfg = config(None);
    cfg.cert_file = Some(cert("missing.crt"));
    assert!(GatewayTls::load(&cfg, metrics()).is_err());
}

/// Copies `from` over `to` through a temporary file and a rename (as a Secret volume update
/// does), so a poll never sees half a file.
fn replace(from: &Path, to: &Path) {
    let tmp = to.with_extension("tmp");
    std::fs::copy(from, &tmp).unwrap();
    std::fs::rename(&tmp, to).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_reloads_certificate_and_ca() {
    let dir = std::env::temp_dir().join(format!(
        "fastwaf-gateway-tls-rotation-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (crt, key, ca) = (dir.join("tls.crt"), dir.join("tls.key"), dir.join("ca.crt"));
    replace(&cert("server.crt"), &crt);
    replace(&cert("server.key"), &key);
    replace(&cert("ca.crt"), &ca);
    let cfg = GatewayTlsConfig {
        cert_file: Some(crt.clone()),
        key_file: Some(key.clone()),
        client_ca_file: Some(ca.clone()),
        ..config(None)
    };
    let m = metrics();
    let tls = GatewayTls::load(&cfg, Arc::clone(&m)).unwrap();
    let stop = CancellationToken::new();
    tls.spawn_reloader(stop.clone());
    let server2 = CertificateDer::from_pem_file(cert("server2.crt"))
        .unwrap()
        .to_vec();
    assert_eq!(
        exchange(&tls, Some("client-ca2")).await.0,
        Err(HandshakeResult::UnknownCa)
    );

    // New server certificate and a CA bundle with the next CA.
    std::thread::sleep(Duration::from_millis(20));
    replace(&cert("server2.key"), &key);
    replace(&cert("server2.crt"), &crt);
    replace(&cert("ca-bundle.crt"), &ca);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (r, leaf) = exchange(&tls, Some("client")).await;
        assert_eq!(
            r,
            Ok(HandshakeResult::Ok),
            "no failed handshake during rotation"
        );
        if leaf.as_deref() == Some(&server2[..]) {
            break;
        }
        assert!(std::time::Instant::now() < until, "rotation not picked up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        exchange(&tls, Some("client-ca2")).await.0,
        Ok(HandshakeResult::Ok)
    );

    // A broken file is ignored; the last good set stays.
    std::fs::write(&crt, b"not a certificate").unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while !m
        .encode()
        .contains("fastwaf_gateway_tls_reloads_total{result=\"error\"}")
    {
        assert!(std::time::Instant::now() < until, "{}", m.encode());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (r, leaf) = exchange(&tls, Some("client")).await;
    assert_eq!(r, Ok(HandshakeResult::Ok));
    assert_eq!(leaf.as_deref(), Some(&server2[..]));
    assert!(
        m.encode()
            .contains("fastwaf_gateway_tls_reloads_total{result=\"ok\"} 1")
    );
    stop.cancel();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn acceptor_counts_results() {
    let m = metrics();
    let tls = GatewayTls::load(&config(Some("ca.crt")), Arc::clone(&m)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let mut rx = spawn_acceptor(listener, Arc::clone(&tls), TlsListener::Http, stop.clone());
    let connector = TlsConnector::from(client_config(Some("client")));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("fastwaf-dataplane.fastwaf-system.svc").unwrap();
    let _client = connector.connect(name, tcp).await.unwrap();
    let (_, peer) = rx.recv().await.unwrap();
    assert_eq!(peer.ip(), addr.ip());
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let text = m.encode();
        if text.contains(
            r#"fastwaf_gateway_tls_handshakes_total{listener="http",result="plaintext"} 1"#,
        ) && text
            .contains(r#"fastwaf_gateway_tls_handshakes_total{listener="http",result="ok"} 1"#)
        {
            assert!(text.contains("fastwaf_gateway_tls_cert_expiry_timestamp_seconds "));
            break;
        }
        assert!(std::time::Instant::now() < until, "{text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.cancel();
}

async fn connect_from(source: [u8; 4], addr: SocketAddr) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((source, 0))).unwrap();
    socket.connect(addr).await.unwrap()
}

async fn mtls_handshake_works(addr: SocketAddr) -> bool {
    let connector = TlsConnector::from(client_config(Some("client")));
    let name = ServerName::try_from("fastwaf-dataplane.fastwaf-system.svc").unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    matches!(
        tokio::time::timeout(Duration::from_secs(2), connector.connect(name, tcp)).await,
        Ok(Ok(_))
    )
}

async fn wait_for(m: &Metrics, line: &str) {
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !m.encode().contains(line) {
        assert!(
            std::time::Instant::now() < until,
            "{line} in {}",
            m.encode()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_connections_do_not_lock_out_gateways() {
    let m = metrics();
    let mut cfg = config(Some("ca.crt"));
    cfg.handshake_timeout_seconds = 30;
    let tls = GatewayTls::load(&cfg, Arc::clone(&m)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let mut rx = spawn_acceptor(listener, tls, TlsListener::Grpc, stop.clone());
    tokio::spawn(async move { while rx.recv().await.is_some() {} });

    let mut silent = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_SOURCE + 8 {
        silent.push(connect_from([127, 0, 0, 2], addr).await);
    }
    wait_for(
        &m,
        r#"fastwaf_gateway_tls_handshakes_total{listener="grpc",result="limited"} 8"#,
    )
    .await;
    assert!(mtls_handshake_works(addr).await, "one source is capped");

    let per_source = MAX_HANDSHAKES_PER_SOURCE - 8;
    let sources = MAX_HANDSHAKES.div_ceil(per_source) + 1;
    for i in 0..sources {
        let last = u8::try_from(3 + i).unwrap();
        for _ in 0..per_source {
            silent.push(connect_from([127, 0, 0, last], addr).await);
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    assert!(
        mtls_handshake_works(addr).await,
        "a full listener makes room"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        m.encode()
            .contains(r#"fastwaf_gateway_tls_handshakes_total{listener="grpc",result="evicted"}"#)
    );
    stop.cancel();
}

#[tokio::test]
async fn first_record_must_arrive_quickly() {
    let mut cfg = config(Some("ca.crt"));
    cfg.handshake_timeout_seconds = 30;
    let tls = GatewayTls::load(&cfg, metrics()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _silent = TcpStream::connect(addr).await.unwrap();
    let (s, _) = listener.accept().await.unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        tls.handshake(s, TlsListener::Grpc).await.err(),
        Some(HandshakeResult::Timeout)
    );
    assert!(started.elapsed() < FIRST_BYTE_TIMEOUT + Duration::from_secs(1));
}
