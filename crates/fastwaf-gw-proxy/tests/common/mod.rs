#![allow(dead_code, missing_docs)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fastwaf_core::Digest;
use fastwaf_gw_model::ir::*;
use fastwaf_gw_model::{ListenerId, RouteId, SnapshotBuilder};
use fastwaf_gw_proxy::audit::AuditEvent;
use fastwaf_gw_proxy::{Proxy, ProxyOptions};
use fastwaf_snapshot::{Manifest, ObjectKind};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

pub fn certs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/certs")
}

pub fn read_cert(name: &str) -> String {
    std::fs::read_to_string(certs_dir().join(name)).unwrap()
}

/// A port below the ephemeral range (so client sockets never take it), free for TCP and
/// UDP when probed.
pub fn free_port() -> u16 {
    static NEXT: std::sync::OnceLock<std::sync::atomic::AtomicU32> = std::sync::OnceLock::new();
    let next = NEXT.get_or_init(|| {
        std::sync::atomic::AtomicU32::new(20_000 + (std::process::id() * 131) % 9_000)
    });
    loop {
        let port = u16::try_from(next.fetch_add(1, Ordering::SeqCst) % 30_000)
            .unwrap()
            .max(20_000);
        let tcp = std::net::TcpListener::bind((LOCAL, port));
        let udp = std::net::UdpSocket::bind((LOCAL, port));
        if tcp.is_ok() && udp.is_ok() {
            return port;
        }
    }
}

pub type AuditLog = Arc<Mutex<Vec<AuditEvent>>>;

pub fn start_proxy() -> (Proxy, AuditLog) {
    start_proxy_with(fastwaf_gw_proxy::WafOptions::default())
}

/// A proxy with an address database: 127.0.0.2 is in UA and AS64496, 203.0.113.0/24 in PL and
/// AS64500; every other address is unknown.
pub fn start_proxy_with_places() -> (Proxy, AuditLog) {
    use fastwaf_testkit::mmdb::{Value, database};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let place = |country: &str, asn| {
        Value::Map(std::collections::BTreeMap::from([
            ("country_code".into(), Value::Text(country.into())),
            ("asn".into(), Value::Number(asn)),
        ]))
    };
    let file = std::env::temp_dir().join(format!(
        "fastwaf-places-{}-{}.mmdb",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let bytes = database(&[
        ("127.0.0.2/32", place("UA", 64496)),
        ("203.0.113.0/24", place("PL", 64500)),
    ]);
    std::fs::write(&file, bytes).unwrap();
    let mut waf = fastwaf_gw_proxy::WafOptions::default();
    waf.config.geo.country_database = Some(file.clone());
    waf.config.geo.network_database = Some(file);
    start_proxy_with(waf)
}

/// A rule on the countries a source must not be in, or on its networks.
pub fn source_rule(name: &str, not: &[&str], asns: &[u32], block: bool) -> SourceRuleIr {
    let not: Vec<String> = not.iter().map(|c| (*c).to_owned()).collect();
    SourceRuleIr {
        name: name.into(),
        of: fastwaf_core::PlaceConditions::new(&[], &not, asns.to_vec(), vec![]).unwrap(),
        block,
    }
}

pub fn start_proxy_with(waf: fastwaf_gw_proxy::WafOptions) -> (Proxy, AuditLog) {
    let log: AuditLog = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let proxy = Proxy::new(ProxyOptions {
        bind_ip: LOCAL,
        memory_limit: None,
        audit: Some(Arc::new(move |e: &AuditEvent| {
            sink.lock().unwrap().push(e.clone())
        })),
        seed: Some(7),
        waf,
    });
    (proxy, log)
}

pub fn audit_count(log: &AuditLog, kind: &str) -> usize {
    log.lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .count()
}

/// Everything one test snapshot holds.
#[derive(Clone)]
pub struct World {
    pub settings: GwSettingsIr,
    pub listeners: Vec<ListenerIr>,
    pub routes: Vec<RouteIr>,
    pub http_routes: Vec<fastwaf_gw_model::http::HttpRouteIr>,
    pub builder: SnapshotBuilder,
    pub epoch: u64,
    pub sequence: u64,
}

impl World {
    pub fn new() -> Self {
        let mut settings = GwSettingsIr::new(GatewayRefIr {
            namespace: "iot".into(),
            name: "edge".into(),
            uid: "00000000-0000-0000-0000-000000000001".into(),
            generation: 1,
        });
        settings.drain.window_ms = 1000;
        settings.drain.accept_grace_ms = 200;
        settings.drain.flush_ms = 500;
        World {
            settings,
            listeners: Vec::new(),
            routes: Vec::new(),
            http_routes: Vec::new(),
            builder: SnapshotBuilder::new(),
            epoch: 1,
            sequence: 0,
        }
    }

    pub fn endpoints(&mut self, name: &str, addr: SocketAddr) -> Digest {
        self.builder
            .add(
                ObjectKind::GwEndpoints,
                &EndpointsIr {
                    service: NsNameIr {
                        namespace: "iot".into(),
                        name: name.into(),
                    },
                    port: addr.port(),
                    addresses: vec![addr],
                },
            )
            .unwrap()
    }

    /// A backend reference that did not resolve: no address.
    pub fn unresolved(&mut self, name: &str, port: u16) -> Digest {
        self.builder
            .add(
                ObjectKind::GwEndpoints,
                &EndpointsIr {
                    service: NsNameIr {
                        namespace: "iot".into(),
                        name: name.into(),
                    },
                    port,
                    addresses: Vec::new(),
                },
            )
            .unwrap()
    }

    pub fn cert(&mut self, name: &str) -> Digest {
        let chain = read_cert(&format!("{name}.crt"));
        let key = read_cert(&format!("{name}.key"));
        let salt = format!("{:032x}", name.len() as u128);
        self.builder
            .add(
                ObjectKind::GwTlsCert,
                &TlsCertIr {
                    salt,
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: name.into(),
                    },
                    chain_pem: chain,
                    key_pem: key,
                    dns_names: Vec::new(),
                    not_after: 4_000_000_000,
                },
            )
            .unwrap()
    }

    /// The secrets of a login with this client secret and one cookie key.
    pub fn login_credentials(&mut self, client_secret: &str) -> Digest {
        self.builder
            .add(
                ObjectKind::GwOidcCredentials,
                &fastwaf_gw_model::http::OidcCredentialsIr {
                    salt: "0".repeat(32),
                    client_secret: client_secret.into(),
                    cookie_keys: vec![format!("{}=", "A".repeat(43))],
                },
            )
            .unwrap()
    }

    /// The users of basic authentication, as `htpasswd` writes them.
    pub fn basic_users(&mut self, file: &str) -> Digest {
        self.builder
            .add(
                ObjectKind::GwBasicUsers,
                &fastwaf_gw_model::http::BasicUsersIr {
                    salt: "0".repeat(32),
                    file: file.into(),
                },
            )
            .unwrap()
    }

    pub fn client_ca(&mut self, name: &str) -> Digest {
        self.builder
            .add(
                ObjectKind::GwClientCa,
                &ClientCaIr {
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: name.into(),
                    },
                    bundle_pem: read_cert(&format!("{name}.crt")),
                },
            )
            .unwrap()
    }

    pub fn client_ca_bundle(&mut self, name: &str, files: &[&str]) -> Digest {
        let bundle_pem = files
            .iter()
            .map(|f| read_cert(&format!("{f}.crt")))
            .collect::<Vec<_>>()
            .join("\n");
        self.builder
            .add(
                ObjectKind::GwClientCa,
                &ClientCaIr {
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: name.into(),
                    },
                    bundle_pem,
                },
            )
            .unwrap()
    }

    pub fn listener(
        &mut self,
        id: u32,
        name: &str,
        port: u16,
        protocol: L4Protocol,
    ) -> &mut ListenerIr {
        self.listeners.retain(|l| l.id != ListenerId(id));
        self.listeners.push(ListenerIr {
            id: ListenerId(id),
            name: name.into(),
            port,
            protocol,
            hostname: None,
            tls: None,
            mode: ListenerMode::Enforce,
            override_until: None,
            limits: ListenerLimitsIr::default(),
            http: None,
        });
        self.listeners.sort_by_key(|l| l.id);
        self.listeners
            .iter_mut()
            .find(|l| l.id == ListenerId(id))
            .unwrap()
    }

    pub fn listener_mut(&mut self, id: u32) -> &mut ListenerIr {
        self.listeners
            .iter_mut()
            .find(|l| l.id == ListenerId(id))
            .unwrap()
    }

    pub fn terminate(&mut self, id: u32, certs: Vec<Digest>) {
        self.listener_mut(id).tls = Some(ListenerTlsIr {
            mode: TlsMode::Terminate,
            certificates: certs,
            client_ca: None,
            client_sans: Vec::new(),
            client_auth: ClientAuth::None,
        });
    }

    pub fn passthrough(&mut self, id: u32) {
        self.listener_mut(id).tls = Some(ListenerTlsIr {
            mode: TlsMode::Passthrough,
            certificates: Vec::new(),
            client_ca: None,
            client_sans: Vec::new(),
            client_auth: ClientAuth::None,
        });
    }

    pub fn route(
        &mut self,
        id: u32,
        kind: RouteKindIr,
        listeners: &[u32],
        backends: &[(Digest, u32)],
        hostnames: &[&str],
    ) -> &mut RouteIr {
        self.routes.retain(|r| r.id != RouteId(id));
        self.routes.push(RouteIr {
            id: RouteId(id),
            kind,
            namespace: "iot".into(),
            name: format!("route-{id}"),
            listeners: listeners.iter().map(|l| ListenerId(*l)).collect(),
            hostnames: hostnames.iter().map(|h| (*h).to_owned()).collect(),
            backends: backends
                .iter()
                .map(|(d, w)| BackendIr {
                    endpoints: *d,
                    weight: *w,
                    tls: None,
                })
                .collect(),
            protocol: None,
        });
        self.routes.sort_by_key(|r| r.id);
        self.routes
            .iter_mut()
            .find(|r| r.id == RouteId(id))
            .unwrap()
    }

    pub fn policy(&mut self, policy: MqttPolicyIr) -> Digest {
        self.builder
            .add(ObjectKind::GwPolicy, &GwPolicyIr::Mqtt(policy))
            .unwrap()
    }

    pub fn inspect_mqtt(&mut self, route: u32, policy: Digest, limits: MqttLimitsIr) {
        let r = self
            .routes
            .iter_mut()
            .find(|r| r.id == RouteId(route))
            .unwrap();
        r.protocol = Some(ProtocolIr::Mqtt { policy, limits });
    }

    pub fn remove_route(&mut self, id: u32) {
        self.routes.retain(|r| r.id != RouteId(id));
    }

    pub fn remove_listener(&mut self, id: u32) {
        self.listeners.retain(|l| l.id != ListenerId(id));
        for r in &mut self.routes {
            r.listeners.retain(|l| *l != ListenerId(id));
        }
    }

    pub fn seal(&mut self) -> (Manifest, HashMap<Digest, Arc<[u8]>>) {
        self.sequence += 1;
        let mut b = self.builder.clone();
        let s = b.add(ObjectKind::GwSettings, &self.settings).unwrap();
        let t = b
            .add(
                ObjectKind::GwTopology,
                &GwTopologyIr {
                    listeners: self.listeners.clone(),
                    routes: self.routes.clone(),
                    http_routes: self.http_routes.clone(),
                },
            )
            .unwrap();
        b.seal(s, t, self.epoch, self.sequence, "test").unwrap()
    }

    pub async fn apply(&mut self, proxy: &Proxy) -> Vec<fastwaf_gw_proxy::listeners::BindFailure> {
        let (m, o) = self.seal();
        proxy.apply(&m, &o).await.unwrap()
    }
}

/// A TCP backend: optionally writes `tag` on accept, then echoes. Counts accepted connections.
pub struct Backend {
    pub addr: SocketAddr,
    pub accepted: Arc<AtomicUsize>,
}

pub async fn backend(tag: Option<&'static [u8]>) -> Backend {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Some(t) = tag
                    && s.write_all(t).await.is_err()
                {
                    return;
                }
                let mut buf = vec![0_u8; 65536];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Backend { addr, accepted }
}

/// A backend that writes 64 KiB chunks as fast as the proxy reads them. Returns the bytes it
/// managed to write per connection.
pub async fn firehose() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let written = Arc::new(AtomicUsize::new(0));
    let w = Arc::clone(&written);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let w = Arc::clone(&w);
            tokio::spawn(async move {
                let chunk = vec![0x5a_u8; 65536];
                while let Ok(n) = s.write(&chunk).await {
                    if n == 0 {
                        return;
                    }
                    w.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    (addr, written)
}

/// A UDP backend replying with the datagram repeated `mult` times (at most 60 000 bytes).
pub async fn udp_backend(mult: usize) -> SocketAddr {
    let s = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0_u8; 65536];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                return;
            };
            let reply: Vec<u8> = buf[..n]
                .iter()
                .copied()
                .cycle()
                .take((n * mult).min(60_000))
                .collect();
            let _ = s.send_to(&reply, from).await;
        }
    });
    addr
}

pub async fn connect(port: u16) -> TcpStream {
    TcpStream::connect((LOCAL, port)).await.unwrap()
}

/// Connects from the loopback address `127.0.0.<last>`.
pub async fn connect_from(last: u8, port: u16) -> TcpStream {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind((Ipv4Addr::new(127, 0, 0, last), 0).into())
        .unwrap();
    sock.connect((LOCAL, port).into()).await.unwrap()
}

pub async fn echo_roundtrip<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    s: &mut S,
    msg: &[u8],
) -> bool {
    if s.write_all(msg).await.is_err() {
        return false;
    }
    let mut got = vec![0_u8; msg.len()];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut got)).await,
        Ok(Ok(_))
    ) && got == msg
}

pub async fn read_tag<S: AsyncReadExt + Unpin>(s: &mut S, len: usize) -> Option<Vec<u8>> {
    let mut got = vec![0_u8; len];
    match tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut got)).await {
        Ok(Ok(_)) => Some(got),
        _ => None,
    }
}

/// Waits until the peer closes (EOF or reset); returns how long it took, or `None` after
/// `within`.
pub async fn closed_within<S: AsyncReadExt + Unpin>(
    s: &mut S,
    within: Duration,
) -> Option<Duration> {
    let start = Instant::now();
    let mut buf = [0_u8; 4096];
    loop {
        match tokio::time::timeout_at((start + within).into(), s.read(&mut buf)).await {
            Err(_) => return None,
            Ok(Ok(0) | Err(_)) => return Some(start.elapsed()),
            Ok(Ok(_)) => {}
        }
    }
}

pub async fn eventually(what: &str, within: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < within, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub fn client_config(client: Option<&str>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(read_cert("ca.crt").as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match client {
        Some(name) => {
            let chain =
                CertificateDer::pem_slice_iter(read_cert(&format!("{name}.crt")).as_bytes())
                    .map(Result::unwrap)
                    .collect();
            let key = PrivateKeyDer::from_pem_slice(read_cert(&format!("{name}.key")).as_bytes())
                .unwrap();
            b.with_client_auth_cert(chain, key).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    Arc::new(config)
}

pub async fn tls_connect(
    port: u16,
    sni: &str,
    config: Arc<rustls::ClientConfig>,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = connect(port).await;
    let name = ServerName::try_from(sni.to_owned()).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .map_err(|_| std::io::Error::other("tls connect timed out"))?
}

/// The DNS SANs of the certificate a TLS client connection received.
pub fn server_sans(s: &tokio_rustls::client::TlsStream<TcpStream>) -> Vec<String> {
    let leaf = s.get_ref().1.peer_certificates().unwrap()[0].clone();
    fastwaf_snapshot::tls::dns_sans(&leaf)
}

pub fn leaf_der(s: &tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

pub fn pem_leaf_der(name: &str) -> Vec<u8> {
    CertificateDer::pem_slice_iter(read_cert(&format!("{name}.crt")).as_bytes())
        .next()
        .unwrap()
        .unwrap()
        .to_vec()
}

/// A TLS backend terminating with `cert`, writing `tag` after the handshake, then echoing.
pub async fn tls_backend(cert: &str, tag: &'static [u8]) -> std::net::SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain = CertificateDer::pem_slice_iter(read_cert(&format!("{cert}.crt")).as_bytes())
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(read_cert(&format!("{cert}.key")).as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = tokio::net::TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut t) = acceptor.accept(s).await else {
                    return;
                };
                let _ = t.write_all(tag).await;
                let mut buf = vec![0_u8; 4096];
                while let Ok(n) = t.read(&mut buf).await {
                    if n == 0 || t.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}
