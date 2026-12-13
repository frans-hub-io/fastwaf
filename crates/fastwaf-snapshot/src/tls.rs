//! Internal mTLS for the `SnapshotSink` service (contract §10.1, §10.3, ADR-24).
//!
//! - [`TlsFiles`] names a certificate, key and CA file (PEM). [`watch_tls`] loads and
//!   validates them, then polls their modification times (default every 60 s) and publishes a
//!   new [`TlsMaterial`] when they change; a half-written or invalid set is ignored and retried
//!   on the next poll, the previous material stays in use.
//! - [`serve_sink`] runs the data-plane server: TLS 1.2/1.3 with a required client certificate
//!   signed by the CA. Every `Sync` stream is then authorized by
//!   [`crate::sink::SnapshotSinkService`]: the client certificate must carry a `dNSName`
//!   subject alternative name exactly equal to the configured controller SAN (no wildcard
//!   match, see [`dns_sans`]). On a material change new connections use the new certificate
//!   and CA; when the CA changed, open streams are closed and the controller reconnects with
//!   the new trust. A stream also ends when the client certificate reaches its `notAfter`.
//! - [`ClientTls`] builds the controller's endpoints: the server certificate is verified
//!   against the CA for the configured server name, and the client presents its certificate.
//!   Each connection attempt uses the latest material.
//!
//! The crypto provider is rustls' `aws-lc-rs` provider.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig};

use crate::codec::MAX_MESSAGE_BYTES;
use crate::proto::snapshot_sink_server::SnapshotSinkServer;
use crate::sink::SnapshotSinkService;

/// Default poll interval for certificate files.
pub const DEFAULT_RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// TLS handshake timeout on the server.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/2 keepalive interval (§10.1).
pub const KEEPALIVE: Duration = Duration::from_secs(30);

/// TLS setup failed.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A file cannot be read.
    #[error("{path}: {source}")]
    Io {
        /// File.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// A file does not hold what it should.
    #[error("{path}: {message}")]
    Pem {
        /// File.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// tonic rejected the configuration or the connection failed.
    #[error("transport: {0}")]
    Transport(String),
}

/// Certificate, key and CA files (PEM).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    /// Certificate chain, leaf first.
    pub cert: PathBuf,
    /// Private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
    /// CA that signs the peer's certificate.
    pub ca: PathBuf,
}

impl TlsFiles {
    /// The three files.
    pub fn new(cert: impl Into<PathBuf>, key: impl Into<PathBuf>, ca: impl Into<PathBuf>) -> Self {
        TlsFiles {
            cert: cert.into(),
            key: key.into(),
            ca: ca.into(),
        }
    }

    fn paths(&self) -> [&Path; 3] {
        [&self.cert, &self.key, &self.ca]
    }
}

/// Validated PEM contents of a [`TlsFiles`] set.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsMaterial {
    /// Certificate chain PEM.
    pub cert_pem: Vec<u8>,
    /// Private key PEM.
    pub key_pem: Vec<u8>,
    /// CA PEM.
    pub ca_pem: Vec<u8>,
    /// Number of reloads before this one (0 = initial load).
    pub generation: u64,
}

impl std::fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsMaterial")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Io {
        path: path.to_owned(),
        source,
    })
}

fn pem_error(path: &Path, message: impl Into<String>) -> TlsError {
    TlsError::Pem {
        path: path.to_owned(),
        message: message.into(),
    }
}

fn check_certs(path: &Path, pem: &[u8]) -> Result<(), TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error(path, e.to_string()))?;
    if certs.is_empty() {
        return Err(pem_error(path, "no certificate"));
    }
    Ok(())
}

impl TlsMaterial {
    /// Reads and validates the files.
    pub fn load(files: &TlsFiles) -> Result<Self, TlsError> {
        let cert_pem = read(&files.cert)?;
        let key_pem = read(&files.key)?;
        let ca_pem = read(&files.ca)?;
        check_certs(&files.cert, &cert_pem)?;
        check_certs(&files.ca, &ca_pem)?;
        PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| pem_error(&files.key, e.to_string()))?;
        Ok(TlsMaterial {
            cert_pem,
            key_pem,
            ca_pem,
            generation: 0,
        })
    }

    fn identity(&self) -> Identity {
        Identity::from_pem(&self.cert_pem, &self.key_pem)
    }

    fn ca(&self) -> Certificate {
        Certificate::from_pem(&self.ca_pem)
    }
}

type Fingerprint = [Option<(SystemTime, u64)>; 3];

fn fingerprint(files: &TlsFiles) -> Fingerprint {
    files.paths().map(|p| {
        std::fs::metadata(p)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())))
    })
}

/// Installs rustls' `aws-lc-rs` provider as the process default if none is installed.
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

/// Loads the files and starts polling them every `interval`; the receiver always holds the
/// latest valid material. The poll task stops when every receiver is dropped.
pub fn watch_tls(
    files: TlsFiles,
    interval: Duration,
) -> Result<(watch::Receiver<Arc<TlsMaterial>>, JoinHandle<()>), TlsError> {
    let mut seen = fingerprint(&files);
    let material = TlsMaterial::load(&files)?;
    let (tx, rx) = watch::channel(Arc::new(material));
    let task = tokio::spawn(async move {
        let mut generation = 0;
        loop {
            tokio::select! {
                () = tx.closed() => return,
                () = tokio::time::sleep(interval) => {}
            }
            let now = fingerprint(&files);
            if now == seen {
                continue;
            }
            match TlsMaterial::load(&files) {
                Ok(mut material) => {
                    seen = now;
                    generation += 1;
                    material.generation = generation;
                    tracing::info!(cert = %files.cert.display(), generation, "reloaded TLS files");
                    tx.send_replace(Arc::new(material));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "TLS files changed but do not load; keeping the previous ones")
                }
            }
        }
    });
    Ok((rx, task))
}

fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (bytes, tail) = rest.split_at_checked(n)?;
        rest = tail;
        bytes
            .iter()
            .fold(0_usize, |acc, b| (acc << 8) | usize::from(*b))
    };
    let (value, tail) = rest.split_at_checked(len)?;
    Some((tag, value, tail))
}

fn elements(mut input: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, value, rest) = tlv(input)?;
        input = rest;
        Some((tag, value))
    })
}

/// `notAfter` of a DER certificate as seconds since the Unix epoch (`UTCTime` or
/// `GeneralizedTime`, `Z` form). `None` for anything that does not parse; never panics.
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut fields = elements(tbs).skip_while(|(tag, _)| *tag == 0xa0);
    let (0x02, _) = fields.next()? else {
        return None;
    };
    let mut fields = fields.skip(2);
    let (0x30, validity) = fields.next()? else {
        return None;
    };
    let mut times = elements(validity);
    times.next()?;
    let (tag, value) = times.next()?;
    asn1_time(tag, value)
}

fn asn1_time(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy: i64 = digits[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let n = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    let (month, day, hour, minute, second) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// `dNSName` subject alternative names of a DER certificate. Returns an empty list for
/// anything that does not parse; never panics.
pub fn dns_sans(der: &[u8]) -> Vec<String> {
    const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11];
    let mut out = Vec::new();
    let Some((0x30, cert, _)) = tlv(der) else {
        return out;
    };
    let Some((0x30, tbs, _)) = tlv(cert) else {
        return out;
    };
    for (tag, value) in elements(tbs) {
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, exts, _)) = tlv(value) else {
            return out;
        };
        for (tag, ext) in elements(exts) {
            if tag != 0x30 {
                continue;
            }
            let mut parts = elements(ext);
            if parts.next() != Some((0x06, SAN_OID)) {
                continue;
            }
            let Some(octets) = parts.find(|(tag, _)| *tag == 0x04).map(|(_, v)| v) else {
                continue;
            };
            let Some((0x30, names, _)) = tlv(octets) else {
                continue;
            };
            for (tag, name) in elements(names) {
                if tag == 0x82
                    && let Ok(s) = std::str::from_utf8(name)
                {
                    out.push(s.to_owned());
                }
            }
        }
    }
    out
}

/// True when the leaf certificate has a `dNSName` SAN equal (ASCII case-insensitive) to
/// `expected`. Wildcard names only match themselves.
pub fn san_matches(der: &[u8], expected: &str) -> bool {
    !expected.is_empty()
        && dns_sans(der)
            .iter()
            .any(|s| s.eq_ignore_ascii_case(expected))
}

/// Settings of the data-plane `SnapshotSink` server.
#[derive(Clone, Debug)]
pub struct SinkServerConfig {
    /// Server certificate, key, and the CA that signs controller certificates.
    pub files: TlsFiles,
    /// Certificate file poll interval.
    pub reload_interval: Duration,
}

impl SinkServerConfig {
    /// Files with the default 60 s poll interval.
    pub fn new(files: TlsFiles) -> Self {
        SinkServerConfig {
            files,
            reload_interval: DEFAULT_RELOAD_INTERVAL,
        }
    }
}

/// A running `SnapshotSink` server.
#[derive(Debug)]
pub struct SinkServer {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
    material: watch::Receiver<Arc<TlsMaterial>>,
}

impl SinkServer {
    /// Address the server listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Reload generation of the certificate material in use for new connections.
    pub fn tls_generation(&self) -> u64 {
        self.material.borrow().generation
    }

    /// Stops accepting, ends every open `Sync` stream with `UNAVAILABLE` and waits for the
    /// accept loop to stop. The service refuses new streams afterwards (pod shutdown).
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn generation(
    material: &TlsMaterial,
    service: &SnapshotSinkService,
    shutdown: &CancellationToken,
) -> Result<mpsc::Sender<io::Result<TcpStream>>, TlsError> {
    let tls = ServerTlsConfig::new()
        .identity(material.identity())
        .client_ca_root(material.ca())
        .timeout(HANDSHAKE_TIMEOUT);
    let mut builder = Server::builder()
        .tls_config(tls)
        .map_err(|e| TlsError::Transport(e.to_string()))?
        .http2_keepalive_interval(Some(KEEPALIVE))
        .max_concurrent_streams(Some(16));
    let router = builder.add_service(
        SnapshotSinkServer::new(service.clone())
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES),
    );
    let (tx, rx) = mpsc::channel(64);
    let stop = shutdown.clone();
    tokio::spawn(async move {
        if let Err(e) = router
            .serve_with_incoming_shutdown(ReceiverStream::new(rx), stop.cancelled_owned())
            .await
        {
            tracing::warn!(error = %e, "snapshot server generation stopped with an error");
        }
    });
    Ok(tx)
}

/// Serves `service` on `listener` with mTLS. The certificate files are polled every
/// `config.reload_interval`.
pub async fn serve_sink(
    service: SnapshotSinkService,
    listener: TcpListener,
    config: SinkServerConfig,
) -> Result<SinkServer, TlsError> {
    ensure_crypto_provider();
    let local_addr = listener
        .local_addr()
        .map_err(|e| TlsError::Transport(e.to_string()))?;
    let (mut material, _poller) = watch_tls(config.files.clone(), config.reload_interval)?;
    let shutdown = CancellationToken::new();
    let first = Arc::clone(&material.borrow_and_update());
    let mut current = generation(&first, &service, &shutdown)?;
    let mut trusted = first.ca_pem.clone();
    let observed = material.clone();
    let stop = shutdown.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                changed = material.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let next = Arc::clone(&material.borrow_and_update());
                    match generation(&next, &service, &stop) {
                        Ok(tx) => {
                            current = tx;
                            if next.ca_pem != trusted {
                                trusted.clone_from(&next.ca_pem);
                                let closed = service.close_streams();
                                tracing::info!(closed, "client CA changed; open snapshot streams closed");
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "new TLS material rejected; keeping the previous one"),
                    }
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        if current.send(Ok(stream)).await.is_err() {
                            tracing::warn!("snapshot server generation is gone");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
        service.close_all();
    });
    Ok(SinkServer {
        local_addr,
        shutdown,
        task,
        material: observed,
    })
}

/// Client-side (controller) TLS: CA, client certificate and the name the data-plane
/// certificate must carry.
#[derive(Clone, Debug)]
pub struct ClientTls {
    material: watch::Receiver<Arc<TlsMaterial>>,
    server_name: String,
}

impl ClientTls {
    /// Loads the files and polls them every `reload_interval`. `server_name` is the DNS name
    /// verified in the data-plane certificate (and sent as SNI), e.g.
    /// `fastwaf-dataplane.fastwaf-system.svc`.
    pub fn new(
        files: TlsFiles,
        server_name: impl Into<String>,
        reload_interval: Duration,
    ) -> Result<Self, TlsError> {
        ensure_crypto_provider();
        let (material, _poller) = watch_tls(files, reload_interval)?;
        Ok(ClientTls {
            material,
            server_name: server_name.into(),
        })
    }

    /// Reload generation of the material new connections use.
    pub fn generation(&self) -> u64 {
        self.material.borrow().generation
    }

    /// An endpoint for a data-plane pod address with the latest material.
    pub fn endpoint(&self, addr: SocketAddr) -> Result<Endpoint, TlsError> {
        let material = Arc::clone(&self.material.borrow());
        let tls = ClientTlsConfig::new()
            .ca_certificate(material.ca())
            .identity(material.identity())
            .domain_name(self.server_name.clone())
            .timeout(HANDSHAKE_TIMEOUT);
        Endpoint::from_shared(format!("https://{addr}"))
            .and_then(|e| e.tls_config(tls))
            .map(|e| {
                e.connect_timeout(Duration::from_secs(5))
                    .http2_keep_alive_interval(KEEPALIVE)
                    .keep_alive_timeout(Duration::from_secs(20))
                    .keep_alive_while_idle(true)
                    .tcp_nodelay(true)
            })
            .map_err(|e| TlsError::Transport(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_der(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/certs")
            .join(name);
        let pem = std::fs::read(path).unwrap();
        CertificateDer::pem_slice_iter(&pem)
            .next()
            .unwrap()
            .unwrap()
            .to_vec()
    }

    #[test]
    fn san_parsing() {
        let controller = cert_der("controller.crt");
        assert_eq!(
            dns_sans(&controller),
            vec!["fastwaf-controller.fastwaf-system.svc"]
        );
        assert!(san_matches(
            &controller,
            "fastwaf-controller.fastwaf-system.svc"
        ));
        assert!(san_matches(
            &controller,
            "FASTWAF-controller.fastwaf-system.svc"
        ));
        assert!(!san_matches(
            &controller,
            "fastwaf-controller.fastwaf-system"
        ));
        assert!(!san_matches(&controller, ""));
        let wildcard = cert_der("wildcard.crt");
        assert_eq!(dns_sans(&wildcard), vec!["*.fastwaf-system.svc"]);
        assert!(!san_matches(
            &wildcard,
            "fastwaf-controller.fastwaf-system.svc"
        ));
        assert!(dns_sans(&cert_der("ca.crt")).is_empty());
        for cut in 0..controller.len() {
            let _ = dns_sans(&controller[..cut]);
        }
        let mut flipped = controller.clone();
        for i in 0..flipped.len() {
            flipped[i] ^= 0x5a;
            let _ = dns_sans(&flipped);
            flipped[i] ^= 0x5a;
        }
        assert!(dns_sans(&[]).is_empty());
        assert!(dns_sans(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_empty());
    }

    #[test]
    fn not_after_parsing() {
        assert_eq!(not_after(&cert_der("controller.crt")), Some(4_950_699_903));
        assert_eq!(asn1_time(0x17, b"261212182503Z"), Some(1_797_099_903));
        assert_eq!(asn1_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(asn1_time(0x18, b"20000301000000Z"), Some(951_868_800));
        for bad in [
            &b"2612121825Z"[..],
            b"261312182503Z",
            b"26121218250xZ",
            b"261212182503",
        ] {
            assert_eq!(asn1_time(0x17, bad), None);
        }
        assert_eq!(asn1_time(0x18, b"261212182503Z"), None);
        let controller = cert_der("controller.crt");
        for cut in 0..controller.len() {
            let _ = not_after(&controller[..cut]);
        }
        assert_eq!(not_after(&[]), None);
    }

    #[test]
    fn material_validation() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/certs");
        let good = TlsFiles::new(
            dir.join("server.crt"),
            dir.join("server.key"),
            dir.join("ca.crt"),
        );
        TlsMaterial::load(&good).unwrap();
        let swapped = TlsFiles::new(
            dir.join("server.key"),
            dir.join("server.key"),
            dir.join("ca.crt"),
        );
        assert!(matches!(
            TlsMaterial::load(&swapped),
            Err(TlsError::Pem { .. })
        ));
        let key_missing = TlsFiles::new(
            dir.join("server.crt"),
            dir.join("server.crt"),
            dir.join("ca.crt"),
        );
        assert!(matches!(
            TlsMaterial::load(&key_missing),
            Err(TlsError::Pem { .. })
        ));
        let absent = TlsFiles::new(
            dir.join("nope.crt"),
            dir.join("server.key"),
            dir.join("ca.crt"),
        );
        assert!(matches!(
            TlsMaterial::load(&absent),
            Err(TlsError::Io { .. })
        ));
    }
}
