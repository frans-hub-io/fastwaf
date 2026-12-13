//! TLS on the request listeners towards gateways (contract §10.1, §10.2, FW-R93).
//!
//! With `tls.gateway.enabled`, the listeners named in `tls.gateway.listeners` (`grpc` = 9002
//! ext_proc/ext_authz, `http` = 8081 forward-auth) accept only TLS 1.2/1.3 (rustls with the
//! `aws-lc-rs` provider). With `clientCaFile`, every connection must present a client
//! certificate that chains to one of its CAs (`clientAuth: optional` also accepts connections
//! without one); `clientSans` further limits the accepted leaf `dNSName` SANs (exact, case
//! insensitive). ALPN: `h2` on `grpc`, `h2` and `http/1.1` on `http`.
//!
//! [`GatewayTls`] loads the certificate, key and client CA files and polls their modification
//! time and size every `reloadSeconds`; a complete, valid new set replaces the old one for new
//! handshakes, open connections keep theirs, and a half-written or invalid set is ignored until
//! the next poll (`fastwaf_gateway_tls_reloads_total{result}`). [`spawn_acceptor`] runs the
//! handshakes off the accept loop (at most [`MAX_HANDSHAKES`] at once, each bounded by
//! `handshakeTimeoutSeconds`) and counts every outcome in
//! `fastwaf_gateway_tls_handshakes_total{listener, result}` ([`HandshakeResult`]).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ServerConfig, WebPkiClientVerifier};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::config::{ClientAuth, GatewayTlsConfig, TlsListener};
use crate::metrics::Metrics;

/// Largest number of handshakes in progress per listener.
pub const MAX_HANDSHAKES: usize = 1024;

/// TLS record type of a handshake (the first byte of every TLS client hello).
const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// Outcome of one handshake (metric label `result`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeResult {
    /// Completed, with a verified client certificate when one is requested.
    Ok,
    /// Completed without a client certificate (`clientAuth: optional`).
    OkNoClientCert,
    /// The first byte was not a TLS record (a plain-text client).
    Plaintext,
    /// A client certificate is required and none was presented.
    NoClientCert,
    /// The client certificate does not chain to a configured CA.
    UnknownCa,
    /// The client certificate is expired or not yet valid.
    Expired,
    /// Another client certificate error (usage, encoding, revoked).
    BadClientCert,
    /// The client certificate carries none of `clientSans`.
    SanMismatch,
    /// The client sent an alert, typically because it rejected the data-plane certificate.
    PeerAlert,
    /// The handshake took longer than `handshakeTimeoutSeconds`.
    Timeout,
    /// Another TLS protocol error.
    Protocol,
    /// The connection failed or closed before a TLS record arrived.
    Io,
}

impl HandshakeResult {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            HandshakeResult::Ok => "ok",
            HandshakeResult::OkNoClientCert => "ok_no_client_cert",
            HandshakeResult::Plaintext => "plaintext",
            HandshakeResult::NoClientCert => "no_client_cert",
            HandshakeResult::UnknownCa => "unknown_ca",
            HandshakeResult::Expired => "expired",
            HandshakeResult::BadClientCert => "bad_client_cert",
            HandshakeResult::SanMismatch => "san_mismatch",
            HandshakeResult::PeerAlert => "peer_alert",
            HandshakeResult::Timeout => "timeout",
            HandshakeResult::Protocol => "protocol",
            HandshakeResult::Io => "io",
        }
    }

    /// Classifies a failed `accept`.
    pub fn from_error(e: &io::Error) -> Self {
        let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) else {
            return HandshakeResult::Io;
        };
        use rustls::CertificateError as C;
        match tls {
            rustls::Error::NoCertificatesPresented => HandshakeResult::NoClientCert,
            rustls::Error::InvalidCertificate(c) => match c {
                C::UnknownIssuer | C::BadSignature | C::UnhandledCriticalExtension => {
                    HandshakeResult::UnknownCa
                }
                C::Expired
                | C::ExpiredContext { .. }
                | C::NotValidYet
                | C::NotValidYetContext { .. } => HandshakeResult::Expired,
                _ => HandshakeResult::BadClientCert,
            },
            rustls::Error::AlertReceived(_) => HandshakeResult::PeerAlert,
            _ => HandshakeResult::Protocol,
        }
    }
}

/// A failed load of the TLS files.
#[derive(Debug, thiserror::Error)]
pub enum TlsLoadError {
    /// A file cannot be read.
    #[error("{path}: {source}")]
    Io {
        /// File.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// A file does not hold what it should, or rustls refused the set.
    #[error("{path}: {message}")]
    Invalid {
        /// File (or the certificate file for a key mismatch).
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
}

fn read(path: &Path) -> Result<Vec<u8>, TlsLoadError> {
    std::fs::read(path).map_err(|source| TlsLoadError::Io {
        path: path.to_owned(),
        source,
    })
}

fn invalid(path: &Path, message: impl Into<String>) -> TlsLoadError {
    TlsLoadError::Invalid {
        path: path.to_owned(),
        message: message.into(),
    }
}

fn certs(path: &Path, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsLoadError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(path, e.to_string()))?;
    if certs.is_empty() {
        return Err(invalid(path, "no certificate"));
    }
    Ok(certs)
}

/// The server configurations of one loaded file set.
struct Loaded {
    grpc: Arc<ServerConfig>,
    http: Arc<ServerConfig>,
    not_after: Option<i64>,
}

fn load(cfg: &GatewayTlsConfig) -> Result<Loaded, TlsLoadError> {
    let (Some(cert_path), Some(key_path)) = (&cfg.cert_file, &cfg.key_file) else {
        return Err(invalid(
            Path::new("tls.gateway"),
            "certFile and keyFile are required",
        ));
    };
    let chain = certs(cert_path, &read(cert_path)?)?;
    let key = PrivateKeyDer::from_pem_slice(&read(key_path)?)
        .map_err(|e| invalid(key_path, e.to_string()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| invalid(cert_path, e.to_string()))?;
    let builder = match &cfg.client_ca_file {
        Some(ca_path) => {
            let mut roots = RootCertStore::empty();
            let (added, ignored) =
                roots.add_parsable_certificates(certs(ca_path, &read(ca_path)?)?);
            if added == 0 || ignored > 0 {
                return Err(invalid(
                    ca_path,
                    "a certificate is not a usable CA certificate",
                ));
            }
            let mut v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if cfg.client_auth == ClientAuth::Optional {
                v = v.allow_unauthenticated();
            }
            let verifier = v.build().map_err(|e| invalid(ca_path, e.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let not_after = fastwaf_snapshot::tls::not_after(&chain[0]);
    let mut base = builder
        .with_single_cert(chain, key)
        .map_err(|e| invalid(cert_path, e.to_string()))?;
    base.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let http = Arc::new(base.clone());
    base.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Loaded {
        grpc: Arc::new(base),
        http,
        not_after,
    })
}

type Fingerprint = Vec<Option<(SystemTime, u64)>>;

fn fingerprint(cfg: &GatewayTlsConfig) -> Fingerprint {
    [&cfg.cert_file, &cfg.key_file, &cfg.client_ca_file]
        .into_iter()
        .flatten()
        .map(|p| {
            std::fs::metadata(p)
                .ok()
                .and_then(|m| Some((m.modified().ok()?, m.len())))
        })
        .collect()
}

/// The live gateway TLS settings: current server configurations, reloaded from the files.
pub struct GatewayTls {
    cfg: GatewayTlsConfig,
    current: ArcSwap<Loaded>,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for GatewayTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayTls")
            .field("listeners", &self.cfg.listeners)
            .field("client_auth", &self.cfg.client_ca_file.is_some())
            .finish_non_exhaustive()
    }
}

impl GatewayTls {
    /// Loads the files (a failure stops start-up).
    pub fn load(cfg: &GatewayTlsConfig, metrics: Arc<Metrics>) -> Result<Arc<Self>, TlsLoadError> {
        let loaded = load(cfg)?;
        if let Some(t) = loaded.not_after {
            metrics.trust.cert_expiry.set(t);
        }
        Ok(Arc::new(GatewayTls {
            cfg: cfg.clone(),
            current: ArcSwap::from_pointee(loaded),
            metrics,
        }))
    }

    /// The server configuration new handshakes on `listener` use.
    pub fn server_config(&self, listener: TlsListener) -> Arc<ServerConfig> {
        let l = self.current.load();
        match listener {
            TlsListener::Grpc => Arc::clone(&l.grpc),
            TlsListener::Http => Arc::clone(&l.http),
        }
    }

    /// Polls the files every `reloadSeconds` until `stop` and swaps in every complete valid
    /// new set.
    pub fn spawn_reloader(
        self: &Arc<Self>,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let interval = Duration::from_secs(this.cfg.reload_seconds.max(1));
            let mut seen = fingerprint(&this.cfg);
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(interval) => {}
                }
                let now = fingerprint(&this.cfg);
                if now == seen {
                    continue;
                }
                match load(&this.cfg) {
                    Ok(loaded) => {
                        seen = now;
                        if let Some(t) = loaded.not_after {
                            this.metrics.trust.cert_expiry.set(t);
                        }
                        this.current.store(Arc::new(loaded));
                        this.metrics.gateway_tls_reload("ok");
                        tracing::info!("reloaded gateway TLS files");
                    }
                    Err(e) => {
                        this.metrics.gateway_tls_reload("error");
                        tracing::warn!(error = %e, "gateway TLS files changed but do not load; keeping the previous ones");
                    }
                }
            }
        })
    }

    /// Checks the client certificate against `clientSans`: `Ok(true)` when one was presented
    /// and is allowed, `Ok(false)` when none was presented.
    fn check_client(&self, stream: &TlsStream<TcpStream>) -> Result<bool, HandshakeResult> {
        let (_, conn) = stream.get_ref();
        let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
            return Ok(false);
        };
        if self.cfg.client_sans.is_empty() {
            return Ok(true);
        }
        let sans = fastwaf_snapshot::tls::dns_sans(leaf);
        let allowed = sans.iter().any(|s| {
            self.cfg
                .client_sans
                .iter()
                .any(|want| want.eq_ignore_ascii_case(s))
        });
        if allowed {
            Ok(true)
        } else {
            Err(HandshakeResult::SanMismatch)
        }
    }

    /// Runs one handshake: the TLS stream with [`HandshakeResult::Ok`] or
    /// [`HandshakeResult::OkNoClientCert`], or why it was refused.
    pub async fn handshake(
        &self,
        stream: TcpStream,
        listener: TlsListener,
    ) -> Result<(TlsStream<TcpStream>, HandshakeResult), HandshakeResult> {
        let timeout = Duration::from_secs(self.cfg.handshake_timeout_seconds.max(1));
        let config = self.server_config(listener);
        let run = async move {
            let mut first = [0_u8; 1];
            match stream.peek(&mut first).await {
                Ok(0) | Err(_) => return Err(HandshakeResult::Io),
                Ok(_) if first[0] != TLS_HANDSHAKE_RECORD => {
                    return Err(HandshakeResult::Plaintext);
                }
                Ok(_) => {}
            }
            TlsAcceptor::from(config)
                .accept(stream)
                .await
                .map_err(|e| HandshakeResult::from_error(&e))
        };
        let tls = tokio::time::timeout(timeout, run)
            .await
            .map_err(|_| HandshakeResult::Timeout)??;
        if self.cfg.client_ca_file.is_none() {
            return Ok((tls, HandshakeResult::Ok));
        }
        match self.check_client(&tls)? {
            true => Ok((tls, HandshakeResult::Ok)),
            false => Ok((tls, HandshakeResult::OkNoClientCert)),
        }
    }
}

/// Accepts on `listener` until `stop`, runs handshakes concurrently and yields the TLS streams.
/// The receiver ends when `stop` fires.
pub fn spawn_acceptor(
    listener: TcpListener,
    tls: Arc<GatewayTls>,
    which: TlsListener,
    stop: CancellationToken,
) -> mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)> {
    let (tx, rx) = mpsc::channel(64);
    let permits = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => return,
                a = listener.accept() => a,
            };
            let (stream, addr) = match accepted {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(error = %e, listener = which.as_str(), "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                tls.metrics
                    .gateway_tls_handshake(which, HandshakeResult::Timeout);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let tls = Arc::clone(&tls);
            let tx = tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match tls.handshake(stream, which).await {
                    Ok((s, label)) => {
                        tls.metrics.gateway_tls_handshake(which, label);
                        let _ = tx.send((s, addr)).await;
                    }
                    Err(label) => {
                        tls.metrics.gateway_tls_handshake(which, label);
                        tracing::debug!(listener = which.as_str(), %addr, result = label.as_str(), "gateway TLS handshake refused");
                    }
                }
            });
        }
    });
    rx
}

/// The forward-auth listener over TLS, for `axum::serve`.
pub struct TlsIncoming {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsIncoming {
    /// Wraps the acceptor output of a listener bound to `local`.
    pub fn new(rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>, local: SocketAddr) -> Self {
        TlsIncoming { rx, local }
    }
}

impl axum::serve::Listener for TlsIncoming {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests;
