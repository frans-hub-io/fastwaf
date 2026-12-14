//! Per-RPC authorization of the internal listener (9444, contract §15.5).
//!
//! The listener serves the controller's `SnapshotSink` and services registered by plugins. A
//! client is one of a fixed set of identity classes, each defined by a trust anchor (the CA that
//! verifies the client chain) and an exact `dNSName` SAN:
//!
//! | Identity | Trust anchor | SAN |
//! |---|---|---|
//! | [`PeerIdentity::Controller`] | the controller CA (`tls.snapshot.caFile`) | `tls.snapshot.controllerSan` |
//! | [`PeerIdentity::Console`] | the console CA (`tls.snapshot.console.caFile`, absent = disabled) | `tls.snapshot.console.san` |
//!
//! Every method on the listener is declared with the one identity allowed to call it
//! ([`MethodTable`]); a call is allowed only when the client chain verifies against that
//! identity's anchor **and** the leaf carries that identity's SAN. The anchor is found by
//! verifying the chain against each configured CA on its own, so CAs are told apart by their
//! keys, never by their names. Undeclared methods are denied. The check runs on every call
//! before the service sees it ([`PeerAuthService`]); a service may add its own checks behind it.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};

use crate::tls::{TlsError, san_matches};

/// Largest number of certificates in the console CA file: the current CA and, during rotation,
/// the previous one.
pub const MAX_CONSOLE_CAS: usize = 2;

/// Method label for calls to paths no service declared.
pub const OTHER_METHOD: &str = "other";

/// An identity class of a client of the internal listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeerIdentity {
    /// The controller (pushes snapshots).
    Controller,
    /// The console collector (reads decision streams and what a pod runs).
    Console,
}

impl PeerIdentity {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            PeerIdentity::Controller => "controller",
            PeerIdentity::Console => "console",
        }
    }
}

/// Where the console identity is trusted from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleTrust {
    /// PEM file with the console CA (and, during rotation, the previous one).
    pub ca_file: PathBuf,
    /// Exact SAN of the console collector certificate.
    pub san: String,
}

struct Anchor {
    identity: PeerIdentity,
    verifier: Arc<dyn ClientCertVerifier>,
    san: String,
}

/// The identity table with its trust anchors: verifies client chains per anchor.
pub struct PeerTrust {
    anchors: Vec<Anchor>,
    roots_pem: Vec<u8>,
}

impl std::fmt::Debug for PeerTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTrust")
            .field(
                "identities",
                &self.anchors.iter().map(|a| a.identity).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn pem_error(path: &Path, message: impl Into<String>) -> TlsError {
    TlsError::Pem {
        path: path.to_owned(),
        message: message.into(),
    }
}

fn parse_cas(path: &Path, pem: &[u8]) -> Result<(RootCertStore, Vec<Vec<u8>>), TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error(path, e.to_string()))?;
    if certs.is_empty() {
        return Err(pem_error(path, "no certificate"));
    }
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if ignored > 0 || added == 0 {
        return Err(pem_error(
            path,
            "a certificate is not a usable CA certificate",
        ));
    }
    let keys = roots
        .roots
        .iter()
        .map(|a| a.subject_public_key_info.as_ref().to_vec())
        .collect();
    Ok((roots, keys))
}

fn verifier(path: &Path, roots: RootCertStore) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|e| pem_error(path, e.to_string()))
}

impl PeerTrust {
    /// Builds the table from the controller CA (PEM) and SAN and, when set, the console CA and
    /// SAN. With the console identity configured, the start-up checks apply: the controller CA
    /// file holds exactly one certificate, the console CA file at most [`MAX_CONSOLE_CAS`], and
    /// no console CA shares a public key with the controller CA.
    pub fn from_pem(
        controller_ca: (&Path, &[u8]),
        controller_san: &str,
        console: Option<(&Path, &[u8], &str)>,
    ) -> Result<Self, TlsError> {
        let (cpath, cpem) = controller_ca;
        let (croots, ckeys) = parse_cas(cpath, cpem)?;
        let mut roots_pem = cpem.to_vec();
        let mut anchors = vec![Anchor {
            identity: PeerIdentity::Controller,
            verifier: verifier(cpath, croots)?,
            san: controller_san.to_owned(),
        }];
        if let Some((path, pem, san)) = console {
            if san.trim().is_empty() {
                return Err(pem_error(path, "the console SAN is empty"));
            }
            if san.eq_ignore_ascii_case(controller_san) {
                return Err(pem_error(path, "the console SAN equals the controller SAN"));
            }
            if ckeys.len() != 1 {
                return Err(pem_error(
                    cpath,
                    format!(
                        "holds {} CA certificates; exactly one is expected when the console identity is configured",
                        ckeys.len()
                    ),
                ));
            }
            let (roots, keys) = parse_cas(path, pem)?;
            if keys.len() > MAX_CONSOLE_CAS {
                return Err(pem_error(
                    path,
                    format!(
                        "holds {} CA certificates; at most {MAX_CONSOLE_CAS} (current and previous) are allowed",
                        keys.len()
                    ),
                ));
            }
            if keys.iter().any(|k| ckeys.contains(k)) {
                return Err(pem_error(
                    path,
                    "the console CA shares its public key with the controller CA",
                ));
            }
            if !roots_pem.ends_with(b"\n") {
                roots_pem.push(b'\n');
            }
            roots_pem.extend_from_slice(pem);
            anchors.push(Anchor {
                identity: PeerIdentity::Console,
                verifier: verifier(path, roots)?,
                san: san.to_owned(),
            });
        }
        Ok(PeerTrust { anchors, roots_pem })
    }

    /// Reads the CA files and builds the table ([`PeerTrust::from_pem`]).
    pub fn load(
        controller_ca_file: &Path,
        controller_san: &str,
        console: Option<&ConsoleTrust>,
    ) -> Result<Self, TlsError> {
        let read = |p: &Path| {
            std::fs::read(p).map_err(|source| TlsError::Io {
                path: p.to_owned(),
                source,
            })
        };
        let cpem = read(controller_ca_file)?;
        let console_pem = match console {
            Some(c) => Some((c, read(&c.ca_file)?)),
            None => None,
        };
        Self::from_pem(
            (controller_ca_file, &cpem),
            controller_san,
            console_pem
                .as_ref()
                .map(|(c, pem)| (c.ca_file.as_path(), pem.as_slice(), c.san.as_str())),
        )
    }

    /// Every configured CA as one PEM bundle: what the TLS handshake accepts.
    pub fn roots_pem(&self) -> &[u8] {
        &self.roots_pem
    }

    /// True when the console identity is configured.
    pub fn has_console(&self) -> bool {
        self.anchors
            .iter()
            .any(|a| a.identity == PeerIdentity::Console)
    }

    /// The identity of a client chain (leaf first): the row whose anchor verifies the chain on
    /// its own and whose SAN the leaf carries. `None` when no row matches both, and when the
    /// anchor of another row verifies the chain too (one CA issued by or through the other),
    /// so a certificate never takes an identity its own issuer does not have.
    pub fn identify(&self, chain: &[CertificateDer<'_>]) -> Option<PeerIdentity> {
        let (leaf, intermediates) = chain.split_first()?;
        let now = UnixTime::now();
        let verifies = |a: &Anchor| {
            a.verifier
                .verify_client_cert(leaf, intermediates, now)
                .is_ok()
        };
        let found = self
            .anchors
            .iter()
            .position(|a| san_matches(leaf.as_ref(), &a.san) && verifies(a))?;
        let ambiguous =
            self.anchors.iter().enumerate().any(|(i, a)| {
                i != found && a.identity != self.anchors[found].identity && verifies(a)
            });
        (!ambiguous).then_some(self.anchors[found].identity)
    }
}

/// The methods served on the listener and the identity allowed to call each.
#[derive(Clone, Debug, Default)]
pub struct MethodTable {
    methods: HashMap<&'static str, PeerIdentity>,
}

impl MethodTable {
    /// An empty table (every call denied).
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares `path` (`/<package>.<Service>/<Method>`) for `identity`. A path declared twice
    /// is an error.
    pub fn declare(&mut self, path: &'static str, identity: PeerIdentity) -> Result<(), String> {
        if !path.starts_with('/') || path.matches('/').count() != 2 {
            return Err(format!("{path}: not a gRPC method path"));
        }
        match self.methods.insert(path, identity) {
            Some(_) => Err(format!("{path}: declared twice")),
            None => Ok(()),
        }
    }

    /// The identity allowed to call `path`, and the path as a static label.
    pub fn get(&self, path: &str) -> Option<(&'static str, PeerIdentity)> {
        self.methods.get_key_value(path).map(|(k, v)| (*k, *v))
    }

    /// Declared paths.
    pub fn paths(&self) -> Vec<&'static str> {
        let mut p: Vec<&'static str> = self.methods.keys().copied().collect();
        p.sort_unstable();
        p
    }
}

/// One authorization outcome, for `fastwaf_peer_rpc_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerRpc {
    /// The method path when declared, else [`OTHER_METHOD`].
    pub method: &'static str,
    /// The client's identity, `None` when it matched no row.
    pub identity: Option<PeerIdentity>,
    /// The call was let through.
    pub allowed: bool,
}

/// Callback for every authorization outcome.
pub type PeerRpcObserver = Arc<dyn Fn(PeerRpc) + Send + Sync>;

/// Shared authorization state: the current trust (swapped on CA reload) and the method table.
pub struct PeerAuth {
    trust: ArcSwap<PeerTrust>,
    methods: MethodTable,
    observer: Option<PeerRpcObserver>,
}

impl std::fmt::Debug for PeerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerAuth")
            .field("methods", &self.methods)
            .finish_non_exhaustive()
    }
}

impl PeerAuth {
    /// Authorization over `trust` for the declared `methods`.
    pub fn new(trust: PeerTrust, methods: MethodTable, observer: Option<PeerRpcObserver>) -> Self {
        PeerAuth {
            trust: ArcSwap::from_pointee(trust),
            methods,
            observer,
        }
    }

    /// The trust in force.
    pub fn trust(&self) -> Arc<PeerTrust> {
        self.trust.load_full()
    }

    /// Replaces the trust (CA files reloaded); later calls are checked against it.
    pub fn set_trust(&self, trust: PeerTrust) {
        self.trust.store(Arc::new(trust));
    }

    /// The method table.
    pub fn methods(&self) -> &MethodTable {
        &self.methods
    }

    /// Decides one call: `Ok` with the caller's identity, or the status to answer.
    pub fn check(
        &self,
        path: &str,
        chain: Option<&[CertificateDer<'_>]>,
    ) -> Result<PeerIdentity, tonic::Status> {
        let declared = self.methods.get(path);
        let identity = chain.and_then(|c| self.trust.load().identify(c));
        let allowed = matches!((declared, identity), (Some((_, want)), Some(got)) if want == got);
        if let Some(observer) = &self.observer {
            observer(PeerRpc {
                method: declared.map_or(OTHER_METHOD, |(p, _)| p),
                identity,
                allowed,
            });
        }
        match (allowed, identity) {
            (true, Some(id)) => Ok(id),
            _ if chain.is_none() => Err(tonic::Status::unauthenticated(
                "a client certificate is required",
            )),
            _ => Err(tonic::Status::permission_denied(
                "this client identity may not call this method",
            )),
        }
    }
}

/// Wraps every service of the listener: runs [`PeerAuth::check`] on each call and answers a
/// denied call itself; an allowed call carries its [`PeerIdentity`] in the request extensions.
#[derive(Clone)]
pub struct PeerAuthService<S> {
    inner: S,
    auth: Arc<PeerAuth>,
}

impl<S> PeerAuthService<S> {
    /// Wraps `inner`.
    pub fn new(inner: S, auth: Arc<PeerAuth>) -> Self {
        PeerAuthService { inner, auth }
    }
}

impl<S, B> Service<http::Request<B>> for PeerAuthService<S>
where
    S: Service<http::Request<B>, Response = http::Response<tonic::body::Body>, Error = Infallible>
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        let chain = req
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(|i| i.peer_certs());
        match self
            .auth
            .check(req.uri().path(), chain.as_deref().map(Vec::as_slice))
        {
            Ok(identity) => {
                req.extensions_mut().insert(identity);
                Box::pin(self.inner.call(req))
            }
            Err(status) => Box::pin(async move { Ok(status.into_http()) }),
        }
    }
}

/// The caller's identity of an allowed call (set by [`PeerAuthService`]).
pub fn peer_identity<T>(request: &tonic::Request<T>) -> Option<PeerIdentity> {
    request.extensions().get::<PeerIdentity>().copied()
}
