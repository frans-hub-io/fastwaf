//! Building a [`crate::GatewaySnapshot`] from a verified gateway manifest and its objects:
//! decode, [`crate::ir::validate`], compile policies (reused by digest), compile listener TLS.
//!
//! Track B owns this module.
//!
//! Listener certificates (`GW_TLS_CERT`) never pass through here as bytes: the proxy's key
//! store parses each one with [`parse_tls_cert`] as soon as it is reassembled (the reassembly
//! buffer and the decoded key text are overwritten with zeros), and hands the parsed
//! [`ListenerCert`]s to [`build_gateway_snapshot`] by digest (GW-18). The secrets of OpenID
//! Connect logins (`GW_OIDC_CREDENTIALS`) take the same way with [`parse_oidc_credentials`].
//!
//! TLS session resumption (GW-13): a Terminate listener whose client CA, `clientSans` and
//! client auth are unchanged keeps the ticketer and the session cache of its previous
//! configuration, so a certificate-only change keeps resumption working. Any change of those
//! three gets a fresh `Ticketer` and a fresh `ServerSessionMemoryCache`, so a ticket or
//! session id from before the change leads to a full handshake against the new verifier. A
//! listener with client authentication resumes from tickets only: the session cache would keep
//! the client chain of every cached session in memory.
//!
//! The client verifier refuses a chain over [`crate::client_chain::MAX_CLIENT_CHAIN_BYTES`] or
//! [`crate::client_chain::MAX_CLIENT_CHAIN_CERTS`].

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use fastwaf_core::{Digest, SnapshotError};
use fastwaf_snapshot::{Manifest, ObjectKind};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, ServerConfig,
    ServerSessionMemoryCache, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::client_chain::BoundedClientVerifier;
use crate::http::{BasicUsersIr, HttpActionIr, HttpTargetIr, OidcCredentialsIr};
use crate::http::{MAX_COOKIE_KEYS, MIN_COOKIE_KEY_BYTES};
use crate::ir::{
    ClientAuth, ClientCaIr, EndpointsIr, GwPolicyIr, GwSettingsIr, GwTopologyIr, L4Protocol,
    ListenerIr, ProtocolIr, TlsCertIr, TlsMode,
};
use crate::policy::{CompiledMqttPolicy, compile_mqtt_policy};
use crate::store::{
    BackendTls, CompiledListener, CompiledRoute, GatewaySnapshot, host_score, normalize_host,
};

/// Object bytes by digest (verified, uncompressed). Never holds secret objects.
pub type ObjectBytes = HashMap<Digest, Arc<[u8]>>;

/// Parsed secret objects by object digest.
#[derive(Clone, Debug, Default)]
pub struct SecretMap {
    /// Listener certificates.
    pub certs: HashMap<Digest, Arc<ListenerCert>>,
    /// Secrets of OpenID Connect logins.
    pub oidc: HashMap<Digest, Arc<OidcCredentials>>,
    /// Users of basic authentication.
    pub basic: HashMap<Digest, Arc<BasicUsersFile>>,
}

impl SecretMap {
    fn holds(&self, kind: ObjectKind, digest: &Digest) -> bool {
        match kind {
            ObjectKind::GwTlsCert => self.certs.contains_key(digest),
            ObjectKind::GwOidcCredentials => self.oidc.contains_key(digest),
            ObjectKind::GwBasicUsers => self.basic.contains_key(digest),
            _ => false,
        }
    }
}

/// Server-side TLS session cache size per Terminate listener without client authentication.
pub const SESSION_CACHE_ENTRIES: usize = 1024;

/// A parsed `GW_TLS_CERT`: the signing key and chain, the names it serves and its expiry.
/// `Debug` shows neither the key nor the chain.
pub struct ListenerCert {
    /// Object digest.
    pub digest: Digest,
    /// Chain and signing key (aws-lc-rs).
    pub key: Arc<CertifiedKey>,
    /// DNS names the certificate is selected for by SNI.
    pub dns_names: Vec<String>,
    /// `notAfter` of the leaf, unix seconds.
    pub not_after: i64,
}

impl fmt::Debug for ListenerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerCert")
            .field("digest", &self.digest)
            .field("dns_names", &self.dns_names)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A parsed `GW_OIDC_CREDENTIALS`; overwritten with zeros when dropped. `Debug` shows only
/// the digest.
pub struct OidcCredentials {
    /// Object digest.
    pub digest: Digest,
    /// Client secret.
    pub client_secret: Zeroizing<String>,
    /// Keys for the cookies, the newest first.
    pub cookie_keys: Vec<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for OidcCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCredentials")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// A parsed `GW_BASIC_USERS`; overwritten with zeros when dropped. `Debug` shows only the
/// digest.
pub struct BasicUsersFile {
    /// Object digest.
    pub digest: Digest,
    /// `user:hash` lines.
    pub file: Zeroizing<String>,
}

impl fmt::Debug for BasicUsersFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicUsersFile")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// Parses a reassembled `GW_BASIC_USERS` object, as [`parse_oidc_credentials`] does.
pub fn parse_basic_users(digest: Digest, bytes: Vec<u8>) -> Result<BasicUsersFile, SnapshotError> {
    let decoded = serde_json::from_slice::<BasicUsersIr>(&bytes);
    zero(bytes);
    let ir = decoded
        .map_err(|e| cert_error(&digest, format!("not a list of users (line {})", e.line())))?;
    let file = Zeroizing::new(ir.file);
    if file.is_empty() {
        return Err(cert_error(&digest, "the list of users is empty"));
    }
    Ok(BasicUsersFile { digest, file })
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn zero(mut bytes: Vec<u8>) {
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

fn cert_error(digest: &Digest, message: impl Into<String>) -> SnapshotError {
    SnapshotError::Decode {
        object: digest.to_string(),
        message: message.into(),
    }
}

/// Parses a reassembled `GW_TLS_CERT` object. `bytes`, the decoded key text and the DER of the
/// key are overwritten with zeros before this returns, on success and on failure (the JSON
/// decoder's scratch buffer and the key inside the crypto library are not reachable). Error
/// messages never quote the object.
pub fn parse_tls_cert(digest: Digest, bytes: Vec<u8>) -> Result<ListenerCert, SnapshotError> {
    let decoded = serde_json::from_slice::<TlsCertIr>(&bytes);
    zero(bytes);
    let mut ir = decoded.map_err(|e| {
        cert_error(
            &digest,
            format!("not a TLS certificate object (line {})", e.line()),
        )
    })?;
    let key_pem = std::mem::take(&mut ir.key_pem).into_bytes();
    let key = PrivateKeyDer::from_pem_slice(&key_pem);
    zero(key_pem);
    let mut key = key.map_err(|_| cert_error(&digest, "private key does not parse"))?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key);
    zeroize::Zeroize::zeroize(&mut key);
    let signer =
        signer.map_err(|e| cert_error(&digest, format!("private key is not usable: {e}")))?;
    let chain = CertificateDer::pem_slice_iter(ir.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| cert_error(&digest, "certificate chain does not parse"))?;
    let Some(leaf) = chain.first() else {
        return Err(cert_error(&digest, "no certificate"));
    };
    let not_after = fastwaf_snapshot::tls::not_after(leaf).unwrap_or(ir.not_after);
    let mut dns_names: Vec<String> = ir
        .dns_names
        .iter()
        .filter_map(|n| normalize_host(n))
        .collect();
    if dns_names.is_empty() {
        dns_names = fastwaf_snapshot::tls::dns_sans(leaf)
            .iter()
            .filter_map(|n| normalize_host(n))
            .collect();
    }
    let key = CertifiedKey::new(chain, signer);
    match key.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(e) => {
            return Err(cert_error(
                &digest,
                format!("key does not match the certificate: {e}"),
            ));
        }
    }
    Ok(ListenerCert {
        digest,
        key: Arc::new(key),
        dns_names,
        not_after,
    })
}

/// Parses a reassembled `GW_OIDC_CREDENTIALS` object. `bytes` and the decoded text are
/// overwritten with zeros before this returns. Error messages never quote the object.
pub fn parse_oidc_credentials(
    digest: Digest,
    bytes: Vec<u8>,
) -> Result<OidcCredentials, SnapshotError> {
    let decoded = serde_json::from_slice::<OidcCredentialsIr>(&bytes);
    zero(bytes);
    let ir = decoded.map_err(|e| {
        cert_error(
            &digest,
            format!("not a login credentials object (line {})", e.line()),
        )
    })?;
    let client_secret = Zeroizing::new(ir.client_secret);
    let texts: Vec<Zeroizing<String>> = ir.cookie_keys.into_iter().map(Zeroizing::new).collect();
    let mut cookie_keys = Vec::with_capacity(texts.len());
    for text in &texts {
        let key = BASE64
            .decode(text.as_bytes())
            .map(Zeroizing::new)
            .ok()
            .filter(|k| k.len() >= MIN_COOKIE_KEY_BYTES)
            .ok_or_else(|| cert_error(&digest, "a cookie key is not usable"))?;
        cookie_keys.push(key);
    }
    if client_secret.is_empty() || !(1..=MAX_COOKIE_KEYS).contains(&cookie_keys.len()) {
        return Err(cert_error(
            &digest,
            "the login credentials are not complete",
        ));
    }
    Ok(OidcCredentials {
        digest,
        client_secret,
        cookie_keys,
    })
}

/// Picks the certificate for `sni`: an exact name, else the most specific wildcard, else the
/// first certificate (no SNI, or no name matches).
pub fn select_cert<'a>(
    certs: &'a [Arc<ListenerCert>],
    sni: Option<&str>,
) -> Option<&'a ListenerCert> {
    let host = sni.and_then(normalize_host);
    let best = host.as_deref().and_then(|h| {
        certs
            .iter()
            .filter_map(|c| {
                c.dns_names
                    .iter()
                    .filter_map(|n| host_score(n, h))
                    .max()
                    .map(|s| (s, c))
            })
            .fold(None::<(u32, &Arc<ListenerCert>)>, |acc, (s, c)| match acc {
                Some((b, _)) if b >= s => acc,
                _ => Some((s, c)),
            })
            .map(|(_, c)| c)
    });
    best.or_else(|| certs.first()).map(AsRef::as_ref)
}

/// SNI certificate selection for one Terminate listener.
#[derive(Debug)]
struct SniResolver {
    certs: Vec<Arc<ListenerCert>>,
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        select_cert(&self.certs, hello.server_name()).map(|c| Arc::clone(&c.key))
    }
}

struct Index<'a> {
    manifest: &'a Manifest,
    objects: &'a ObjectBytes,
}

impl Index<'_> {
    fn decode<T: DeserializeOwned>(
        &self,
        digest: &Digest,
        kind: ObjectKind,
    ) -> Result<T, SnapshotError> {
        match self.manifest.object(digest).map(|o| o.kind) {
            Some(k) if k == kind => {}
            Some(k) => {
                return Err(SnapshotError::Format {
                    message: format!("object {digest} is {k:?}, expected {kind:?}"),
                });
            }
            None => {
                return Err(SnapshotError::Format {
                    message: format!("{kind:?} object {digest} is not in the manifest"),
                });
            }
        }
        let bytes = self
            .objects
            .get(digest)
            .ok_or_else(|| SnapshotError::Decode {
                object: digest.to_string(),
                message: "object bytes missing".into(),
            })?;
        serde_json::from_slice(bytes).map_err(|e| SnapshotError::Decode {
            object: digest.to_string(),
            message: e.to_string(),
        })
    }
}

fn tls_identity_unchanged(old: &ListenerIr, new: &ListenerIr) -> bool {
    match (&old.tls, &new.tls) {
        (Some(a), Some(b)) => {
            a.mode == b.mode
                && a.client_ca == b.client_ca
                && a.client_sans == b.client_sans
                && a.client_auth == b.client_auth
        }
        _ => false,
    }
}

fn backend_ca(
    index: &Index<'_>,
    known: &mut HashMap<Digest, Arc<rustls::RootCertStore>>,
    ca: &Digest,
) -> Result<Arc<rustls::RootCertStore>, SnapshotError> {
    if let Some(roots) = known.get(ca) {
        return Ok(Arc::clone(roots));
    }
    let roots = Arc::new(ca_roots(index, ca, "backend CA bundle")?);
    known.insert(*ca, Arc::clone(&roots));
    Ok(roots)
}

fn ca_roots(index: &Index<'_>, ca: &Digest, what: &str) -> Result<RootCertStore, SnapshotError> {
    let ir: ClientCaIr = index.decode(ca, ObjectKind::GwClientCa)?;
    let mut roots = RootCertStore::empty();
    let parsed = CertificateDer::pem_slice_iter(ir.bundle_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SnapshotError::Decode {
            object: ca.to_string(),
            message: format!("{what}: {e}"),
        })?;
    let (added, ignored) = roots.add_parsable_certificates(parsed);
    if added == 0 || ignored > 0 {
        return Err(SnapshotError::Decode {
            object: ca.to_string(),
            message: format!("{what} holds an unusable certificate"),
        });
    }
    Ok(roots)
}

/// A compiled Terminate listener: its server configuration and client verifier.
type ListenerTls = (
    Option<Arc<ServerConfig>>,
    Option<Arc<dyn ClientCertVerifier>>,
);

fn compile_listener_tls(
    l: &ListenerIr,
    index: &Index<'_>,
    secrets: &SecretMap,
    previous: Option<&CompiledListener>,
) -> Result<ListenerTls, SnapshotError> {
    let Some(tls) = &l.tls else {
        return Ok((None, None));
    };
    if tls.mode != TlsMode::Terminate {
        return Ok((None, None));
    }
    let what = format!("listener {} ({})", l.id.0, l.name);
    let mut chosen = Vec::with_capacity(tls.certificates.len());
    for d in &tls.certificates {
        let cert = secrets.certs.get(d).ok_or_else(|| SnapshotError::Format {
            message: format!("{what}: certificate {d} was not delivered"),
        })?;
        chosen.push(Arc::clone(cert));
    }
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| SnapshotError::Format {
            message: format!("{what}: {e}"),
        })?;
    let mut client_verifier: Option<Arc<dyn ClientCertVerifier>> = None;
    let builder = match (&tls.client_ca, tls.client_auth) {
        (Some(ca), auth) if auth != ClientAuth::None => {
            let roots = ca_roots(index, ca, "client CA bundle")?;
            let mut v = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if auth == ClientAuth::Optional {
                v = v.allow_unauthenticated();
            }
            let verifier = v.build().map_err(|e| SnapshotError::Format {
                message: format!("{what}: client verifier: {e}"),
            })?;
            let verifier: Arc<dyn ClientCertVerifier> = Arc::new(BoundedClientVerifier(verifier));
            client_verifier = Some(Arc::clone(&verifier));
            builder.with_client_cert_verifier(verifier)
        }
        _ => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(SniResolver { certs: chosen }));
    if l.protocol == L4Protocol::Https {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let reuse = previous
        .filter(|p| tls_identity_unchanged(&p.ir, l))
        .and_then(|p| p.tls.as_ref());
    match reuse {
        Some(old) => {
            config.ticketer = Arc::clone(&old.ticketer);
            config.session_storage = Arc::clone(&old.session_storage);
        }
        None => {
            config.ticketer =
                rustls::crypto::aws_lc_rs::Ticketer::new().map_err(|e| SnapshotError::Format {
                    message: format!("{what}: ticketer: {e}"),
                })?;
            config.session_storage = if client_verifier.is_some() {
                Arc::new(NoServerSessionStorage {})
            } else {
                ServerSessionMemoryCache::new(SESSION_CACHE_ENTRIES)
            };
        }
    }
    Ok((Some(Arc::new(config)), client_verifier))
}

fn reuse_policy(
    current: Option<&GatewaySnapshot>,
    digest: &Digest,
) -> Option<Arc<CompiledMqttPolicy>> {
    current?
        .routes
        .iter()
        .find_map(|r| match (&r.ir.protocol, &r.policy) {
            (Some(ProtocolIr::Mqtt { policy, .. }), Some(p)) if policy == digest => {
                Some(Arc::clone(p))
            }
            _ => None,
        })
}

/// Builds a snapshot from a gateway manifest, its non-secret objects and the parsed
/// certificates. Compiled policies of `current` are reused by digest; Terminate listeners of
/// `current` give their ticketer and session cache to the same listener id when its client
/// authentication is unchanged (GW-13). Every problem found is returned.
pub fn build_gateway_snapshot(
    manifest: &Manifest,
    objects: &ObjectBytes,
    secrets: &SecretMap,
    current: Option<&GatewaySnapshot>,
) -> Result<GatewaySnapshot, Vec<SnapshotError>> {
    manifest.verify_gateway().map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    for o in &manifest.objects {
        let present = if o.kind.is_secret() {
            secrets.holds(o.kind, &o.digest)
        } else {
            objects.contains_key(&o.digest)
        };
        if !present {
            errors.push(SnapshotError::Decode {
                object: o.digest.to_string(),
                message: "object missing".into(),
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let index = Index { manifest, objects };
    let settings: GwSettingsIr = index
        .decode(&manifest.settings, ObjectKind::GwSettings)
        .map_err(|e| vec![e])?;
    let topology: GwTopologyIr = index
        .decode(&manifest.bindings, ObjectKind::GwTopology)
        .map_err(|e| vec![e])?;
    crate::ir::validate(manifest, &settings, &topology).map_err(|e| vec![e])?;

    let mut endpoints: HashMap<Digest, Arc<EndpointsIr>> = HashMap::new();
    let mut backend_cas: HashMap<Digest, Arc<rustls::RootCertStore>> = HashMap::new();
    let mut routes = Vec::with_capacity(topology.routes.len());
    for r in &topology.routes {
        let mut backends = Vec::with_capacity(r.backends.len());
        let mut backend_tls = Vec::with_capacity(r.backends.len());
        for b in &r.backends {
            let e = match endpoints.get(&b.endpoints) {
                Some(e) => Arc::clone(e),
                None => match index.decode::<EndpointsIr>(&b.endpoints, ObjectKind::GwEndpoints) {
                    Ok(e) => {
                        let e = Arc::new(e);
                        endpoints.insert(b.endpoints, Arc::clone(&e));
                        e
                    }
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                },
            };
            let tls = match &b.tls {
                None => None,
                Some(ir) => match backend_ca(&index, &mut backend_cas, &ir.ca) {
                    Ok(roots) => Some(BackendTls {
                        ir: ir.clone(),
                        roots,
                        config: OnceLock::new(),
                    }),
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                },
            };
            backends.push((e, b.weight));
            backend_tls.push(tls);
        }
        let policy = match &r.protocol {
            None => None,
            Some(ProtocolIr::Mqtt { policy, .. }) => match reuse_policy(current, policy) {
                Some(p) => Some(p),
                None => match index.decode::<GwPolicyIr>(policy, ObjectKind::GwPolicy) {
                    Ok(GwPolicyIr::Mqtt(ir)) => match compile_mqtt_policy(&ir) {
                        Ok(p) => Some(Arc::new(p)),
                        Err(diagnostics) => {
                            errors.push(SnapshotError::Compile {
                                object: policy.to_string(),
                                diagnostics,
                            });
                            None
                        }
                    },
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                },
            },
        };
        routes.push(CompiledRoute {
            ir: r.clone(),
            backends,
            backend_tls,
            policy,
        });
    }

    let mut http_endpoints = HashMap::new();
    let targets = topology
        .http_routes
        .iter()
        .flat_map(|r| &r.rules)
        .flat_map(|r| {
            let backends = match &r.action {
                HttpActionIr::Forward { backends } => backends.as_slice(),
                _ => &[],
            };
            let others = r.features.iter().flat_map(|f| f.targets());
            backends.iter().map(|b| &b.target).chain(others)
        });
    for target in targets {
        let HttpTargetIr::Service {
            endpoints: digest,
            tls,
            ..
        } = target
        else {
            continue;
        };
        if !http_endpoints.contains_key(digest) {
            match index.decode::<EndpointsIr>(digest, ObjectKind::GwEndpoints) {
                Ok(e) => {
                    http_endpoints.insert(*digest, Arc::new(e));
                }
                Err(e) => errors.push(e),
            }
        }
        if let Some(ca) = tls.as_ref().map(|t| t.ca)
            && let Err(e) = backend_ca(&index, &mut backend_cas, &ca)
        {
            errors.push(e);
        }
    }
    let waf = crate::waf::waf_manifest(manifest, &settings).unwrap_or_else(|e| {
        errors.push(e);
        None
    });

    let mut listeners = Vec::with_capacity(topology.listeners.len());
    for l in &topology.listeners {
        let previous = current.and_then(|c| c.listener(l.id));
        match compile_listener_tls(l, &index, secrets, previous) {
            Ok((tls, client_verifier)) => listeners.push(CompiledListener {
                ir: l.clone(),
                tls,
                client_verifier,
            }),
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(GatewaySnapshot {
        manifest: manifest.clone(),
        settings: Arc::new(settings),
        listeners,
        routes,
        http_routes: topology.http_routes,
        http_endpoints,
        backend_cas,
        oidc_credentials: secrets.oidc.clone(),
        basic_users: secrets.basic.clone(),
        waf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(secret: &str, keys: &[&[u8]]) -> Vec<u8> {
        serde_json::to_vec(&OidcCredentialsIr {
            salt: "00".repeat(16),
            client_secret: secret.into(),
            cookie_keys: keys.iter().map(|k| BASE64.encode(k)).collect(),
        })
        .unwrap()
    }

    #[test]
    fn login_credentials_parse_and_never_show() {
        let digest = Digest::sha256(b"x");
        let c = parse_oidc_credentials(digest, credentials("s3cret-value", &[&[7; 32], &[8; 40]]))
            .unwrap();
        assert_eq!(c.client_secret.as_str(), "s3cret-value");
        assert_eq!(c.cookie_keys.len(), 2);
        assert_eq!(c.cookie_keys[1].len(), 40);
        let shown = format!("{c:?}");
        assert!(
            !shown.contains("s3cret") && shown.contains("sha256:"),
            "{shown}"
        );

        for bad in [
            credentials("", &[&[7; 32]]),
            credentials("s3cret-value", &[]),
            credentials("s3cret-value", &[&[7; 31]]),
            credentials("s3cret-value", &[&[7u8; 32][..]; MAX_COOKIE_KEYS + 1]),
            br#"{"salt":"s3cret-value"}"#.to_vec(),
        ] {
            let e = parse_oidc_credentials(digest, bad).unwrap_err().to_string();
            assert!(!e.contains("s3cret"), "{e}");
        }
    }
}
