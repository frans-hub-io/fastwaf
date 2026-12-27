//! Listener certificate validation (§3.5, GW-19): a `kubernetes.io/tls` Secret of at most
//! 64 KiB whose key matches the leaf becomes one `GW_TLS_CERT` object. Errors never contain key
//! material. Client CA bundles (`spec.tls.frontend`) come from ConfigMaps and become one
//! `GW_CLIENT_CA` object per listener configuration.

use base64::Engine;
use fastwaf_core::Digest;
use fastwaf_gw_model::http::{BasicUsersIr, MIN_COOKIE_KEY_BYTES, OidcCredentialsIr};
use fastwaf_gw_model::ir::{NsNameIr, TlsCertIr};
use k8s_openapi::api::core::v1::Secret;
use kube::ResourceExt;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroize;

use crate::model::{CaConfigMapView, SecretView};

/// Largest accepted Secret payload (certificate chain plus key).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
/// Type of a Secret with the client secret and the cookie keys of a login.
pub const LOGIN_SECRET_TYPE: &str = "fastwaf.franshub.io/oidc";
/// Type of a Secret with the users of basic authentication.
pub const BASIC_SECRET_TYPE: &str = "fastwaf.franshub.io/basic-auth";
/// Largest data of a Secret of either type.
pub const MAX_LOGIN_SECRET_BYTES: usize = 32 * 1024;
/// Largest accepted `ca.crt` of a client CA ConfigMap.
pub const MAX_CA_BYTES: usize = 64 * 1024;

/// A listener certificate as the snapshot carries it, shared by the listeners that reference
/// it. The key is zeroed when the last of them drops it.
#[derive(Debug)]
pub struct ListenerCert(TlsCertIr);

impl ListenerCert {
    /// Takes `cert`.
    pub fn new(cert: TlsCertIr) -> Self {
        ListenerCert(cert)
    }
}

impl std::ops::Deref for ListenerCert {
    type Target = TlsCertIr;

    fn deref(&self) -> &TlsCertIr {
        &self.0
    }
}

impl Drop for ListenerCert {
    fn drop(&mut self) {
        self.0.key_pem.zeroize();
    }
}

/// The secrets of an authentication as the snapshot carries them, zeroed when the last user
/// drops them.
#[derive(Debug)]
pub enum LoginSecret {
    /// Of [`LOGIN_SECRET_TYPE`].
    Oidc(OidcCredentialsIr),
    /// Of [`BASIC_SECRET_TYPE`].
    Basic(BasicUsersIr),
}

impl Drop for LoginSecret {
    fn drop(&mut self) {
        match self {
            LoginSecret::Oidc(o) => {
                o.client_secret.zeroize();
                o.cookie_keys.zeroize();
            }
            LoginSecret::Basic(b) => b.file.zeroize(),
        }
    }
}

/// What is in a Secret of [`LOGIN_SECRET_TYPE`] or [`BASIC_SECRET_TYPE`], or why it is not
/// usable. A login has `client-secret` as text, `cookie-key` and optionally
/// `cookie-key-previous` as bytes; basic authentication has `auth`, a file of `htpasswd`.
pub fn login_secret(secret: &Secret, salt_key: &[u8]) -> Result<LoginSecret, String> {
    let type_ = secret.type_.as_deref().unwrap_or_default();
    if type_ != LOGIN_SECRET_TYPE && type_ != BASIC_SECRET_TYPE {
        return Err(format!(
            "Secret type is {type_:?}, not {LOGIN_SECRET_TYPE} or {BASIC_SECRET_TYPE}"
        ));
    }
    let data = secret.data.iter().flatten();
    if data.clone().map(|(_, v)| v.0.len()).sum::<usize>() > MAX_LOGIN_SECRET_BYTES {
        return Err(format!(
            "Secret is larger than {MAX_LOGIN_SECRET_BYTES} bytes"
        ));
    }
    let find = |name: &str| data.clone().find(|(k, _)| *k == name).map(|(_, v)| &v.0);
    let salt = salt_of(
        salt_key,
        &secret.uid().unwrap_or_default(),
        &secret.resource_version().unwrap_or_default(),
    );
    if type_ == BASIC_SECRET_TYPE {
        let file = find("auth").and_then(|v| std::str::from_utf8(v).ok());
        let file = file.ok_or("the key auth is missing or not text")?;
        // The same check as in the proxy, which must not get a list it cannot use.
        fastwaf_http_core::BasicUsers::parse(file).map_err(|e| format!("the key auth: {e}"))?;
        return Ok(LoginSecret::Basic(BasicUsersIr {
            salt,
            file: file.to_owned(),
        }));
    }
    let text = find("client-secret")
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|v| v.trim_end_matches(['\r', '\n']))
        .filter(|v| !v.is_empty() && !v.contains(char::is_control))
        .ok_or("the key client-secret is missing or not a line of text")?;
    let mut cookie_keys = Vec::new();
    for (name, required) in [("cookie-key", true), ("cookie-key-previous", false)] {
        match find(name) {
            Some(key) if key.len() >= MIN_COOKIE_KEY_BYTES => {
                let key = base64::engine::general_purpose::STANDARD.encode(key);
                cookie_keys.push(key);
            }
            None if !required => {}
            _ => {
                return Err(format!(
                    "the key {name} is missing or shorter than {MIN_COOKIE_KEY_BYTES} bytes"
                ));
            }
        }
    }
    Ok(LoginSecret::Oidc(OidcCredentialsIr {
        salt,
        client_secret: text.to_owned(),
        cookie_keys,
    }))
}

/// The CA certificates of a ConfigMap's `ca.crt`, or why they are not usable. Every certificate
/// must be usable as a trust anchor: the data plane refuses a snapshot whose bundle holds one
/// that is not.
pub fn client_ca(view: &CaConfigMapView) -> Result<Vec<CertificateDer<'static>>, String> {
    if let Some(p) = &view.problem {
        return Err(p.clone());
    }
    let Some(pem) = &view.ca_pem else {
        return Err("the ConfigMap has no key ca.crt".into());
    };
    if pem.len() > MAX_CA_BYTES {
        return Err(format!("ca.crt is larger than {MAX_CA_BYTES} bytes"));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| "ca.crt is not a PEM certificate bundle".to_owned())?;
    if certs.is_empty() {
        return Err("ca.crt holds no certificate".into());
    }
    let mut roots = RootCertStore::empty();
    for (i, c) in certs.iter().enumerate() {
        roots
            .add(c.clone())
            .map_err(|_| format!("certificate {} in ca.crt is not usable as a CA", i + 1))?;
    }
    Ok(certs)
}

/// The certificates as PEM and nothing else: comments, keys or other blocks of the ConfigMap do
/// not reach the snapshot, and editing them does not change it.
pub fn bundle_pem(certs: &[CertificateDer<'_>]) -> String {
    let mut out = String::new();
    for c in certs {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let text = base64::engine::general_purpose::STANDARD.encode(c.as_ref());
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let (line, tail) = rest.split_at(rest.len().min(64));
            out.push_str(line);
            out.push('\n');
            rest = tail;
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// The certificate of a Secret, or why it is not usable.
pub fn certificate(secret: &SecretView, salt_key: &[u8]) -> Result<TlsCertIr, String> {
    if let Some(p) = &secret.problem {
        return Err(p.clone());
    }
    if secret.type_ != "kubernetes.io/tls" {
        return Err(format!(
            "Secret type is {:?}, not kubernetes.io/tls",
            secret.type_
        ));
    }
    if secret.cert_pem.len() + secret.key_pem.len() > MAX_SECRET_BYTES {
        return Err(format!("Secret is larger than {MAX_SECRET_BYTES} bytes"));
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&secret.cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|_| "tls.crt is not a PEM certificate chain".to_owned())?;
    let Some(leaf) = chain.first() else {
        return Err("tls.crt holds no certificate".into());
    };
    let mut key = PrivateKeyDer::from_pem_slice(&secret.key_pem)
        .map_err(|_| "tls.key is not a PEM private key".to_owned())?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key);
    key.zeroize();
    let signer = signer.map_err(|_| "tls.key is not a supported private key".to_owned())?;
    let certified = rustls::sign::CertifiedKey::new(chain.clone(), signer);
    match certified.keys_match() {
        Ok(()) => {}
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(_) => return Err("tls.key does not match the certificate in tls.crt".into()),
    }
    let not_after = fastwaf_snapshot::tls::not_after(leaf)
        .ok_or_else(|| "the certificate has no readable notAfter".to_owned())?;
    let chain_pem = std::str::from_utf8(&secret.cert_pem)
        .map_err(|_| "tls.crt is not UTF-8".to_owned())?
        .to_owned();
    let key_pem = std::str::from_utf8(&secret.key_pem)
        .map_err(|_| "tls.key is not UTF-8".to_owned())?
        .to_owned();
    Ok(TlsCertIr {
        salt: salt(salt_key, secret),
        source: NsNameIr {
            namespace: secret.key.namespace.clone(),
            name: secret.key.name.clone(),
        },
        chain_pem,
        key_pem,
        dns_names: fastwaf_snapshot::tls::dns_sans(leaf),
        not_after,
    })
}

/// 32 hex digits from a per-leadership random key, the Secret uid and resourceVersion: random
/// per (uid, resourceVersion, leader epoch) and stable within one leadership.
fn salt(salt_key: &[u8], secret: &SecretView) -> String {
    salt_of(salt_key, &secret.uid, &secret.resource_version)
}

fn salt_of(salt_key: &[u8], uid: &str, resource_version: &str) -> String {
    let mut input = Vec::with_capacity(salt_key.len() + 128);
    input.extend_from_slice(salt_key);
    input.push(0);
    input.extend_from_slice(uid.as_bytes());
    input.push(0);
    input.extend_from_slice(resource_version.as_bytes());
    Digest::sha256(&input).to_hex()[..32].to_owned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::plan::NsName;

    pub(crate) fn test_pem(file: &str) -> Vec<u8> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fastwaf-snapshot/tests/certs")
            .join(file);
        std::fs::read(path).unwrap()
    }

    pub(crate) fn secret(ns: &str, name: &str, crt: &str, key: &str) -> SecretView {
        SecretView {
            key: NsName {
                namespace: ns.into(),
                name: name.into(),
            },
            uid: format!("uid-{name}"),
            resource_version: "1".into(),
            type_: "kubernetes.io/tls".into(),
            cert_pem: test_pem(crt),
            key_pem: test_pem(key),
            problem: None,
        }
    }

    #[test]
    fn a_matching_pair_is_accepted() {
        let s = secret("app", "c", "server.crt", "server.key");
        let c = certificate(&s, b"k").unwrap();
        assert_eq!(c.salt.len(), 32);
        assert!(!c.dns_names.is_empty());
        assert!(c.not_after > 0);
        assert!(!format!("{c:?}").contains("PRIVATE KEY"));
        assert_ne!(certificate(&s, b"other").unwrap().salt, c.salt);
        assert_eq!(certificate(&s, b"k").unwrap().salt, c.salt);
    }

    pub(crate) fn ca_config_map(ns: &str, name: &str, pem: &str) -> CaConfigMapView {
        CaConfigMapView {
            key: NsName::new(ns, name),
            ca_pem: Some(pem.to_owned()),
            problem: None,
        }
    }

    pub(crate) fn test_ca(file: &str) -> String {
        String::from_utf8(test_pem(file)).unwrap()
    }

    #[test]
    fn client_ca_bundles_keep_certificates_only() {
        let both = format!(
            "# devices\n{}{}{}",
            test_ca("ca.crt"),
            test_ca("server.key"),
            test_ca("ca2.crt")
        );
        let certs = client_ca(&ca_config_map("app", "ca", &both)).unwrap();
        assert_eq!(certs.len(), 2);
        let pem = bundle_pem(&certs);
        assert!(!pem.contains("KEY") && !pem.contains('#'), "{pem}");
        assert!(pem.lines().all(|l| l.len() <= 64));
        assert_eq!(client_ca(&ca_config_map("app", "ca", &pem)).unwrap(), certs);
    }

    #[test]
    fn unusable_client_ca_bundles_are_refused() {
        let e = |v: &CaConfigMapView| client_ca(v).unwrap_err();
        let mut v = ca_config_map("app", "ca", "");
        assert!(e(&v).contains("holds no certificate"));
        v.ca_pem = None;
        assert!(e(&v).contains("no key ca.crt"));
        v.ca_pem = Some(test_ca("server.key"));
        let m = e(&v);
        assert!(m.contains("holds no certificate"), "{m}");
        v.ca_pem = Some("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n".into());
        assert!(e(&v).contains("not a PEM"));
        v.ca_pem = Some(format!(
            "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            test_ca("ca.crt")
        ));
        assert!(e(&v).contains("certificate 2 in ca.crt is not usable"));
        v.ca_pem = Some("x".repeat(MAX_CA_BYTES + 1));
        assert!(e(&v).contains("larger"));
        v.problem = Some("over budget".into());
        assert_eq!(e(&v), "over budget");
    }

    #[test]
    fn mismatches_and_garbage_are_refused() {
        let wrong = secret("app", "c", "server.crt", "controller.key");
        let e = certificate(&wrong, b"k").unwrap_err();
        assert!(e.contains("does not match"), "{e}");
        let mut garbage = secret("app", "c", "server.crt", "server.key");
        garbage.cert_pem = b"not pem".to_vec();
        assert!(certificate(&garbage, b"k").is_err());
        let mut big = secret("app", "c", "server.crt", "server.key");
        big.cert_pem.resize(MAX_SECRET_BYTES + 1, b'\n');
        assert!(certificate(&big, b"k").unwrap_err().contains("larger"));
        let mut opaque = secret("app", "c", "server.crt", "server.key");
        opaque.type_ = "Opaque".into();
        assert!(certificate(&opaque, b"k").is_err());
        let mut dropped = secret("app", "c", "server.crt", "server.key");
        dropped.problem = Some("Secret is larger than 65536 bytes".into());
        assert!(certificate(&dropped, b"k").unwrap_err().contains("larger"));
        let e = certificate(&wrong, b"k").unwrap_err();
        assert!(!e.contains("PRIVATE"));
    }
}
