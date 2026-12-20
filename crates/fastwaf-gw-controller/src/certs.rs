//! Listener certificate validation (§3.5, GW-19): a `kubernetes.io/tls` Secret of at most
//! 64 KiB whose key matches the leaf becomes one `GW_TLS_CERT` object. Errors never contain key
//! material.

use fastwaf_core::Digest;
use fastwaf_gw_model::ir::{NsNameIr, TlsCertIr};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroize;

use crate::model::SecretView;

/// Largest accepted Secret payload (certificate chain plus key).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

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
    let mut input = Vec::with_capacity(salt_key.len() + 128);
    input.extend_from_slice(salt_key);
    input.push(0);
    input.extend_from_slice(secret.uid.as_bytes());
    input.push(0);
    input.extend_from_slice(secret.resource_version.as_bytes());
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
