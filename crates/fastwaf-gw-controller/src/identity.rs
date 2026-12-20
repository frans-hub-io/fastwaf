//! Per-Gateway proxy identity (contract amendment A24-C).
//!
//! The controller issues each Gateway's proxies their own snapshot server certificate, signed by
//! the chart's gateway CA, with the DNS SAN `<gateway uid>.gateway.<proxy SAN>`. It stores the
//! certificate in the Secret `<object name>-tls` in its own namespace, owned by the Gateway's
//! Deployment, and pushes a Gateway's snapshot only over connections whose server certificate
//! carries that Gateway's SAN. A proxy of another Gateway, or a pod that reuses the address of a
//! deleted proxy, cannot complete the handshake.

use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Datelike, Utc};
use fastwaf_core::Digest;
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use zeroize::{Zeroize, Zeroizing};

use crate::plan::NsName;
use crate::provision::{GATEWAY_ANNOTATION, GATEWAY_UID_ANNOTATION, MANAGED_BY};

/// Annotation with the certificate's `notAfter` (unix seconds).
pub const NOT_AFTER_ANNOTATION: &str = "fastwaf.franshub.io/not-after";
/// Annotation with the sha256 of the issuing CA certificate (PEM).
pub const CA_ANNOTATION: &str = "fastwaf.franshub.io/ca-sha256";
/// Default certificate validity.
pub const DEFAULT_VALIDITY_DAYS: u32 = 365;
/// Default renewal window before `notAfter`.
pub const DEFAULT_RENEW_BEFORE_DAYS: u32 = 30;

/// Where the issuing CA is read from and how long issued certificates live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerFiles {
    /// CA certificate (PEM).
    pub cert: PathBuf,
    /// CA private key (PEM).
    pub key: PathBuf,
    /// Validity of issued certificates in days.
    pub validity_days: u32,
    /// Issued certificates are renewed this many days before they expire.
    pub renew_before_days: u32,
}

impl Default for IssuerFiles {
    fn default() -> Self {
        IssuerFiles {
            cert: PathBuf::from("/etc/fastwaf/gateway-ca/tls.crt"),
            key: PathBuf::from("/etc/fastwaf/gateway-ca/tls.key"),
            validity_days: DEFAULT_VALIDITY_DAYS,
            renew_before_days: DEFAULT_RENEW_BEFORE_DAYS,
        }
    }
}

/// The DNS name a Gateway's proxy certificate carries and the controller verifies.
pub fn server_name(uid: &str, proxy_san: &str) -> Option<String> {
    let ok = !uid.is_empty()
        && uid.len() <= 63
        && uid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !uid.starts_with('-')
        && !uid.ends_with('-');
    ok.then(|| format!("{uid}.gateway.{proxy_san}"))
}

/// The issuing CA, loaded.
pub struct IssuingCa {
    cert_pem: String,
    key: KeyPair,
    digest: String,
}

impl std::fmt::Debug for IssuingCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuingCa")
            .field("sha256", &self.digest)
            .finish_non_exhaustive()
    }
}

/// A certificate issued for one Gateway. `Debug` never shows the key.
pub struct IssuedCert {
    /// Leaf certificate (PEM).
    pub cert_pem: String,
    /// Private key (PEM), zeroed on drop.
    pub key_pem: Zeroizing<String>,
    /// `notAfter`, unix seconds.
    pub not_after: i64,
}

impl std::fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCert")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

fn ymd(t: DateTime<Utc>) -> (i32, u8, u8) {
    (
        t.year(),
        u8::try_from(t.month()).unwrap_or(1),
        u8::try_from(t.day()).unwrap_or(1),
    )
}

impl IssuingCa {
    /// Loads the CA certificate and key.
    pub fn load(files: &IssuerFiles) -> Result<IssuingCa, String> {
        let cert_pem = std::fs::read_to_string(&files.cert)
            .map_err(|e| format!("gateway CA certificate {}: {e}", files.cert.display()))?;
        let key_pem = Zeroizing::new(
            std::fs::read_to_string(&files.key)
                .map_err(|e| format!("gateway CA key {}: {e}", files.key.display()))?,
        );
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// From PEM text.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<IssuingCa, String> {
        let key = KeyPair::from_pem(key_pem)
            .map_err(|_| "the gateway CA key does not parse".to_owned())?;
        Issuer::from_ca_cert_pem(cert_pem, &key)
            .map_err(|_| "the gateway CA certificate does not parse".to_owned())?;
        Ok(IssuingCa {
            digest: Digest::sha256(cert_pem.as_bytes()).to_hex(),
            cert_pem: cert_pem.to_owned(),
            key,
        })
    }

    /// sha256 of the CA certificate PEM.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The CA certificate PEM.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Issues the proxy server certificate of the Gateway with `uid`.
    pub fn issue(
        &self,
        object_name: &str,
        server_name: &str,
        now: DateTime<Utc>,
        validity_days: u32,
    ) -> Result<IssuedCert, String> {
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, &self.key)
            .map_err(|_| "the gateway CA certificate does not parse".to_owned())?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("key generation: {e}"))?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, object_name);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::DnsName(
            server_name
                .try_into()
                .map_err(|_| format!("{server_name} is not a DNS name"))?,
        )];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let mut serial = [0u8; 16];
        getrandom::fill(&mut serial).map_err(|e| format!("random serial: {e}"))?;
        serial[0] &= 0x7f;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let (y, m, d) = ymd(now - chrono::Duration::days(1));
        params.not_before = rcgen::date_time_ymd(y, m, d);
        let (y, m, d) = ymd(now + chrono::Duration::days(i64::from(validity_days.max(2))));
        params.not_after = rcgen::date_time_ymd(y, m, d);
        let cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| format!("signing: {e}"))?;
        let not_after = fastwaf_snapshot::tls::not_after(cert.der())
            .ok_or_else(|| "the issued certificate has no notAfter".to_owned())?;
        Ok(IssuedCert {
            cert_pem: cert.pem(),
            key_pem: Zeroizing::new(leaf_key.serialize_pem()),
            not_after,
        })
    }
}

/// Name of a Gateway's proxy certificate Secret.
pub fn secret_name(object_name: &str) -> String {
    format!("{object_name}-tls")
}

/// A Gateway's proxy certificate Secret. `Debug` never shows the data, and the data is zeroed
/// on drop.
pub struct ProxySecret(pub Secret);

impl std::fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySecret")
            .field("name", &self.0.metadata.name)
            .finish_non_exhaustive()
    }
}

impl Drop for ProxySecret {
    fn drop(&mut self) {
        if let Some(data) = self.0.data.as_mut() {
            for v in data.values_mut() {
                v.0.zeroize();
            }
        }
    }
}

/// The Secret holding `cert` for the Gateway, owned by its Deployment.
pub fn secret_object(
    namespace: &str,
    object_name: &str,
    gateway: &NsName,
    uid: &str,
    deployment_uid: &str,
    ca: &IssuingCa,
    cert: &IssuedCert,
) -> ProxySecret {
    let annotations = BTreeMap::from([
        (GATEWAY_ANNOTATION.to_owned(), gateway.to_string()),
        (GATEWAY_UID_ANNOTATION.to_owned(), uid.to_owned()),
        (NOT_AFTER_ANNOTATION.to_owned(), cert.not_after.to_string()),
        (CA_ANNOTATION.to_owned(), ca.digest().to_owned()),
    ]);
    let data = BTreeMap::from([
        (
            "tls.crt".to_owned(),
            ByteString(cert.cert_pem.as_bytes().to_vec()),
        ),
        (
            "tls.key".to_owned(),
            ByteString(cert.key_pem.as_bytes().to_vec()),
        ),
        (
            "ca.crt".to_owned(),
            ByteString(ca.cert_pem().as_bytes().to_vec()),
        ),
    ]);
    ProxySecret(Secret {
        metadata: ObjectMeta {
            name: Some(secret_name(object_name)),
            namespace: Some(namespace.to_owned()),
            labels: Some(BTreeMap::from([(
                "app.kubernetes.io/managed-by".to_owned(),
                MANAGED_BY.to_owned(),
            )])),
            annotations: Some(annotations),
            owner_references: Some(vec![OwnerReference {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: object_name.to_owned(),
                uid: deployment_uid.to_owned(),
                ..OwnerReference::default()
            }]),
            ..ObjectMeta::default()
        },
        type_: Some("kubernetes.io/tls".into()),
        data: Some(data),
        ..Secret::default()
    })
}

/// Whether an existing Secret still serves the Gateway: same Gateway, same uid, the current CA,
/// owned by the current Deployment, and not inside the renewal window.
pub fn secret_current(
    meta: &ObjectMeta,
    gateway: &NsName,
    uid: &str,
    deployment_uid: &str,
    ca_digest: &str,
    now: DateTime<Utc>,
    renew_before_days: u32,
) -> bool {
    let ann = |k: &str| {
        meta.annotations
            .as_ref()
            .and_then(|a| a.get(k))
            .map(String::as_str)
            .unwrap_or_default()
    };
    let not_after: i64 = ann(NOT_AFTER_ANNOTATION).parse().unwrap_or(0);
    let owned = meta
        .owner_references
        .as_ref()
        .is_some_and(|o| o.iter().any(|r| r.uid == deployment_uid));
    ann(GATEWAY_ANNOTATION) == gateway.to_string()
        && ann(GATEWAY_UID_ANNOTATION) == uid
        && ann(CA_ANNOTATION) == ca_digest
        && owned
        && not_after - i64::from(renew_before_days) * 86_400 > now.timestamp()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    pub(crate) fn test_ca() -> IssuingCa {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test gateway CA");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = p.self_signed(&key).unwrap();
        IssuingCa::from_pem(&cert.pem(), &key.serialize_pem()).unwrap()
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-20T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn issued_certificates_name_only_their_gateway_and_chain_to_the_ca() {
        let ca = test_ca();
        let uid = "0b9f3c5e-2d4a-4e8b-9a61-5c2f1e7d8a90";
        let name = server_name(uid, "fastwaf-gateway-proxy.fastwaf-system.svc").unwrap();
        let c = ca.issue("fwgw-x", &name, now(), 30).unwrap();
        let leaf = CertificateDer::from_pem_slice(c.cert_pem.as_bytes()).unwrap();
        assert_eq!(fastwaf_snapshot::tls::dns_sans(&leaf), vec![name.clone()]);
        assert!(fastwaf_snapshot::tls::san_matches(&leaf, &name));
        assert!(!fastwaf_snapshot::tls::san_matches(
            &leaf,
            &server_name(
                "11111111-2222-3333-4444-555555555555",
                "fastwaf-gateway-proxy.fastwaf-system.svc"
            )
            .unwrap()
        ));
        assert!(c.not_after > now().timestamp() + 29 * 86_400);
        assert!(c.key_pem.contains("PRIVATE KEY"));
        assert!(!format!("{c:?}").contains("PRIVATE"));
        let ca_der = CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let sn = rustls::pki_types::ServerName::try_from(name.clone()).unwrap();
        let at = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from(now().timestamp()).unwrap(),
        ));
        verifier
            .verify_server_cert(&leaf, &[], &sn, &[], at)
            .expect("the leaf verifies against the CA for its own name");
        let other = rustls::pki_types::ServerName::try_from(
            "fastwaf-gateway-proxy.fastwaf-system.svc".to_owned(),
        )
        .unwrap();
        assert!(
            verifier
                .verify_server_cert(&leaf, &[], &other, &[], at)
                .is_err(),
            "the shared proxy name is not in a per-Gateway certificate"
        );
    }

    #[test]
    fn server_names_need_a_dns_safe_uid() {
        assert!(server_name("", "p.ns.svc").is_none());
        assert!(server_name("Upper", "p.ns.svc").is_none());
        assert!(server_name("a.b", "p.ns.svc").is_none());
        assert!(server_name(&"a".repeat(64), "p.ns.svc").is_none());
        assert_eq!(
            server_name("abc-1", "p.ns.svc").as_deref(),
            Some("abc-1.gateway.p.ns.svc")
        );
    }

    #[test]
    fn secrets_are_current_only_for_the_same_gateway_ca_owner_and_time() {
        let ca = test_ca();
        let gw = NsName::new("app", "gw");
        let name = server_name("u-1", "p.ns.svc").unwrap();
        let c = ca.issue("fwgw-x", &name, now(), 365).unwrap();
        let secret = secret_object("fastwaf-system", "fwgw-x", &gw, "u-1", "d-1", &ca, &c);
        assert_eq!(secret.0.metadata.name.as_deref(), Some("fwgw-x-tls"));
        assert_eq!(secret.0.type_.as_deref(), Some("kubernetes.io/tls"));
        assert!(!format!("{secret:?}").contains("PRIVATE"));
        let meta = &secret.0.metadata;
        let ok = |gw: &NsName, uid: &str, dep: &str, ca: &str, at: DateTime<Utc>| {
            secret_current(meta, gw, uid, dep, ca, at, 30)
        };
        assert!(ok(&gw, "u-1", "d-1", ca.digest(), now()));
        assert!(!ok(
            &NsName::new("app", "other"),
            "u-1",
            "d-1",
            ca.digest(),
            now()
        ));
        assert!(!ok(&gw, "u-2", "d-1", ca.digest(), now()));
        assert!(!ok(&gw, "u-1", "d-2", ca.digest(), now()));
        assert!(!ok(&gw, "u-1", "d-1", "other", now()));
        assert!(!ok(
            &gw,
            "u-1",
            "d-1",
            ca.digest(),
            now() + chrono::Duration::days(340)
        ));
    }
}
