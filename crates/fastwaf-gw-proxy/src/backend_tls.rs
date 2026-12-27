//! TLS to backends: the trust anchors and the names of a `BackendTLSPolicy`.

use std::sync::{Arc, OnceLock};

use fastwaf_gw_model::http::SanIr;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};

/// The CAs of the system.
fn public_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(found.certs);
        if added == 0 {
            tracing::warn!("no CA certificates on this system; key servers need caCertificates");
        }
        Arc::new(roots)
    }))
}

/// The CAs of `pem`; without it, those of the system.
pub fn trusted_roots(pem: Option<&str>) -> Result<Arc<RootCertStore>, String> {
    let Some(pem) = pem else {
        return Ok(public_roots());
    };
    let failed = |e: &dyn std::fmt::Display| format!("CA certificates: {e}");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|e| failed(&e))?;
        roots.add(cert).map_err(|e| failed(&e))?;
    }
    Ok(Arc::new(roots))
}

/// The client configuration for backends whose certificates chain to `roots`. Without `sans`
/// the certificate must have the name the connection is made for; with them, one of `sans`
/// instead.
pub fn client_config(
    roots: Arc<RootCertStore>,
    sans: &[SanIr],
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
    if sans.is_empty() {
        return Ok(Arc::new(
            builder.with_root_certificates(roots).with_no_client_auth(),
        ));
    }
    let chain = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|e| e.to_string())?;
    let verifier = SubjectNames {
        chain,
        sans: sans.to_vec(),
    };
    Ok(Arc::new(
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    ))
}

/// Verifies the chain as usual and the subject alternative names against a list.
#[derive(Debug)]
struct SubjectNames {
    chain: Arc<WebPkiServerVerifier>,
    sans: Vec<SanIr>,
}

impl SubjectNames {
    fn verify(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.chain
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
    }
}

fn is_wrong_name(e: &Error) -> bool {
    matches!(
        e,
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        )
    )
}

impl ServerCertVerifier for SubjectNames {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // The verifier checks the name last, so a wrong name means that the chain is good.
        match self.verify(leaf, intermediates, server_name, ocsp, now) {
            Err(e) if !is_wrong_name(&e) => return Err(e),
            _ => {}
        }
        let names = crate::certid::peer_cert(leaf);
        for san in &self.sans {
            let found = match san {
                SanIr::Uri { value } => names.uris.iter().any(|u| u == value),
                SanIr::Dns { value } if value.starts_with("*.") => {
                    names.dns.iter().any(|d| d.eq_ignore_ascii_case(value))
                }
                SanIr::Dns { value } => ServerName::try_from(value.as_str())
                    .is_ok_and(|name| self.verify(leaf, intermediates, &name, ocsp, now).is_ok()),
            };
            if found {
                return Ok(ServerCertVerified::assertion());
            }
        }
        Err(Error::InvalidCertificate(CertificateError::NotValidForName))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.chain.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.chain.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};

    use super::*;

    fn check(sans: &[SanIr], other_ca: bool) -> Result<(), Error> {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = ca.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec!["orders.example.com".into()]).unwrap();
        leaf.subject_alt_names.push(SanType::URI(
            "spiffe://example.com/orders".try_into().unwrap(),
        ));
        let leaf = leaf
            .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
            .unwrap();
        let trusted = if other_ca {
            ca.self_signed(&KeyPair::generate().unwrap()).unwrap()
        } else {
            root
        };
        let mut roots = RootCertStore::empty();
        roots.add(trusted.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let chain = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        SubjectNames {
            chain,
            sans: sans.to_vec(),
        }
        .verify_server_cert(
            leaf.der(),
            &[],
            &ServerName::try_from("sni.example.com").unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
    }

    fn dns(value: &str) -> SanIr {
        SanIr::Dns {
            value: value.into(),
        }
    }

    fn uri(value: &str) -> SanIr {
        SanIr::Uri {
            value: value.into(),
        }
    }

    #[test]
    fn one_listed_name_is_enough_and_the_chain_must_hold() {
        let good = uri("spiffe://example.com/orders");
        assert!(check(&[dns("orders.example.com")], false).is_ok());
        assert!(check(&[dns("other.example.com"), good.clone()], false).is_ok());
        assert!(check(&[dns("sni.example.com")], false).is_err());
        assert!(check(&[dns("*.example.com")], false).is_err());
        assert!(check(&[uri("spiffe://example.com/other")], false).is_err());
        assert!(check(&[good], true).is_err());
    }
}
