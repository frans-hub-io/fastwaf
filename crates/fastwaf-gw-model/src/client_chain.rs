//! The size limit of a presented client certificate chain.
//!
//! rustls takes a certificate message of up to 64 KiB, and only the certificates a path needs
//! are ever parsed. [`BoundedClientVerifier`] refuses a longer chain before the inner verifier
//! sees it, so neither the session nor a session ticket ever holds one.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, SignatureScheme,
};

/// Largest client certificate chain in DER bytes, leaf included. A chain of five RSA-4096
/// certificates is about 7 KiB.
pub const MAX_CLIENT_CHAIN_BYTES: usize = 16 * 1024;
/// Most certificates in a client certificate chain, leaf included.
pub const MAX_CLIENT_CHAIN_CERTS: usize = 8;

/// The handshake error of a chain over [`MAX_CLIENT_CHAIN_BYTES`] or
/// [`MAX_CLIENT_CHAIN_CERTS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientChainTooLarge;

impl fmt::Display for ClientChainTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "client certificate chain over {MAX_CLIENT_CHAIN_CERTS} certificates or \
             {MAX_CLIENT_CHAIN_BYTES} bytes"
        )
    }
}

impl std::error::Error for ClientChainTooLarge {}

/// Whether `e` is the refusal of a chain that is too large.
pub fn is_chain_too_large(e: &CertificateError) -> bool {
    matches!(e, CertificateError::Other(OtherError(inner)) if inner.is::<ClientChainTooLarge>())
}

/// A client certificate verifier that refuses a chain over the limits and leaves everything
/// else to the verifier it wraps.
#[derive(Debug)]
pub struct BoundedClientVerifier(pub Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for BoundedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let bytes = intermediates
            .iter()
            .fold(end_entity.len(), |n, c| n.saturating_add(c.len()));
        if intermediates.len() >= MAX_CLIENT_CHAIN_CERTS || bytes > MAX_CLIENT_CHAIN_BYTES {
            return Err(Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(ClientChainTooLarge)),
            )));
        }
        self.0.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.0.requires_raw_public_keys()
    }
}
