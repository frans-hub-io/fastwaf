//! Client certificates made at test time: chosen expiry, key type and chain.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fastwaf_core::Digest;
use fastwaf_gw_model::ir::{ClientCaIr, NsNameIr};
use fastwaf_snapshot::ObjectKind;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::common::World;

pub const NEVER: u64 = 4_000_000_000;

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A client CA, optionally with intermediates below it, that signs client certificates.
pub struct ClientPki {
    root_pem: String,
    issuer: Issuer<'static, KeyPair>,
    intermediates: Vec<CertificateDer<'static>>,
}

/// A client certificate with its chain (leaf first) and key.
#[derive(Clone)]
pub struct ClientCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Vec<u8>,
    pub leaf_pem: String,
    pub key_pem: String,
}

fn params(cn: &str, not_after: u64) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.not_before = rcgen::date_time_ymd(2020, 1, 1);
    p.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_after);
    p
}

fn ca_params(cn: &str, not_after: u64) -> CertificateParams {
    let mut p = params(cn, not_after);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p
}

fn copy(key: &KeyPair) -> KeyPair {
    KeyPair::try_from(key.serialize_der().as_slice()).unwrap()
}

impl ClientPki {
    /// A root and `intermediates` CAs below it; `intermediate_not_after` is the expiry of the
    /// intermediates. Every CA uses the key type of `key`.
    pub fn with(key: &KeyPair, intermediates: usize, intermediate_not_after: u64) -> Self {
        let root = ca_params("test root", NEVER);
        let root_pem = root.self_signed(key).unwrap().pem();
        let mut issuer = Issuer::new(root, copy(key));
        let mut chain = Vec::new();
        for i in 0..intermediates {
            let p = ca_params(&format!("test intermediate {i}"), intermediate_not_after);
            let cert = p.signed_by(key, &issuer).unwrap();
            chain.insert(0, cert.der().clone());
            issuer = Issuer::new(p, copy(key));
        }
        ClientPki {
            root_pem,
            issuer,
            intermediates: chain,
        }
    }

    /// A root alone, ECDSA P-256.
    pub fn new() -> Self {
        Self::with(&KeyPair::generate().unwrap(), 0, NEVER)
    }

    /// A client certificate for `cn` that expires at `not_after` (unix seconds).
    pub fn issue(&self, cn: &str, not_after: u64) -> ClientCert {
        self.issue_for(&KeyPair::generate().unwrap(), cn, not_after)
    }

    pub fn issue_for(&self, key: &KeyPair, cn: &str, not_after: u64) -> ClientCert {
        self.issue_named(key, cn, &[], not_after)
    }

    /// [`ClientPki::issue_for`] with the DNS names `dns`.
    pub fn issue_named(
        &self,
        key: &KeyPair,
        cn: &str,
        dns: &[String],
        not_after: u64,
    ) -> ClientCert {
        let mut p = params(cn, not_after);
        p.subject_alt_names.extend(
            dns.iter()
                .map(|n| rcgen::SanType::DnsName(n.as_str().try_into().unwrap())),
        );
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf = p.signed_by(key, &self.issuer).unwrap();
        let mut chain = vec![leaf.der().clone()];
        chain.extend(self.intermediates.iter().cloned());
        ClientCert {
            chain,
            key: key.serialize_der(),
            leaf_pem: leaf.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    pub fn root_pem(&self) -> &str {
        &self.root_pem
    }

    /// The `GW_CLIENT_CA` object of the root.
    pub fn add_to(&self, w: &mut World) -> Digest {
        w.builder
            .add(
                ObjectKind::GwClientCa,
                &ClientCaIr {
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: "client-ca".into(),
                    },
                    bundle_pem: self.root_pem.clone(),
                },
            )
            .unwrap()
    }
}

impl ClientCert {
    pub fn chain_bytes(&self) -> usize {
        self.chain.iter().map(|c| c.len()).sum()
    }

    /// The same leaf followed by `n` entries of `size` bytes that are no certificates.
    pub fn padded(&self, n: usize, size: usize) -> Self {
        let mut c = self.clone();
        c.chain
            .extend((0..n).map(|_| CertificateDer::from(vec![0_u8; size])));
        c
    }

    /// A client that presents this certificate, trusts the server test CA and keeps its own
    /// session store.
    pub fn config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::pem::PemObject;
        for c in CertificateDer::pem_slice_iter(super::common::read_cert("ca.crt").as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let key = PrivateKeyDer::try_from(self.key.clone()).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(self.chain.clone(), key)
            .unwrap(),
        )
    }
}
