//! Listener keys in memory only, apart from the object cache (GW-18, contract §3.5).
//!
//! The sink routes every chunk of a `GW_TLS_CERT` object here instead of into the
//! `ObjectCache`. The reassembled bytes are parsed at once into a rustls `CertifiedKey` and
//! overwritten with zeros ([`fastwaf_gw_model::apply::parse_tls_cert`]). The store holds the
//! certificates of the current and the previous manifest only. Its digests are never listed
//! in `HelloAck.cached` and never served to `Fetch`; `Debug`, logs and metrics show digests and
//! counts, never key bytes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use fastwaf_core::{Digest, SnapshotError};
use fastwaf_gw_model::apply::{CertMap, ListenerCert, parse_tls_cert};
use fastwaf_snapshot::Manifest;

use crate::conn::lock;

#[derive(Default)]
struct Inner {
    certs: HashMap<Digest, Arc<ListenerCert>>,
    current: HashSet<Digest>,
    previous: HashSet<Digest>,
}

/// Parsed listener certificates by object digest.
#[derive(Default)]
pub struct KeyStore {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyStore")
            .field("certs", &self.len())
            .finish()
    }
}

fn secrets(manifest: &Manifest) -> impl Iterator<Item = Digest> + '_ {
    manifest
        .objects
        .iter()
        .filter(|o| o.kind.is_secret())
        .map(|o| o.digest)
}

impl KeyStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Certificates held.
    pub fn len(&self) -> usize {
        lock(&self.inner).certs.len()
    }

    /// True when no certificate is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the certificate with this digest is held.
    pub fn contains(&self, digest: &Digest) -> bool {
        lock(&self.inner).certs.contains_key(digest)
    }

    /// The certificate with this digest.
    pub fn get(&self, digest: &Digest) -> Option<Arc<ListenerCert>> {
        lock(&self.inner).certs.get(digest).cloned()
    }

    /// Parses a reassembled object (its bytes are zeroed) and keeps it.
    pub fn insert_object(&self, digest: Digest, bytes: Vec<u8>) -> Result<(), SnapshotError> {
        let cert = parse_tls_cert(digest, bytes)?;
        lock(&self.inner).certs.insert(digest, Arc::new(cert));
        Ok(())
    }

    /// The certificates `manifest` names (those held).
    pub fn certs_for(&self, manifest: &Manifest) -> CertMap {
        let inner = lock(&self.inner);
        secrets(manifest)
            .filter_map(|d| inner.certs.get(&d).map(|c| (d, Arc::clone(c))))
            .collect()
    }

    /// Drops every certificate that is neither in the current nor in the previous manifest:
    /// the keys of an offer that was refused.
    pub fn discard_uncommitted(&self) {
        let mut inner = lock(&self.inner);
        let Inner {
            certs,
            current,
            previous,
        } = &mut *inner;
        certs.retain(|d, _| current.contains(d) || previous.contains(d));
    }

    /// `manifest` is now current: keep its certificates and the previous manifest's, drop the
    /// rest.
    pub fn commit(&self, manifest: &Manifest) {
        let mut inner = lock(&self.inner);
        let current: HashSet<Digest> = secrets(manifest).collect();
        inner.previous = std::mem::replace(&mut inner.current, current);
        let Inner {
            certs,
            current,
            previous,
        } = &mut *inner;
        certs.retain(|d, _| current.contains(d) || previous.contains(d));
    }
}
