//! Listener keys and login secrets in memory only, apart from the object cache (GW-18,
//! contract §3.5).
//!
//! The sink routes every chunk of a `GW_TLS_CERT` or `GW_OIDC_CREDENTIALS` object here instead
//! of into the `ObjectCache`. The reassembled bytes are parsed at once and overwritten with
//! zeros ([`parse_tls_cert`] makes a rustls `CertifiedKey`, [`parse_oidc_credentials`] buffers
//! that are zeroed when dropped). The store holds the secrets of the current and the previous
//! manifest only. Its digests are never listed in `HelloAck.cached` and never served to `Fetch`;
//! `Debug`, logs and metrics show digests and counts, never secret bytes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use fastwaf_core::{Digest, SnapshotError};
use fastwaf_gw_model::apply::{
    BasicUsersFile, ListenerCert, OidcCredentials, SecretMap, parse_basic_users,
    parse_oidc_credentials, parse_tls_cert,
};
use fastwaf_snapshot::{Manifest, ObjectKind};

use crate::conn::lock;

enum Secret {
    Cert(Arc<ListenerCert>),
    Oidc(Arc<OidcCredentials>),
    Basic(Arc<BasicUsersFile>),
}

#[derive(Default)]
struct Inner {
    held: HashMap<Digest, Secret>,
    current: HashSet<Digest>,
    previous: HashSet<Digest>,
}

/// Parsed secret objects by object digest.
#[derive(Default)]
pub struct KeyStore {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyStore")
            .field("held", &self.len())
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

    /// Objects held.
    pub fn len(&self) -> usize {
        lock(&self.inner).held.len()
    }

    /// True when nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the object with this digest is held.
    pub fn contains(&self, digest: &Digest) -> bool {
        lock(&self.inner).held.contains_key(digest)
    }

    /// The certificate with this digest.
    pub fn get(&self, digest: &Digest) -> Option<Arc<ListenerCert>> {
        match lock(&self.inner).held.get(digest) {
            Some(Secret::Cert(c)) => Some(Arc::clone(c)),
            _ => None,
        }
    }

    /// Parses a reassembled object of a secret kind (its bytes are zeroed) and keeps it.
    pub fn insert_object(
        &self,
        kind: ObjectKind,
        digest: Digest,
        bytes: Vec<u8>,
    ) -> Result<(), SnapshotError> {
        let secret = match kind {
            ObjectKind::GwOidcCredentials => {
                Secret::Oidc(Arc::new(parse_oidc_credentials(digest, bytes)?))
            }
            ObjectKind::GwBasicUsers => Secret::Basic(Arc::new(parse_basic_users(digest, bytes)?)),
            _ => Secret::Cert(Arc::new(parse_tls_cert(digest, bytes)?)),
        };
        lock(&self.inner).held.insert(digest, secret);
        Ok(())
    }

    /// The secret objects `manifest` names (those held).
    pub fn secrets_for(&self, manifest: &Manifest) -> SecretMap {
        let inner = lock(&self.inner);
        let mut out = SecretMap::default();
        for d in secrets(manifest) {
            match inner.held.get(&d) {
                Some(Secret::Cert(c)) => {
                    out.certs.insert(d, Arc::clone(c));
                }
                Some(Secret::Oidc(c)) => {
                    out.oidc.insert(d, Arc::clone(c));
                }
                Some(Secret::Basic(u)) => {
                    out.basic.insert(d, Arc::clone(u));
                }
                None => {}
            }
        }
        out
    }

    /// Drops every object that is neither in the current nor in the previous manifest:
    /// the secrets of an offer that was refused.
    pub fn discard_uncommitted(&self) {
        let mut inner = lock(&self.inner);
        let Inner {
            held,
            current,
            previous,
        } = &mut *inner;
        held.retain(|d, _| current.contains(d) || previous.contains(d));
    }

    /// `manifest` is now current: keep its objects and the previous manifest's, drop the
    /// rest.
    pub fn commit(&self, manifest: &Manifest) {
        let mut inner = lock(&self.inner);
        let current: HashSet<Digest> = secrets(manifest).collect();
        inner.previous = std::mem::replace(&mut inner.current, current);
        let Inner {
            held,
            current,
            previous,
        } = &mut *inner;
        held.retain(|d, _| current.contains(d) || previous.contains(d));
    }
}
