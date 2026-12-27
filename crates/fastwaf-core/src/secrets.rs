//! Secrets that the installation gives the data plane.

use std::sync::Arc;

/// The values of mounted Secrets. They change while the data plane runs, so a plugin asks for
/// one each time it needs it.
pub trait SecretValues: Send + Sync + 'static {
    /// The value of `key` in the Secret `secret`. Must not block.
    fn get(&self, secret: &str, key: &str) -> Option<Arc<[u8]>>;

    /// True in a tool that evaluates policies without the Secrets of an installation: checks
    /// that need one are left out. Everywhere else a missing value refuses the request.
    fn offline(&self) -> bool {
        false
    }
}

/// The Secrets of a tool that has none.
pub struct OfflineSecrets;

impl SecretValues for OfflineSecrets {
    fn get(&self, _secret: &str, _key: &str) -> Option<Arc<[u8]>> {
        None
    }

    fn offline(&self) -> bool {
        true
    }
}

impl std::fmt::Debug for dyn SecretValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValues")
    }
}
