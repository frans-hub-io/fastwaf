//! Secrets that the installation gives the data plane.

use std::sync::Arc;

/// The values of mounted Secrets. They change while the data plane runs, so a plugin asks for
/// one each time it needs it.
pub trait SecretValues: Send + Sync + 'static {
    /// The value of `key` in the Secret `secret`. Must not block.
    fn get(&self, secret: &str, key: &str) -> Option<Arc<[u8]>>;
}

impl std::fmt::Debug for dyn SecretValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValues")
    }
}
