//! Request guards, checked before the rate limits:
//!
//! - [`reputation`]: the client address against a compiled address set (`ip-reputation`);
//! - [`adaptive`]: layer-7 protection against a learned baseline (`adaptive-protection`).

pub mod adaptive;
pub mod reputation;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use fastwaf_core::{Digest, PluginRegistry};

/// Registers both guards.
pub fn register(registry: &mut PluginRegistry) {
    registry.guards.push(Arc::new(reputation::IpReputation));
    registry.guards.push(Arc::new(adaptive::AdaptiveProtection));
}

/// Values shared by every policy (and by the next snapshot) that names the same object.
pub(crate) struct Shared<T>(LazyLock<Mutex<HashMap<String, Weak<T>>>>);

impl<T> Shared<T> {
    pub(crate) const fn new() -> Self {
        Shared(LazyLock::new(|| Mutex::new(HashMap::new())))
    }

    pub(crate) fn get<E>(
        &self,
        key: &Digest,
        make: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        let key = key.to_string();
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = all.get(&key).and_then(Weak::upgrade) {
            return Ok(v);
        }
        all.retain(|_, v| v.strong_count() > 0);
        let v = Arc::new(make()?);
        all.insert(key, Arc::downgrade(&v));
        Ok(v)
    }
}
