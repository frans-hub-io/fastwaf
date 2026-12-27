//! What callers used in a period, counted over all pods.

use bytes::Bytes;

/// One counter.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UsageKey {
    /// The policy.
    pub scope: String,
    /// Name of the budget in the policy.
    pub budget: String,
    /// Who used it: opaque bytes that may hold an identity or a credential, so a store must not
    /// send them as they are.
    pub caller: Bytes,
    /// Number of the period since 1970-01-01 UTC.
    pub period: u64,
    /// Length of the period.
    pub period_ms: u64,
}

/// Counters that all pods share. A pod also counts on its own, so a store that does not answer
/// makes a budget looser, never closed. Neither method may block.
pub trait SharedUsage: Send + Sync + 'static {
    /// Adds what a request used in this pod.
    fn add(&self, key: &UsageKey, amount: u64);
    /// What all pods used, as far as this pod knows; asks for a newer number in the background.
    fn total(&self, key: &UsageKey) -> Option<u64>;
}

impl std::fmt::Debug for dyn SharedUsage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedUsage")
    }
}
