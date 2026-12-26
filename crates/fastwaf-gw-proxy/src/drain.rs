//! Staged drain (GW-3, GW-12).
//!
//! `N` sessions are spread over `window`: in each 1 s slot at most `ceil(N / window_s)` are
//! closed, in an order shuffled by a per-pod seed. Each session is told to drain (stop reading
//! from its client, flush its out-queue for at most `flush`, send the protocol goodbye,
//! close); the session task does the rest. [`schedule`] is pure, so the timing is tested
//! without a clock; [`run`] executes a schedule on the tokio clock.

use std::sync::Arc;
use std::time::Duration;

use crate::audit::{Audit, AuditEvent};
use crate::conn::ConnInfo;
use crate::metrics::Metrics;

/// Length of one drain slot.
pub const SLOT: Duration = Duration::from_secs(1);

/// SplitMix64: a small, seedable generator for the shuffle and for backend picks.
#[derive(Clone, Debug)]
pub struct SplitMix(u64);

impl SplitMix {
    /// A generator from `seed`.
    pub fn new(seed: u64) -> Self {
        SplitMix(seed)
    }

    /// The next value.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

/// A seed that differs per process.
pub fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.finish()
}

/// Sessions closed per slot: `ceil(n / window_s)`, where `window_s` is at least 1.
pub fn per_slot(n: usize, window: Duration) -> usize {
    let window_s = usize::try_from(window.as_secs().max(1)).unwrap_or(usize::MAX);
    n.div_ceil(window_s).max(1)
}

/// The drain order: `(index into the input, slot number)`, shuffled by `seed`, at most
/// [`per_slot`] per slot.
pub fn schedule(n: usize, window: Duration, seed: u64) -> Vec<(usize, u64)> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut rng = SplitMix::new(seed);
    for i in (1..n).rev() {
        let j = usize::try_from(rng.below(i as u64 + 1)).unwrap_or(0);
        order.swap(i, j);
    }
    let k = per_slot(n, window);
    order
        .into_iter()
        .enumerate()
        .map(|(pos, idx)| (idx, (pos / k) as u64))
        .collect()
}

/// Drains `conns` over `window`: each slot's sessions get their drain signal at the start of
/// the slot. Returns when every signal is sent.
pub async fn run(
    conns: Vec<Arc<ConnInfo>>,
    window: Duration,
    seed: u64,
    metrics: Arc<Metrics>,
    audit: Audit,
    why: &'static str,
) {
    if conns.is_empty() {
        return;
    }
    let plan = schedule(conns.len(), window, seed);
    metrics.drain_pending.inc_by(conns.len() as i64);
    let start = tokio::time::Instant::now();
    for (idx, slot) in plan {
        let at = start + SLOT * u32::try_from(slot).unwrap_or(u32::MAX);
        tokio::time::sleep_until(at).await;
        let c = &conns[idx];
        metrics.drain_pending.dec();
        if c.drain.is_cancelled() || c.kill.is_cancelled() {
            continue;
        }
        audit.emit(AuditEvent {
            kind: "drain_close",
            listener: c.listener.clone(),
            route: c.route().map(|r| r.0),
            source: Some(c.source),
            reason: Some(why.to_owned()),
            ..AuditEvent::default()
        });
        c.drain.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_most_ceil_n_over_window_per_slot() {
        for (n, window_s) in [(2000_usize, 30_u64), (10, 30), (31, 30), (1, 1), (100, 7)] {
            let plan = schedule(n, Duration::from_secs(window_s), 42);
            assert_eq!(plan.len(), n);
            let k = n.div_ceil(window_s as usize);
            let mut counts = std::collections::HashMap::new();
            for (_, slot) in &plan {
                *counts.entry(*slot).or_insert(0_usize) += 1;
            }
            assert!(counts.values().all(|c| *c <= k), "n={n} window={window_s}");
            let last = plan.iter().map(|(_, s)| *s).max().unwrap();
            assert!(
                last < window_s,
                "n={n}: last slot {last} outside the window"
            );
            let mut idx: Vec<usize> = plan.iter().map(|(i, _)| *i).collect();
            idx.sort_unstable();
            assert_eq!(idx, (0..n).collect::<Vec<_>>());
        }
    }

    #[test]
    fn order_depends_on_the_seed() {
        let a = schedule(100, Duration::from_secs(30), 1);
        let b = schedule(100, Duration::from_secs(30), 2);
        assert_ne!(a, b);
        assert_eq!(a, schedule(100, Duration::from_secs(30), 1));
    }
}
