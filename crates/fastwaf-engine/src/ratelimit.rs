//! Local rate limiting (`rateLimits`, contract §6.3, FW-R28): the built-in `local`
//! [`LimiterBackend`].
//!
//! Each limit of a compiled policy owns one key table in the data-plane process; nothing is
//! shared between pods, so N replicas behind a gateway let through up to N times the configured
//! rate (the Enterprise distributed limiter counts across pods).
//!
//! Algorithm: GCRA (the generic cell rate algorithm, equivalent to a token bucket). A limit of
//! `requests` per `period` with `burst` has the emission interval `T = period / requests` and the
//! tolerance `τ = T·(burst − 1)`. Each key stores its theoretical arrival time `tat`; a request
//! at `now` is allowed when `max(tat, now) − now ≤ τ`, which moves `tat` on by `T`. A refused
//! request does not move `tat`, so a client that keeps sending while limited gets through again
//! at the sustained rate. `Retry-After` is the time until the next request would be allowed,
//! `max(tat, now) − now − τ`. Next to the bucket each key counts its requests in fixed windows of
//! one period that start at its first request (`observed` in the audit event).
//!
//! Keys are stored as their 64-bit SipHash under a random per-table key (an accidental collision
//! between two of 65 536 keys has a probability near 10⁻¹⁰ and would only merge two counters;
//! the hash key is not known outside the process). A key costs about 40 bytes.
//!
//! Memory is bounded: a table holds at most `max_keys` keys in 16 shards. Each shard keeps two
//! generations; a key found in the old generation moves to the new one, and when the new one is
//! full the old one is dropped and the new one becomes old. Keys not seen for a while go first;
//! a dropped key that was still counting (its `tat` in the future) is an eviction
//! ([`evictions_total`]) and starts again with a full burst. [`tracked_keys`] is the number of
//! keys held by every table of the process.

use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use fastwaf_core::{
    CompileError, CompiledLimiter, Feature, LimitCheck, LimitKey, LimitOutcome, LimiterBackend,
    RateLimitIr,
};

/// Keys one limit tracks by default ([`crate::CompileLimits::rate_limit_max_keys`]).
pub const DEFAULT_MAX_KEYS: usize = 65_536;
/// Shards per key table.
const SHARDS: usize = 16;
/// Smallest table (per shard: two generations of at least 16 keys).
const MIN_KEYS: usize = SHARDS * 32;

static TRACKED_KEYS: AtomicUsize = AtomicUsize::new(0);
static EVICTIONS: AtomicU64 = AtomicU64::new(0);

/// Keys held by every local rate-limit table of the process (`fastwaf_rate_limit_keys`).
pub fn tracked_keys() -> usize {
    TRACKED_KEYS.load(Ordering::Relaxed)
}

/// Keys dropped from a full table while still counting, since the process started
/// (`fastwaf_rate_limit_evictions_total`).
pub fn evictions_total() -> u64 {
    EVICTIONS.load(Ordering::Relaxed)
}

/// The built-in `local` limiter backend (Community).
#[derive(Clone, Copy, Debug)]
pub struct LocalLimiterBackend {
    max_keys: usize,
}

impl LocalLimiterBackend {
    /// Backend id.
    pub const ID: &'static str = "local";

    /// A backend whose limiters track at most `max_keys` keys each (at least 512).
    pub fn new(max_keys: usize) -> Self {
        LocalLimiterBackend {
            max_keys: max_keys.max(MIN_KEYS),
        }
    }
}

impl Default for LocalLimiterBackend {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_KEYS)
    }
}

impl LimiterBackend for LocalLimiterBackend {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, rule: &RateLimitIr) -> Result<Box<dyn CompiledLimiter>, CompileError> {
        Ok(Box::new(LocalLimiter::new(rule, self.max_keys)))
    }
}

/// Per-key state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cell {
    /// Theoretical arrival time (ns since the table's base instant).
    tat: u64,
    /// Start of the current counting window.
    window_start: u64,
    /// Requests in the current window.
    count: u32,
}

/// The map hasher for keys that already are keyed hashes: passes the `u64` through.
#[derive(Debug, Default)]
struct KeyHash(u64);

impl Hasher for KeyHash {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

type Table = HashMap<u64, Cell, BuildHasherDefault<KeyHash>>;

#[derive(Debug, Default)]
struct Shard {
    current: Table,
    previous: Table,
}

impl Shard {
    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

/// One limit's key table and GCRA parameters.
#[derive(Debug)]
pub struct LocalLimiter {
    interval: u64,
    tolerance: u64,
    period: u64,
    generation_cap: usize,
    base: Instant,
    hasher: RandomState,
    shards: Box<[Mutex<Shard>]>,
    evictions: AtomicU64,
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl LocalLimiter {
    /// A table for `rule` holding at most `max_keys` keys (at least 512).
    pub fn new(rule: &RateLimitIr, max_keys: usize) -> Self {
        let period = rule.period_ms.max(1).saturating_mul(1_000_000);
        let interval = (period / u64::from(rule.requests.max(1))).max(1);
        let tolerance = interval.saturating_mul(u64::from(rule.burst.max(1) - 1));
        let per_shard = max_keys.max(MIN_KEYS) / SHARDS;
        LocalLimiter {
            interval,
            tolerance,
            period,
            generation_cap: (per_shard / 2).max(1),
            base: Instant::now(),
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            evictions: AtomicU64::new(0),
        }
    }

    /// Nanoseconds since the table was created.
    pub fn now(&self) -> u64 {
        nanos(self.base.elapsed())
    }

    /// Keys this table holds.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).len())
            .sum()
    }

    /// Keys this table dropped while they were still counting.
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    /// True when the table holds no key.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counts one request for `key` at `now` (ns since the table was created).
    pub fn check_at(&self, key: &LimitKey, now: u64) -> LimitOutcome {
        let h = self.hasher.hash_one(key);
        let idx = usize::try_from((h >> 40) % SHARDS as u64).unwrap_or(0);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cell = self.cell(&mut shard, h, now);
        if now.saturating_sub(cell.window_start) >= self.period {
            cell.window_start = now;
            cell.count = 0;
        }
        cell.count = cell.count.saturating_add(1);
        let tat = cell.tat.max(now);
        let ahead = tat - now;
        if ahead > self.tolerance {
            return LimitOutcome::Limited {
                retry_after: Duration::from_nanos(ahead - self.tolerance),
                observed: cell.count,
            };
        }
        cell.tat = tat.saturating_add(self.interval);
        LimitOutcome::Allowed
    }

    /// The key's cell in the current generation, moved from the old one or created; rotates
    /// the generations when the current one is full.
    fn cell<'s>(&self, shard: &'s mut Shard, key: u64, now: u64) -> &'s mut Cell {
        if !shard.current.contains_key(&key) {
            let cell = match shard.previous.remove(&key) {
                Some(c) => c,
                None => {
                    TRACKED_KEYS.fetch_add(1, Ordering::Relaxed);
                    Cell {
                        tat: now,
                        window_start: now,
                        count: 0,
                    }
                }
            };
            if shard.current.len() >= self.generation_cap {
                let active = shard.previous.values().filter(|c| c.tat > now).count();
                TRACKED_KEYS.fetch_sub(shard.previous.len(), Ordering::Relaxed);
                EVICTIONS.fetch_add(active as u64, Ordering::Relaxed);
                self.evictions.fetch_add(active as u64, Ordering::Relaxed);
                shard.previous.clear();
                std::mem::swap(&mut shard.current, &mut shard.previous);
            }
            return shard.current.entry(key).or_insert(cell);
        }
        shard
            .current
            .get_mut(&key)
            .unwrap_or_else(|| unreachable!("checked above"))
    }
}

impl Drop for LocalLimiter {
    fn drop(&mut self) {
        let held: usize = self
            .shards
            .iter_mut()
            .map(|s| s.get_mut().unwrap_or_else(PoisonError::into_inner).len())
            .sum();
        TRACKED_KEYS.fetch_sub(held, Ordering::Relaxed);
    }
}

impl CompiledLimiter for LocalLimiter {
    fn check<'a>(&'a self, key: &'a LimitKey) -> LimitCheck<'a> {
        LimitCheck::Ready(self.check_at(key, self.now()))
    }
}

/// `Retry-After` in whole seconds: the wait rounded up, at least 1.
pub fn retry_after_seconds(wait: Duration) -> u64 {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    secs.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_core::RateLimitKey;

    const MS: u64 = 1_000_000;
    const S: u64 = 1_000 * MS;

    fn rule(requests: u32, period_ms: u64, burst: u32) -> RateLimitIr {
        RateLimitIr {
            name: "t".into(),
            key: RateLimitKey::ClientIp,
            requests,
            period_ms,
            burst,
        }
    }

    fn ip(n: u32) -> LimitKey {
        LimitKey::client_ip(std::net::Ipv4Addr::from(0xc633_6400 + n).into())
    }

    fn limited(o: LimitOutcome) -> Option<(Duration, u32)> {
        match o {
            LimitOutcome::Limited {
                retry_after,
                observed,
            } => Some((retry_after, observed)),
            _ => None,
        }
    }

    #[test]
    fn burst_then_sustained_rate() {
        let l = LocalLimiter::new(&rule(10, 1000, 10), DEFAULT_MAX_KEYS);
        let k = ip(1);
        for i in 0..10 {
            assert_eq!(l.check_at(&k, 0), LimitOutcome::Allowed, "request {i}");
        }
        let (wait, observed) = limited(l.check_at(&k, 0)).expect("11th limited");
        assert_eq!(wait, Duration::from_millis(100));
        assert_eq!(observed, 11);
        assert!(limited(l.check_at(&k, 99 * MS)).is_some());
        assert_eq!(l.check_at(&k, 100 * MS), LimitOutcome::Allowed);
        assert!(limited(l.check_at(&k, 100 * MS)).is_some());
        let (_, observed) = limited(l.check_at(&k, 150 * MS)).unwrap();
        assert_eq!(observed, 15, "every request counts, limited ones too");
        assert_eq!(l.check_at(&k, 200 * MS), LimitOutcome::Allowed);
    }

    #[test]
    fn sustained_rate_over_many_periods() {
        let l = LocalLimiter::new(&rule(5, 1000, 5), DEFAULT_MAX_KEYS);
        let k = ip(2);
        let mut allowed = 0;
        let mut t = 0;
        while t < 10 * S {
            if l.check_at(&k, t) == LimitOutcome::Allowed {
                allowed += 1;
            }
            t += 10 * MS;
        }
        assert_eq!(allowed, 5 + 49, "burst of 5, then one per 200 ms for 9.8 s");
    }

    #[test]
    fn burst_smaller_than_requests_smooths() {
        let l = LocalLimiter::new(&rule(100, 1000, 1), DEFAULT_MAX_KEYS);
        let k = ip(3);
        assert_eq!(l.check_at(&k, 0), LimitOutcome::Allowed);
        let (wait, _) = limited(l.check_at(&k, MS)).unwrap();
        assert_eq!(wait, Duration::from_millis(9));
        assert_eq!(l.check_at(&k, 10 * MS), LimitOutcome::Allowed);
    }

    #[test]
    fn keys_are_independent() {
        let l = LocalLimiter::new(&rule(1, 60_000, 1), DEFAULT_MAX_KEYS);
        assert_eq!(l.check_at(&ip(1), 0), LimitOutcome::Allowed);
        assert!(limited(l.check_at(&ip(1), 0)).is_some());
        assert_eq!(l.check_at(&ip(2), 0), LimitOutcome::Allowed);
        assert_eq!(
            l.check_at(&LimitKey::route("httproute/a/b/rule/0"), 0),
            LimitOutcome::Allowed
        );
    }

    #[test]
    fn observed_resets_each_period() {
        let l = LocalLimiter::new(&rule(2, 1000, 2), DEFAULT_MAX_KEYS);
        let k = ip(4);
        l.check_at(&k, 0);
        l.check_at(&k, 0);
        assert_eq!(limited(l.check_at(&k, 0)).unwrap().1, 3);
        l.check_at(&k, S);
        l.check_at(&k, S);
        let (_, observed) = limited(l.check_at(&k, S)).unwrap();
        assert_eq!(observed, 3, "new window at 1 s");
    }

    #[test]
    fn retry_after_rounds_up() {
        assert_eq!(retry_after_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_seconds(Duration::ZERO), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1000)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1001)), 2);
        let l = LocalLimiter::new(&rule(1, 30_000, 1), DEFAULT_MAX_KEYS);
        let k = ip(5);
        l.check_at(&k, 0);
        let (wait, _) = limited(l.check_at(&k, 10 * S)).unwrap();
        assert_eq!(retry_after_seconds(wait), 20);
    }

    #[test]
    fn extreme_settings_do_not_overflow() {
        let l = LocalLimiter::new(&rule(1_000_000_000, 1, 1_000_000_000), DEFAULT_MAX_KEYS);
        let k = ip(6);
        for _ in 0..1000 {
            assert_eq!(l.check_at(&k, 0), LimitOutcome::Allowed);
        }
        let l = LocalLimiter::new(
            &rule(1, 399_996 * 3_600_000, 1_000_000_000),
            DEFAULT_MAX_KEYS,
        );
        assert_eq!(l.check_at(&k, u64::MAX / 2), LimitOutcome::Allowed);
        let l = LocalLimiter::new(&rule(1, 399_996 * 3_600_000, 1), DEFAULT_MAX_KEYS);
        assert_eq!(l.check_at(&k, 0), LimitOutcome::Allowed);
        let (wait, _) = limited(l.check_at(&k, 0)).unwrap();
        assert_eq!(retry_after_seconds(wait), 399_996 * 3600);
    }

    #[test]
    fn table_is_bounded_and_evicts_old_keys_first() {
        let l = LocalLimiter::new(&rule(1, 3_600_000, 1), MIN_KEYS);
        let hot = ip(0);
        assert_eq!(l.check_at(&hot, 0), LimitOutcome::Allowed);
        for n in 1..20_000 {
            l.check_at(&ip(n), 0);
            if n % 64 == 0 {
                assert!(
                    limited(l.check_at(&hot, 0)).is_some(),
                    "hot key kept at {n}"
                );
            }
            assert!(l.len() <= MIN_KEYS, "{} keys at {n}", l.len());
        }
        assert!(l.evictions() > 0, "active keys were evicted");
        assert!(evictions_total() >= l.evictions());
        assert!(
            l.check_at(&ip(1), 0) == LimitOutcome::Allowed,
            "an evicted key starts with a full burst"
        );
    }

    #[test]
    fn expired_keys_are_not_counted_as_evictions() {
        let l = LocalLimiter::new(&rule(1000, 1, 1), MIN_KEYS);
        for n in 0..(MIN_KEYS as u32 * 4) {
            l.check_at(&ip(n), u64::from(n) * S);
        }
        assert!(l.len() <= MIN_KEYS);
        assert_eq!(l.evictions(), 0);
    }

    #[test]
    fn tracked_keys_follow_tables() {
        let l = LocalLimiter::new(&rule(1, 1000, 1), DEFAULT_MAX_KEYS);
        for n in 0..100 {
            l.check_at(&ip(n), 0);
        }
        assert_eq!(l.len(), 100);
        assert!(tracked_keys() >= 100);
        drop(l);
    }
}
