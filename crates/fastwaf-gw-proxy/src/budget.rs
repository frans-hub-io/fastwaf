//! The per-pod memory budget and admission (GW-9, GW-10).
//!
//! [`Budget`] counts reserved bytes against a limit. Accepting a connection reserves
//! `connReserveBytes`; a forwarding direction that needs a large buffer reserves the growth.
//! A failed reservation refuses a new connection right after `accept`, or pauses reading on an
//! existing one until bytes are free or `readStallMs` passes. Lowering the limit never evicts:
//! reservations already held stay, only new ones see the new limit.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;

use crate::conn::source_key;

/// Share of the cgroup memory limit used as the pod budget.
pub const POD_BUDGET_PERCENT: u64 = 70;
/// Pod budget when neither the snapshot nor the cgroup gives one (1 GiB).
pub const DEFAULT_POD_BUDGET: u64 = 1 << 30;

/// Reads the cgroup v2 `memory.max` (or v1 `memory.limit_in_bytes`); `None` when unlimited
/// or unreadable.
pub fn cgroup_memory_limit() -> Option<u64> {
    for path in [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let t = text.trim();
            if t == "max" {
                return None;
            }
            if let Ok(n) = t.parse::<u64>()
                && n < (1 << 62)
            {
                return Some(n);
            }
        }
    }
    None
}

/// Turns transparent huge pages off for this process (Linux `PR_SET_THP_DISABLE`; inherited
/// by threads and children). The binary's allocator, mimalloc, asks the kernel for huge pages
/// on its arenas, and with the kernel's default `khugepaged/max_ptes_none` of 511 a 2 MiB range
/// with a single touched page can be collapsed into a resident huge page. Resident memory then
/// moves in 2 MiB steps at times no allocation explains and stops following the live heap,
/// which breaks the memory budget's link to RSS (GW-9) and the soak flatness rows. The proxy
/// calls this before it builds its working set. Returns whether huge pages are off afterwards;
/// `false` on other systems or when the kernel refuses.
pub fn disable_transparent_huge_pages() -> bool {
    #[cfg(target_os = "linux")]
    {
        rustix::thread::disable_transparent_huge_pages(true).is_ok()
            && rustix::thread::transparent_huge_pages_are_disabled().unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// The pod budget: the snapshot's `podBytes`, else 70% of the memory limit, else 1 GiB.
pub fn pod_budget(pod_bytes: Option<u64>, memory_limit: Option<u64>) -> u64 {
    pod_bytes
        .or_else(|| memory_limit.map(|m| m / 100 * POD_BUDGET_PERCENT))
        .unwrap_or(DEFAULT_POD_BUDGET)
}

/// From this share of the limit on, the budget is short.
const SHORT_PERCENT: u64 = 85;

/// Bytes held by each source; sources without any have no entry.
type Sources = Mutex<HashMap<IpAddr, u64>>;

/// Parts of the table of sources, so that requests seldom wait for one lock.
const SHARDS: usize = 16;

/// Reserved bytes against a limit.
#[derive(Debug)]
pub struct Budget {
    limit: AtomicU64,
    used: AtomicU64,
    freed: Notify,
    waiting: AtomicUsize,
    /// What may be reserved while the memory guard holds; else `u64::MAX`.
    ceiling: AtomicU64,
    /// `used` at the last [`Budget::hold`].
    held_at: AtomicU64,
    sources: [Sources; SHARDS],
}

/// Counts one reservation that waits, until dropped.
struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Budget {
    /// A budget of `limit` bytes.
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Budget {
            limit: AtomicU64::new(limit),
            used: AtomicU64::new(0),
            freed: Notify::new(),
            waiting: AtomicUsize::new(0),
            ceiling: AtomicU64::new(u64::MAX),
            held_at: AtomicU64::new(0),
            sources: Default::default(),
        })
    }

    /// Changes the limit for new reservations.
    pub fn set_limit(&self, limit: u64) {
        self.limit.store(limit, Ordering::Release);
        self.freed.notify_waiters();
    }

    /// The budget counts as spent, although less than the limit is reserved: only what is
    /// released can be reserved again, for one call to the next, so that a connection that
    /// closed another one gets its memory. `heap` is memory the heap has already; reservations
    /// up to that do not make it grow. Called again as long as the memory guard holds.
    pub fn hold(&self, heap: u64) {
        let used = self.used();
        let before = self.held_at.swap(used, Ordering::AcqRel);
        self.set_ceiling(used.max(before).max(heap));
    }

    /// Nothing can be reserved, whatever is released.
    pub fn refuse(&self) {
        self.held_at.store(0, Ordering::Release);
        self.set_ceiling(0);
    }

    /// Ends [`Budget::hold`] and [`Budget::refuse`].
    pub fn release_hold(&self) {
        self.held_at.store(0, Ordering::Release);
        self.set_ceiling(u64::MAX);
    }

    fn set_ceiling(&self, bytes: u64) {
        if self.ceiling.swap(bytes, Ordering::AcqRel) < bytes {
            self.freed.notify_waiters();
        }
    }

    /// Whether `bytes` can be had by closing connections: not when a lowered limit, or the
    /// memory guard, leaves no room for what is reserved already.
    pub fn can_make_room(&self, bytes: u64) -> bool {
        let limit = self.limit().min(self.ceiling.load(Ordering::Acquire));
        bytes <= limit && self.used() <= limit
    }

    /// The limit.
    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Acquire)
    }

    /// Reserved bytes.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Reserves `bytes` now, or `None` when that would pass the limit.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        let limit = self.limit().min(self.ceiling.load(Ordering::Acquire));
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(bytes)?;
            if next > limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(Reservation {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(now) => used = now,
            }
        }
    }

    /// [`Budget::try_reserve`] for the source of `ip` (an IPv6 address counts as its /64):
    /// `None` also when the source would then hold more than `percent` of the limit through
    /// this method.
    pub fn try_reserve_for(
        self: &Arc<Self>,
        ip: IpAddr,
        percent: u8,
        bytes: u64,
    ) -> Option<SourceReservation> {
        // From here on, dropping it gives the bytes of the source back.
        let mut r = self.count_for(ip, percent, bytes)?;
        r._pod = Some(self.try_reserve(bytes)?);
        Some(r)
    }

    /// Counts bytes for the source of `ip` that something else has reserved from the budget
    /// already: `None` when the source would then hold more than `percent` of the limit.
    pub fn count_for(
        self: &Arc<Self>,
        ip: IpAddr,
        percent: u8,
        bytes: u64,
    ) -> Option<SourceReservation> {
        let source = source_key(ip);
        let most = self.limit() / 100 * u64::from(percent);
        {
            let mut held = self.shard(source);
            let before = held.get(&source).copied().unwrap_or(0);
            let next = before.checked_add(bytes).filter(|n| *n <= most)?;
            held.insert(source, next);
        }
        Some(SourceReservation {
            budget: Arc::clone(self),
            source,
            bytes,
            _pod: None,
        })
    }

    /// Whether the budget is nearly spent, counts as spent, or somebody waits for a part of it.
    pub fn is_short(&self) -> bool {
        self.waiting.load(Ordering::Acquire) > 0
            || self.ceiling.load(Ordering::Acquire) != u64::MAX
            || self.used() >= self.limit() / 100 * SHORT_PERCENT
    }

    fn shard(&self, source: IpAddr) -> MutexGuard<'_, HashMap<IpAddr, u64>> {
        let sum = |bytes: &[u8]| bytes.iter().map(|b| usize::from(*b)).sum::<usize>();
        let n = match source {
            IpAddr::V4(a) => sum(&a.octets()),
            IpAddr::V6(a) => sum(&a.octets()),
        };
        self.sources[n % SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Budget::try_reserve`] for memory the caller can do without: `None` also while a
    /// reservation waits for its bytes.
    pub fn try_reserve_spare(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        if self.waiting.load(Ordering::Acquire) > 0 {
            return None;
        }
        self.try_reserve(bytes)
    }

    /// Reserves `bytes`, waiting up to `timeout` for other reservations to be released.
    pub async fn reserve_wait(
        self: &Arc<Self>,
        bytes: u64,
        timeout: Duration,
    ) -> Option<Reservation> {
        let deadline = tokio::time::Instant::now() + timeout;
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let _waiting = Waiting(&self.waiting);
        loop {
            let notified = self.freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(r) = self.try_reserve(bytes) {
                return Some(r);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.try_reserve(bytes);
            }
        }
    }

    fn release(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
        self.freed.notify_waiters();
    }
}

/// Reserved bytes, released on drop.
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<Budget>,
    bytes: u64,
}

impl Reservation {
    /// Bytes held.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Takes over the bytes of `other` (a reservation from the same budget).
    pub fn merge(&mut self, mut other: Reservation) {
        self.bytes += std::mem::take(&mut other.bytes);
    }

    /// Returns bytes above `keep` to the budget.
    pub fn shrink_to(&mut self, keep: u64) {
        if self.bytes > keep {
            let give = self.bytes - keep;
            self.bytes = keep;
            self.budget.release(give);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Bytes reserved for one source, released on drop.
#[derive(Debug)]
pub struct SourceReservation {
    budget: Arc<Budget>,
    source: IpAddr,
    bytes: u64,
    _pod: Option<Reservation>,
}

impl Drop for SourceReservation {
    fn drop(&mut self) {
        let mut held = self.budget.shard(self.source);
        if let Some(n) = held.get_mut(&self.source) {
            *n = n.saturating_sub(self.bytes);
            if *n == 0 {
                held.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_gets_its_share_and_leaves_no_trace() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let b = Budget::new(1000);
        let first = b.try_reserve_for(ip("203.0.113.1"), 25, 200).unwrap();
        assert!(b.try_reserve_for(ip("203.0.113.1"), 25, 51).is_none());
        assert!(
            b.try_reserve_for(ip("::ffff:203.0.113.1"), 25, 51)
                .is_none()
        );
        let rest = b.try_reserve_for(ip("203.0.113.1"), 25, 50).unwrap();
        assert_eq!(b.used(), 250);
        let _six = b.try_reserve_for(ip("2001:db8::1"), 25, 250).unwrap();
        assert!(b.try_reserve_for(ip("2001:db8::2"), 25, 1).is_none());
        let _other = b.try_reserve_for(ip("2001:db8:0:1::2"), 25, 250).unwrap();
        let held = b.try_reserve(250).unwrap();
        drop(first);
        drop(b.try_reserve(200).unwrap());
        // The budget itself is spent: the share of the source must not stay taken.
        let all = b.try_reserve(200).unwrap();
        assert!(b.try_reserve_for(ip("203.0.113.1"), 25, 100).is_none());
        drop((all, held, rest));
        assert!(b.try_reserve_for(ip("203.0.113.1"), 25, 250).is_some());
        let sources: usize = b.sources.iter().map(|s| s.lock().unwrap().len()).sum();
        assert_eq!(sources, 2);
    }

    #[test]
    fn bytes_counted_for_a_source_take_its_share_only() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let b = Budget::new(1000);
        let counted = b.count_for(ip("203.0.113.1"), 25, 200).unwrap();
        assert_eq!(b.used(), 0);
        assert!(b.count_for(ip("203.0.113.1"), 25, 51).is_none());
        assert!(b.try_reserve_for(ip("203.0.113.1"), 25, 51).is_none());
        assert!(b.try_reserve_for(ip("203.0.113.2"), 25, 250).is_some());
        drop(counted);
        assert!(b.try_reserve_for(ip("203.0.113.1"), 25, 250).is_some());
        assert!(!b.is_short());
        let held = b.try_reserve(850).unwrap();
        assert!(b.is_short());
        drop(held);
        b.hold(0);
        assert!(b.is_short());
        b.release_hold();
        assert!(!b.is_short());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transparent_huge_pages_are_turned_off_for_the_process() {
        assert!(disable_transparent_huge_pages());
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        if let Some(line) = status.lines().find(|l| l.starts_with("THP_enabled:")) {
            assert_eq!(line.split_whitespace().nth(1), Some("0"), "{line}");
        }
    }

    #[test]
    fn n_fit_and_n_plus_one_is_refused() {
        let b = Budget::new(10 * 32 * 1024);
        let held: Vec<_> = (0..10).map(|_| b.try_reserve(32 * 1024).unwrap()).collect();
        assert!(b.try_reserve(32 * 1024).is_none());
        assert_eq!(b.used(), 10 * 32 * 1024);
        drop(held);
        assert_eq!(b.used(), 0);
        assert!(b.try_reserve(32 * 1024).is_some());
    }

    #[test]
    fn a_lower_limit_does_not_evict() {
        let b = Budget::new(100);
        let r = b.try_reserve(80).unwrap();
        b.set_limit(50);
        assert_eq!(b.used(), 80);
        assert!(b.try_reserve(1).is_none());
        drop(r);
        assert!(b.try_reserve(50).is_some());
    }

    #[tokio::test]
    async fn waiting_reservation_gets_freed_bytes() {
        let b = Budget::new(100);
        let r = b.try_reserve(100).unwrap();
        let b2 = Arc::clone(&b);
        let waiter =
            tokio::spawn(
                async move { b2.reserve_wait(60, Duration::from_secs(5)).await.is_some() },
            );
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(r);
        assert!(waiter.await.unwrap());
        assert!(
            b.reserve_wait(200, Duration::from_millis(30))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn spare_memory_is_not_given_out_while_a_reservation_waits() {
        let b = Budget::new(100);
        let _held = b.try_reserve(80).unwrap();
        assert!(b.try_reserve_spare(10).is_some());
        let b2 = Arc::clone(&b);
        let waiter =
            tokio::spawn(
                async move { b2.reserve_wait(60, Duration::from_secs(5)).await.is_some() },
            );
        while b.waiting.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        assert!(b.try_reserve_spare(10).is_none());
        assert!(b.try_reserve(10).is_some());
        waiter.abort();
        assert!(waiter.await.is_err());
        assert!(b.try_reserve_spare(10).is_some());
    }

    #[test]
    fn a_held_budget_gives_out_only_what_is_released_or_in_the_heap() {
        let b = Budget::new(100);
        let mut held = b.try_reserve(60).unwrap();
        b.hold(0);
        assert!(b.try_reserve(1).is_none());
        assert!(b.can_make_room(1));
        held.shrink_to(50);
        assert_eq!(b.try_reserve(10).map(|r| r.bytes()), Some(10));
        b.hold(0);
        assert!(b.try_reserve(10).is_some(), "released since the last call");
        b.hold(0);
        assert!(b.try_reserve(1).is_none());
        b.hold(55);
        assert!(b.try_reserve(6).is_none());
        assert!(b.try_reserve(5).is_some(), "the heap has it already");
        b.refuse();
        held.shrink_to(10);
        assert!(b.try_reserve(1).is_none());
        assert!(!b.can_make_room(1));
        b.release_hold();
        assert!(b.try_reserve(90).is_some());
    }

    #[test]
    fn pod_budget_sources() {
        assert_eq!(pod_budget(Some(5), Some(1000)), 5);
        assert_eq!(pod_budget(None, Some(1000)), 700);
        assert_eq!(pod_budget(None, None), DEFAULT_POD_BUDGET);
    }
}
