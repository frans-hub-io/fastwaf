//! Which connection or UDP session makes room on a full listener.
//!
//! [`EvictIndex`] orders the entries of one listener by source. An entry is *fresh* until it is
//! settled (a TCP or TLS connection until its first byte, a UDP session until it is confirmed),
//! then it is ordered by its last traffic. Two rules hold for every pick:
//!
//! - the source that holds the most entries pays first, and within sources that hold as many,
//!   the one with the oldest candidate;
//! - an entry never makes room for a source that would then hold more than its own source holds
//!   now, except for an entry of the same source. A source therefore cannot displace sources
//!   that hold fewer entries than it does.
//!
//! A settled entry is a candidate only after `min_idle` without traffic. Traffic does not touch
//! the index: the time it stores for an entry is the last one it saw, so it is never later than
//! the real one. A pick that finds an entry with later traffic corrects the stored time and
//! looks on. An active entry is corrected at most once per `min_idle`, and one pick does at most
//! [`MAX_STEPS`] steps of O(log n) each.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Most steps of one pick. A step skips the sources that hold the same number of entries, or
/// looks at one entry; 256 different numbers need more than 32 000 entries.
pub const MAX_STEPS: u32 = 256;

const LOWEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Order of the two kinds of candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// The largest source pays first; its fresh entries go before its idle ones. Sources are
    /// compared by everything they hold.
    LargestSource,
    /// Fresh entries of every source go before idle ones. For fresh entries, sources are
    /// compared by the fresh entries they hold.
    FreshFirst,
}

/// What an entry's owner says about it at a pick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
    /// Not settled yet.
    Fresh,
    /// Settled, with its last traffic (milliseconds on the index's clock).
    LastTraffic(u64),
    /// Closing already.
    Gone,
}

/// The entry a pick chose. It is no longer in the index.
#[derive(Debug, PartialEq, Eq)]
pub struct Victim<T> {
    /// Key of the entry.
    pub key: u64,
    /// Whether it was still fresh.
    pub fresh: bool,
    /// The owner's handle.
    pub value: T,
}

#[derive(Debug)]
struct Entry<T> {
    source: IpAddr,
    seen: Option<u64>,
    value: T,
}

#[derive(Debug, Default)]
struct Source {
    fresh: BTreeSet<u64>,
    settled: BTreeSet<(u64, u64)>,
}

impl Source {
    fn total(&self) -> usize {
        self.fresh.len() + self.settled.len()
    }
}

type Rank = (Reverse<usize>, u64, IpAddr);

/// The entries of one listener. Keys must grow with the order of insertion.
#[derive(Debug)]
pub struct EvictIndex<T> {
    order: Order,
    entries: HashMap<u64, Entry<T>>,
    sources: HashMap<IpAddr, Source>,
    fresh: BTreeSet<u64>,
    fresh_ranks: BTreeSet<Rank>,
    idle_ranks: BTreeSet<Rank>,
}

impl<T> EvictIndex<T> {
    /// An empty index.
    pub fn new(order: Order) -> Self {
        EvictIndex {
            order,
            entries: HashMap::new(),
            sources: HashMap::new(),
            fresh: BTreeSet::new(),
            fresh_ranks: BTreeSet::new(),
            idle_ranks: BTreeSet::new(),
        }
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Fresh entries held.
    pub fn fresh_len(&self) -> usize {
        self.fresh.len()
    }

    /// Entries of `source`.
    pub fn held_by(&self, source: IpAddr) -> usize {
        self.sources.get(&source).map_or(0, Source::total)
    }

    /// Fresh entries of `source`.
    pub fn fresh_of(&self, source: IpAddr) -> usize {
        self.sources.get(&source).map_or(0, |s| s.fresh.len())
    }

    /// The oldest fresh entry of `source` other than `keep`.
    pub fn oldest_fresh_of(&self, source: IpAddr, keep: u64) -> Option<u64> {
        let s = self.sources.get(&source)?;
        s.fresh.iter().find(|k| **k != keep).copied()
    }

    /// The oldest fresh entry of any source other than `keep`.
    pub fn oldest_fresh(&self, keep: u64) -> Option<u64> {
        self.fresh.iter().find(|k| **k != keep).copied()
    }

    /// The owner's handle of an entry.
    pub fn get(&self, key: u64) -> Option<&T> {
        self.entries.get(&key).map(|e| &e.value)
    }

    fn fresh_rank(&self, ip: IpAddr, s: &Source) -> Option<Rank> {
        let weight = match self.order {
            Order::LargestSource => s.total(),
            Order::FreshFirst => s.fresh.len(),
        };
        s.fresh.first().map(|k| (Reverse(weight), *k, ip))
    }

    fn idle_rank(ip: IpAddr, s: &Source) -> Option<Rank> {
        let (seen, _) = s.settled.first()?;
        Some((Reverse(s.total()), *seen, ip))
    }

    fn change(&mut self, source: IpAddr, f: impl FnOnce(&mut Source)) {
        let mut s = self.sources.remove(&source).unwrap_or_default();
        let before = (self.fresh_rank(source, &s), Self::idle_rank(source, &s));
        f(&mut s);
        let after = (self.fresh_rank(source, &s), Self::idle_rank(source, &s));
        for (ranks, old, new) in [
            (&mut self.fresh_ranks, before.0, after.0),
            (&mut self.idle_ranks, before.1, after.1),
        ] {
            if old != new {
                if let Some(r) = old {
                    ranks.remove(&r);
                }
                ranks.extend(new);
            }
        }
        if s.total() > 0 {
            self.sources.insert(source, s);
        }
    }

    /// Adds a fresh entry.
    pub fn insert(&mut self, key: u64, source: IpAddr, value: T) {
        self.remove(key);
        self.entries.insert(
            key,
            Entry {
                source,
                seen: None,
                value,
            },
        );
        self.fresh.insert(key);
        self.change(source, |s| {
            s.fresh.insert(key);
        });
    }

    /// Records that an entry is settled and had traffic at `seen`.
    pub fn settle(&mut self, key: u64, seen: u64) {
        let Some(e) = self.entries.get_mut(&key) else {
            return;
        };
        let old = e.seen.replace(seen);
        let source = e.source;
        if old.is_none() {
            self.fresh.remove(&key);
        }
        self.change(source, |s| {
            match old {
                Some(o) => s.settled.remove(&(o, key)),
                None => s.fresh.remove(&key),
            };
            s.settled.insert((seen, key));
        });
    }

    /// Removes an entry.
    pub fn remove(&mut self, key: u64) -> Option<T> {
        let e = self.entries.remove(&key)?;
        if e.seen.is_none() {
            self.fresh.remove(&key);
        }
        self.change(e.source, |s| {
            match e.seen {
                Some(seen) => s.settled.remove(&(seen, key)),
                None => s.fresh.remove(&key),
            };
        });
        Some(e.value)
    }

    /// Applies what the owner says about an entry; `true` when it is as the index has it.
    fn confirm(&mut self, key: u64, now: &impl Fn(&T) -> Now) -> bool {
        let Some(e) = self.entries.get(&key) else {
            return false;
        };
        match (now(&e.value), e.seen) {
            (Now::Gone, _) => {
                self.remove(key);
                false
            }
            (Now::LastTraffic(t), Some(seen)) if t <= seen => true,
            (Now::LastTraffic(t), _) => {
                self.settle(key, t);
                false
            }
            (Now::Fresh, seen) => seen.is_none(),
        }
    }

    fn fresh_candidate(
        &mut self,
        newcomer: IpAddr,
        steps: &mut u32,
        now: &impl Fn(&T) -> Now,
    ) -> Option<(usize, u64)> {
        while *steps > 0 {
            *steps -= 1;
            let own = self.sources.get(&newcomer);
            let weight = own.map_or(0, |s| match self.order {
                Order::LargestSource => s.total(),
                Order::FreshFirst => s.fresh.len(),
            });
            let (n, key) = match self.fresh_ranks.first() {
                Some((Reverse(n), key, _)) if *n > weight => (*n, *key),
                _ => (weight, own?.fresh.first().copied()?),
            };
            if self.confirm(key, now) {
                return Some((n, key));
            }
        }
        None
    }

    fn idle_candidate(
        &mut self,
        newcomer: IpAddr,
        at: u64,
        min_idle: u64,
        steps: &mut u32,
        now: &impl Fn(&T) -> Now,
    ) -> Option<(usize, u64)> {
        let mut from: Rank = (Reverse(usize::MAX), 0, LOWEST_IP);
        while *steps > 0 {
            *steps -= 1;
            let held = self.held_by(newcomer);
            let Some(&(Reverse(n), seen, ip)) = self.idle_ranks.range(from..).next() else {
                break;
            };
            if n <= held {
                break;
            }
            if at.saturating_sub(seen) < min_idle {
                from = (Reverse(n - 1), 0, LOWEST_IP);
                continue;
            }
            let (_, key) = *self.sources.get(&ip)?.settled.first()?;
            if self.confirm(key, now) {
                return Some((n, key));
            }
        }
        while *steps > 0 {
            *steps -= 1;
            let own = self.sources.get(&newcomer)?;
            let (seen, key) = *own.settled.first()?;
            if at.saturating_sub(seen) < min_idle {
                return None;
            }
            let held = own.total();
            if self.confirm(key, now) {
                return Some((held, key));
            }
        }
        None
    }

    fn take(&mut self, key: u64, fresh: bool) -> Option<Victim<T>> {
        self.remove(key).map(|value| Victim { key, fresh, value })
    }

    /// Chooses the fresh entry that makes room for one of `newcomer`.
    pub fn pick_fresh(&mut self, newcomer: IpAddr, now: impl Fn(&T) -> Now) -> Option<Victim<T>> {
        let mut steps = MAX_STEPS;
        let (_, key) = self.fresh_candidate(newcomer, &mut steps, &now)?;
        self.take(key, true)
    }

    /// Chooses the entry that makes room for one of `newcomer` at time `at`. `None` when every
    /// entry it may displace had traffic within `min_idle`.
    pub fn pick(
        &mut self,
        newcomer: IpAddr,
        at: u64,
        min_idle: u64,
        now: impl Fn(&T) -> Now,
    ) -> Option<Victim<T>> {
        let mut steps = MAX_STEPS;
        let fresh = self.fresh_candidate(newcomer, &mut steps, &now);
        if let Some((n, key)) = fresh {
            let largest = self.idle_ranks.first().map_or(0, |(Reverse(n), _, _)| *n);
            if self.order == Order::FreshFirst || n >= largest {
                return self.take(key, true);
            }
        }
        let idle = self.idle_candidate(newcomer, at, min_idle, &mut steps, &now);
        match (fresh, idle) {
            (Some((f, key)), Some((i, _))) if f >= i => self.take(key, true),
            (_, Some((_, key))) => self.take(key, false),
            (Some((_, key)), None) => self.take(key, true),
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn ip(n: u32) -> IpAddr {
        IpAddr::from((0xc633_6400_u32 + n).to_be_bytes())
    }

    /// An index whose entries' real last traffic is in a table beside it.
    struct World {
        idx: EvictIndex<u64>,
        last: RefCell<HashMap<u64, Now>>,
        asked: Cell<u32>,
        next: u64,
    }

    impl World {
        fn new(order: Order) -> Self {
            World {
                idx: EvictIndex::new(order),
                last: RefCell::new(HashMap::new()),
                asked: Cell::new(0),
                next: 0,
            }
        }

        fn fresh(&mut self, source: u32) -> u64 {
            self.next += 1;
            self.idx.insert(self.next, ip(source), self.next);
            self.last.borrow_mut().insert(self.next, Now::Fresh);
            self.next
        }

        fn settled(&mut self, source: u32, seen: u64) -> u64 {
            let k = self.fresh(source);
            self.idx.settle(k, seen);
            self.traffic(k, seen);
            k
        }

        fn traffic(&self, key: u64, at: u64) {
            self.last.borrow_mut().insert(key, Now::LastTraffic(at));
        }

        fn pick(&mut self, newcomer: u32, at: u64) -> Option<(u64, bool)> {
            let (last, asked) = (&self.last, &self.asked);
            self.idx
                .pick(ip(newcomer), at, 100, |k| {
                    asked.set(asked.get() + 1);
                    last.borrow()[k]
                })
                .map(|v| (v.key, v.fresh))
        }
    }

    #[test]
    fn the_largest_source_pays_with_its_longest_idle_entry() {
        let mut w = World::new(Order::LargestSource);
        w.settled(1, 0);
        w.settled(2, 30);
        let oldest = w.settled(2, 20);
        w.settled(3, 10);
        assert_eq!(w.pick(9, 1_000), Some((oldest, false)));
    }

    #[test]
    fn among_equal_sources_the_longest_idle_entry_goes() {
        let mut w = World::new(Order::LargestSource);
        w.settled(1, 30);
        let oldest = w.settled(2, 10);
        w.settled(3, 20);
        assert_eq!(w.pick(9, 1_000), Some((oldest, false)));
    }

    #[test]
    fn traffic_the_index_did_not_see_protects_an_entry() {
        let mut w = World::new(Order::LargestSource);
        let busy = w.settled(1, 0);
        let idle = w.settled(1, 50);
        w.traffic(busy, 990);
        assert_eq!(w.pick(9, 1_000), Some((idle, false)));
        assert_eq!(w.pick(9, 1_000), None);
        assert_eq!(w.pick(9, 1_090), Some((busy, false)));
    }

    #[test]
    fn a_large_active_source_does_not_shield_smaller_idle_ones() {
        let mut w = World::new(Order::LargestSource);
        for _ in 0..5 {
            w.settled(1, 950);
        }
        let idle = w.settled(2, 0);
        w.settled(3, 5);
        assert_eq!(w.pick(9, 1_000), Some((idle, false)));
    }

    #[test]
    fn a_source_cannot_displace_smaller_sources() {
        let mut w = World::new(Order::LargestSource);
        w.settled(1, 0);
        w.fresh(2);
        w.settled(3, 950);
        assert_eq!(w.pick(3, 1_000), None);
        let own = w.settled(3, 10);
        assert_eq!(w.pick(3, 1_000), Some((own, false)), "its own idle entry");
        assert_eq!(w.pick(3, 1_000), None);
        assert!(w.pick(4, 1_000).is_some(), "a source without entries can");
    }

    #[test]
    fn fresh_entries_go_first_within_equal_sources_only() {
        let mut w = World::new(Order::LargestSource);
        let fresh = w.fresh(1);
        w.settled(2, 0);
        assert_eq!(w.pick(9, 1_000), Some((fresh, true)));
        let fresh = w.fresh(1);
        let a = w.settled(2, 0);
        assert_eq!(
            w.pick(9, 1_000).map(|v| v.1),
            Some(false),
            "source 2 has two"
        );
        assert_eq!(w.pick(9, 1_000), Some((fresh, true)));
        let _ = a;
    }

    #[test]
    fn fresh_first_takes_every_fresh_entry_before_an_idle_one() {
        let mut w = World::new(Order::FreshFirst);
        for _ in 0..5 {
            w.settled(1, 0);
        }
        let one = w.fresh(1);
        let other = w.fresh(2);
        assert_eq!(w.pick(9, 1_000), Some((one, true)));
        assert_eq!(
            w.pick(1, 1_000),
            Some((other, true)),
            "settled entries do not count against a source here"
        );
        assert_eq!(w.pick(9, 1_000).map(|v| v.1), Some(false));
    }

    #[test]
    fn closing_and_settled_entries_are_corrected() {
        let mut w = World::new(Order::LargestSource);
        let gone = w.fresh(1);
        let spoke = w.fresh(2);
        let fresh = w.fresh(3);
        w.last.borrow_mut().insert(gone, Now::Gone);
        w.traffic(spoke, 990);
        assert_eq!(w.pick(9, 1_000), Some((fresh, true)));
        assert_eq!(w.idx.len(), 1);
        assert_eq!(w.idx.fresh_len(), 0);
        assert_eq!(w.pick(9, 1_000), None);
        assert_eq!(w.pick(9, 1_090), Some((spoke, false)));
        assert!(w.idx.is_empty());
        assert!(w.idx.sources.is_empty());
        assert!(w.idx.fresh_ranks.is_empty() && w.idx.idle_ranks.is_empty());
    }

    #[test]
    fn a_pick_is_bounded_and_active_entries_are_looked_at_once() {
        let mut w = World::new(Order::LargestSource);
        let sources = 140_u32;
        for s in 1..=sources {
            for _ in 0..s {
                w.settled(s, 0);
            }
        }
        let n = w.idx.len();
        for k in 1..=n as u64 {
            w.traffic(k, 1_000);
        }
        let mut picks = 0;
        let start = std::time::Instant::now();
        loop {
            let before = w.asked.get();
            assert_eq!(w.pick(9_999, 1_050), None, "everything is active");
            let looked = w.asked.get() - before;
            assert!(looked <= MAX_STEPS);
            picks += 1;
            if looked == 0 {
                break;
            }
        }
        assert_eq!(w.asked.get() as usize, n, "each entry once");
        assert!(picks <= n / 100, "{picks} picks");
        let corrected = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..1_000 {
            assert_eq!(w.pick(9_999, 1_050), None);
        }
        let refused = start.elapsed() / 1_000;
        eprintln!(
            "NUMBERS evict_index: {n} active entries of {sources} sources with different counts corrected in {corrected:?} over {picks} picks, then {refused:?} per pick that finds none"
        );
        assert_eq!(w.asked.get() as usize, n);
        assert!(refused < std::time::Duration::from_millis(5), "{refused:?}");
    }
}
