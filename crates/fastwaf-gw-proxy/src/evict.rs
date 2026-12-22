//! Which connection or UDP session makes room for a new one.
//!
//! A [`Room`] orders the entries of one listener by source. An entry is *fresh* until it is
//! settled (a TCP or TLS connection until its first byte, a UDP session until it is confirmed),
//! then it is ordered by its last traffic. A new entry takes the place of, in this order:
//!
//! 1. the oldest fresh entry of the source with the most fresh entries, when that source holds
//!    more than [`FRESH_FLOOR`] of them;
//! 2. the oldest fresh entry of any source;
//! 3. a settled entry without traffic for the minimum idle time: of the source that holds the
//!    most entries and has one, the one idle for the longest. Only sources that hold more than
//!    the newcomer's source count, and the newcomer's source itself.
//!
//! The minimum idle time follows the [`Pressure`]. While a newcomer finds no room, or only a
//! fresh entry younger than [`FRESH_GRACE_MS`], it halves every [`STEP_MS`] down to a floor, and
//! rises again one step per [`RAISE_MS`] without such a shortage. While it is lowered, step 3
//! goes before a fresh entry younger than [`FRESH_GRACE_MS`], so that a new client has time to
//! speak.
//!
//! Traffic does not touch the index: the time it stores for an entry is the last one it saw, so
//! it is never later than the real one. A search that finds an entry with later traffic
//! corrects the stored time and looks on. An active entry is corrected at most once per minimum
//! idle time, and one search does at most [`MAX_STEPS`] steps of O(log n) each.
//!
//! [`Displaced`] remembers which sources recently took the place of another source's idle
//! connection: each counts as held for [`DISPLACED_MS`], so closing the new connection does not
//! give the source a fresh start.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Most steps of one search. A step skips the sources that hold the same number of entries, or
/// looks at one entry; 256 different numbers need more than 32 000 entries.
pub const MAX_STEPS: u32 = 256;
/// Fresh entries a source may hold before they go ahead of older ones of other sources.
pub const FRESH_FLOOR: usize = 16;
/// How long a fresh entry is kept in favour of idle ones while the minimum idle time is lowered.
pub const FRESH_GRACE_MS: u64 = 2_000;
/// How long a shortage lasts before the minimum idle time is halved (again).
pub const STEP_MS: u64 = 5_000;
/// How long without a shortage raises the minimum idle time by one step.
pub const RAISE_MS: u64 = 60_000;
/// How long without a shortage ends it, so that the next one starts from the first step.
pub const CALM_MS: u64 = 300_000;
/// Most steps down.
pub const MAX_LEVEL: u32 = 4;
/// How long a displaced connection counts against the source that took its place.
pub const DISPLACED_MS: u64 = 600_000;
/// Most sources [`Displaced`] remembers; the one that displaced longest ago is dropped first.
pub const DISPLACED_SOURCES: usize = 16_384;

const LOWEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// What an entry's owner says about it at a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
    /// Not settled yet, with the time it was opened (milliseconds on the index's clock).
    Fresh(u64),
    /// Settled, with its last traffic.
    LastTraffic(u64),
    /// Closing already.
    Gone,
}

/// The minimum idle time of a listener's settled entries, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinIdle {
    /// Without a shortage.
    pub base: u64,
    /// The lowest a shortage makes it.
    pub floor: u64,
}

impl MinIdle {
    /// `base`, lowered to no less than `floor` (or `base` when that is shorter).
    pub fn new(base: u64, floor: u64) -> Self {
        MinIdle {
            base,
            floor: floor.min(base),
        }
    }

    fn at(self, level: u32) -> u64 {
        (self.base >> level).max(self.floor)
    }
}

/// How far a lasting shortage has lowered the minimum idle time.
#[derive(Debug, Default)]
pub struct Pressure {
    level: u32,
    stepped: u64,
    last: Option<u64>,
}

impl Pressure {
    /// The steps down at time `at`.
    pub fn level(&self, at: u64) -> u32 {
        let calm = self.last.map_or(u64::MAX, |t| at.saturating_sub(t)) / RAISE_MS;
        self.level
            .saturating_sub(u32::try_from(calm).unwrap_or(u32::MAX))
    }

    /// Records that a newcomer found no room at `at`; `true` when that lowers the minimum idle
    /// time further.
    pub fn shortage(&mut self, at: u64) -> bool {
        let before = self.level(at);
        let calm = self.last.is_none_or(|t| at.saturating_sub(t) >= CALM_MS);
        self.last = Some(at);
        self.level = before;
        if calm {
            self.stepped = at;
            return false;
        }
        let steps = at.saturating_sub(self.stepped) / STEP_MS;
        if steps == 0 {
            return false;
        }
        self.stepped = at;
        self.level = before
            .saturating_add(u32::try_from(steps).unwrap_or(u32::MAX))
            .min(MAX_LEVEL);
        self.level > before
    }
}

/// Recent displacements by source ([`DISPLACED_MS`], [`DISPLACED_SOURCES`]).
#[derive(Debug, Default)]
pub struct Displaced {
    by: HashMap<IpAddr, (usize, u64)>,
    order: BTreeSet<(u64, IpAddr)>,
}

impl Displaced {
    /// Connections of other sources that `source` displaced, until [`DISPLACED_MS`] after the
    /// last one.
    pub fn count(&self, source: IpAddr, at: u64) -> usize {
        match self.by.get(&source) {
            Some((n, last)) if at.saturating_sub(*last) < DISPLACED_MS => *n,
            _ => 0,
        }
    }

    /// Counts one more.
    pub fn add(&mut self, source: IpAddr, at: u64) {
        let n = self.count(source, at) + 1;
        if let Some((_, last)) = self.by.insert(source, (n, at)) {
            self.order.remove(&(last, source));
        }
        self.order.insert((at, source));
        while let Some((last, ip)) = self.order.first().copied()
            && (self.by.len() > DISPLACED_SOURCES || at.saturating_sub(last) >= DISPLACED_MS)
        {
            self.order.remove(&(last, ip));
            self.by.remove(&ip);
        }
    }
}

/// Why an entry may go, in the order entries are taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    CrowdFresh,
    Fresh,
    Idle,
    YoungFresh,
}

/// An entry that may make room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Key of the entry.
    pub key: u64,
    class: Class,
    held: usize,
    since: u64,
    young: bool,
}

impl Candidate {
    /// Sorts candidates of several listeners: the lowest goes first.
    pub fn rank(&self) -> impl Ord + use<> {
        let held = match self.class {
            Class::CrowdFresh | Class::Idle => self.held,
            Class::Fresh | Class::YoungFresh => 0,
        };
        (self.class, Reverse(held), self.since)
    }

    /// Whether a newcomer that gets only this place is short of room: the entry had no time to
    /// speak yet.
    pub fn is_short(&self) -> bool {
        self.young && self.class != Class::CrowdFresh
    }

    fn is_fresh(&self) -> bool {
        self.class != Class::Idle
    }
}

/// One search for an entry that makes room.
#[derive(Clone, Copy, Debug)]
pub struct Search {
    /// Source of the new entry.
    pub newcomer: IpAddr,
    /// What the newcomer's source counts as holding.
    pub held: usize,
    /// Now.
    pub at: u64,
    /// Steps down of the minimum idle time.
    pub level: u32,
    /// The minimum idle time; `None` when no settled entry may go.
    pub min_idle: Option<MinIdle>,
    /// The steps left; searches take them off.
    pub steps: u32,
}

/// The entry that was chosen. It is no longer in the index.
#[derive(Debug, PartialEq, Eq)]
pub struct Victim<T> {
    /// Key of the entry.
    pub key: u64,
    /// Whether it was still fresh.
    pub fresh: bool,
    /// Entries its source held, itself included; 0 for a fresh one that was taken by age.
    pub held: usize,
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
    entries: HashMap<u64, Entry<T>>,
    sources: HashMap<IpAddr, Source>,
    fresh: BTreeSet<u64>,
    fresh_ranks: BTreeSet<Rank>,
    idle_ranks: BTreeSet<Rank>,
}

impl<T> Default for EvictIndex<T> {
    fn default() -> Self {
        EvictIndex {
            entries: HashMap::new(),
            sources: HashMap::new(),
            fresh: BTreeSet::new(),
            fresh_ranks: BTreeSet::new(),
            idle_ranks: BTreeSet::new(),
        }
    }
}

impl<T> EvictIndex<T> {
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

    fn fresh_rank(ip: IpAddr, s: &Source) -> Option<Rank> {
        s.fresh.first().map(|k| (Reverse(s.fresh.len()), *k, ip))
    }

    fn idle_rank(ip: IpAddr, s: &Source) -> Option<Rank> {
        let (seen, _) = s.settled.first()?;
        Some((Reverse(s.total()), *seen, ip))
    }

    fn change(&mut self, source: IpAddr, f: impl FnOnce(&mut Source)) {
        let mut s = self.sources.remove(&source).unwrap_or_default();
        let before = (Self::fresh_rank(source, &s), Self::idle_rank(source, &s));
        f(&mut s);
        let after = (Self::fresh_rank(source, &s), Self::idle_rank(source, &s));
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

    /// Applies what the owner says about an entry. When it is as the index has it, returns
    /// since when: opened, or last traffic.
    fn confirm(&mut self, key: u64, now: &impl Fn(&T) -> Now) -> Option<u64> {
        let e = self.entries.get(&key)?;
        match (now(&e.value), e.seen) {
            (Now::Gone, _) => {
                self.remove(key);
                None
            }
            (Now::LastTraffic(t), Some(seen)) if t <= seen => Some(seen),
            (Now::LastTraffic(t), _) => {
                self.settle(key, t);
                None
            }
            (Now::Fresh(opened), None) => Some(opened),
            (Now::Fresh(_), Some(_)) => None,
        }
    }

    fn fresh_candidate(
        &mut self,
        q: &Search,
        steps: &mut u32,
        now: &impl Fn(&T) -> Now,
    ) -> Option<Candidate> {
        while *steps > 0 {
            *steps -= 1;
            let (held, key, crowd) = match self.fresh_ranks.first() {
                Some((Reverse(n), key, _)) if *n > FRESH_FLOOR => (*n, *key, true),
                _ => (0, self.fresh.first().copied()?, false),
            };
            let Some(since) = self.confirm(key, now) else {
                continue;
            };
            let young = q.at.saturating_sub(since) < FRESH_GRACE_MS;
            let class = match (crowd, young && q.level > 0) {
                (true, _) => Class::CrowdFresh,
                (false, true) => Class::YoungFresh,
                (false, false) => Class::Fresh,
            };
            return Some(Candidate {
                key,
                class,
                held,
                since,
                young,
            });
        }
        None
    }

    fn idle_candidate(
        &mut self,
        q: &Search,
        min_idle: u64,
        steps: &mut u32,
        now: &impl Fn(&T) -> Now,
    ) -> Option<Candidate> {
        let found = |key, held, since| Candidate {
            key,
            class: Class::Idle,
            held,
            since,
            young: false,
        };
        let mut from: Rank = (Reverse(usize::MAX), 0, LOWEST_IP);
        while *steps > 0 {
            *steps -= 1;
            let Some(&(Reverse(n), seen, ip)) = self.idle_ranks.range(from..).next() else {
                break;
            };
            if n <= q.held {
                break;
            }
            if q.at.saturating_sub(seen) < min_idle {
                from = (Reverse(n - 1), 0, LOWEST_IP);
                continue;
            }
            let (_, key) = *self.sources.get(&ip)?.settled.first()?;
            if let Some(since) = self.confirm(key, now) {
                return Some(found(key, n, since));
            }
        }
        while *steps > 0 {
            *steps -= 1;
            let own = self.sources.get(&q.newcomer)?;
            let (seen, key) = *own.settled.first()?;
            if q.at.saturating_sub(seen) < min_idle {
                return None;
            }
            let held = own.total();
            if let Some(since) = self.confirm(key, now) {
                return Some(found(key, held, since));
            }
        }
        None
    }

    /// The entry that goes first for the newcomer of `q`; it stays in the index until
    /// [`EvictIndex::take`].
    pub fn find(&mut self, q: &mut Search, now: impl Fn(&T) -> Now) -> Option<Candidate> {
        let mut steps = q.steps;
        let found = self.find_within(q, &mut steps, now);
        q.steps = steps;
        found
    }

    fn find_within(
        &mut self,
        q: &Search,
        steps: &mut u32,
        now: impl Fn(&T) -> Now,
    ) -> Option<Candidate> {
        let fresh = self.fresh_candidate(q, steps, &now);
        let (Some(min_idle), true) = (
            q.min_idle,
            fresh.is_none_or(|f| f.class == Class::YoungFresh),
        ) else {
            return fresh;
        };
        self.idle_candidate(q, min_idle.at(q.level), steps, &now)
            .or(fresh)
    }

    /// Removes the entry [`EvictIndex::find`] returned; `None` when it is gone meanwhile.
    pub fn take(&mut self, c: &Candidate) -> Option<Victim<T>> {
        let e = self.entries.get(&c.key)?;
        if e.seen.is_none() != c.is_fresh() {
            return None;
        }
        self.remove(c.key).map(|value| Victim {
            key: c.key,
            fresh: c.is_fresh(),
            held: c.held,
            value,
        })
    }
}

/// The entries of one listener with the pressure on them.
#[derive(Debug)]
pub struct Room<T> {
    /// The entries.
    pub index: EvictIndex<T>,
    /// The pressure.
    pub pressure: Pressure,
}

impl<T> Default for Room<T> {
    fn default() -> Self {
        Room {
            index: EvictIndex::default(),
            pressure: Pressure::default(),
        }
    }
}

impl<T> Room<T> {
    /// Takes out the entry that makes room for one of `newcomer`, whose source counts as holding
    /// at least `held`. `None` when no entry may go. Without `min_idle` only a fresh one may.
    pub fn choose(
        &mut self,
        newcomer: IpAddr,
        held: usize,
        at: u64,
        min_idle: Option<MinIdle>,
        now: impl Fn(&T) -> Now,
    ) -> Option<Victim<T>> {
        let mut q = Search {
            newcomer,
            held: held.max(self.index.held_by(newcomer)),
            at,
            level: self.pressure.level(at),
            min_idle,
            steps: MAX_STEPS,
        };
        let mut found = self.index.find(&mut q, &now);
        if min_idle.is_some() && found.is_none_or(|c| c.is_short()) && self.pressure.shortage(at) {
            q.level = self.pressure.level(at);
            q.steps = MAX_STEPS;
            found = self.index.find(&mut q, &now);
        }
        self.index.take(&found?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// An old entry's time to be fresh since.
    const OLD: u64 = 0;
    const T: u64 = 100_000;
    const IDLE: MinIdle = MinIdle {
        base: 16_000,
        floor: 3_000,
    };

    fn ip(n: u32) -> IpAddr {
        IpAddr::from((0xc633_6400_u32 + n).to_be_bytes())
    }

    /// A room whose entries' real state is in a table beside it.
    #[derive(Default)]
    struct World {
        room: Room<u64>,
        real: RefCell<HashMap<u64, Now>>,
        asked: Cell<u32>,
        next: u64,
    }

    impl World {
        fn fresh(&mut self, source: u32, opened: u64) -> u64 {
            self.next += 1;
            self.room.index.insert(self.next, ip(source), self.next);
            self.set(self.next, Now::Fresh(opened));
            self.next
        }

        fn settled(&mut self, source: u32, seen: u64) -> u64 {
            let k = self.fresh(source, seen);
            self.room.index.settle(k, seen);
            self.set(k, Now::LastTraffic(seen));
            k
        }

        fn set(&self, key: u64, to: Now) {
            self.real.borrow_mut().insert(key, to);
        }

        fn choose(&mut self, newcomer: u32, held: usize, at: u64) -> Option<(u64, bool)> {
            let (real, asked) = (&self.real, &self.asked);
            self.room
                .choose(ip(newcomer), held, at, Some(IDLE), |k| {
                    asked.set(asked.get() + 1);
                    real.borrow()[k]
                })
                .map(|v| (v.key, v.fresh))
        }

        fn pick(&mut self, newcomer: u32, at: u64) -> Option<(u64, bool)> {
            self.choose(newcomer, 0, at)
        }
    }

    #[test]
    fn the_largest_source_pays_with_its_longest_idle_entry() {
        let mut w = World::default();
        w.settled(1, 0);
        w.settled(2, 30);
        let oldest = w.settled(2, 20);
        w.settled(3, 10);
        assert_eq!(w.pick(9, T), Some((oldest, false)));
    }

    #[test]
    fn among_equal_sources_the_longest_idle_entry_goes() {
        let mut w = World::default();
        w.settled(1, 30);
        let oldest = w.settled(2, 10);
        w.settled(3, 20);
        assert_eq!(w.pick(9, T), Some((oldest, false)));
    }

    #[test]
    fn traffic_the_index_did_not_see_protects_an_entry() {
        let mut w = World::default();
        let busy = w.settled(1, 0);
        let idle = w.settled(1, 50);
        w.set(busy, Now::LastTraffic(T - 10));
        assert_eq!(w.pick(9, T), Some((idle, false)));
        assert_eq!(w.pick(9, T), None);
        assert_eq!(w.pick(9, T + IDLE.base), Some((busy, false)));
    }

    #[test]
    fn a_large_active_source_does_not_shield_smaller_idle_ones() {
        let mut w = World::default();
        for _ in 0..5 {
            w.settled(1, T - 50);
        }
        let idle = w.settled(2, 0);
        w.settled(3, 5);
        assert_eq!(w.pick(9, T), Some((idle, false)));
    }

    #[test]
    fn a_source_cannot_displace_idle_entries_of_smaller_sources() {
        let mut w = World::default();
        w.settled(1, 0);
        w.settled(2, 1);
        w.settled(3, T - 50);
        assert_eq!(w.pick(3, T), None);
        let own = w.settled(3, 10);
        assert_eq!(w.pick(3, T), Some((own, false)), "its own idle entry");
        assert_eq!(w.pick(3, T), None);
        assert_eq!(w.choose(4, 1, T), None, "counts as holding one");
        assert!(w.pick(4, T).is_some(), "a source without entries can");
    }

    #[test]
    fn a_source_above_the_floor_pays_with_its_fresh_entries_first() {
        let mut w = World::default();
        let oldest = w.fresh(1, OLD);
        let mut crowd = Vec::new();
        for _ in 0..=FRESH_FLOOR {
            crowd.push(w.fresh(2, T));
        }
        assert_eq!(w.pick(9, T), Some((crowd[0], true)), "17 of one source");
        assert_eq!(w.pick(2, T), Some((oldest, true)), "16 are not a crowd");
        assert_eq!(w.pick(9, T), Some((crowd[1], true)));
    }

    #[test]
    fn a_source_keeps_its_fresh_entries_beside_many_single_ones() {
        let mut w = World::default();
        let singles: Vec<u64> = (10..20).map(|s| w.fresh(s, OLD)).collect();
        w.fresh(1, T);
        w.fresh(1, T);
        for k in singles {
            assert_eq!(w.pick(1, T), Some((k, true)));
        }
    }

    #[test]
    fn a_lasting_shortage_lowers_the_minimum_idle_time_step_by_step() {
        let mut w = World::default();
        let quiet = w.settled(1, T);
        w.settled(2, T);
        let t = T + 3_500;
        assert_eq!(w.pick(9, t), None, "the first shortage");
        let mut at = t;
        while at < t + 15_000 {
            for k in 1..=2 {
                w.set(k, Now::LastTraffic(at - 3_500));
            }
            assert_eq!(w.pick(9, at), None, "{} ms after it", at - t);
            at += 1_000;
        }
        for k in 1..=2 {
            w.set(k, Now::LastTraffic(at - 2_900));
        }
        assert_eq!(w.pick(9, at), None, "never below the floor");
        assert_eq!(w.pick(9, at + 100), Some((quiet, false)));
    }

    #[test]
    fn under_pressure_a_new_entry_has_time_to_speak() {
        let mut w = World::default();
        let idle = [w.settled(1, T - 9_000), w.settled(2, T - 8_500)];
        let first = w.fresh(3, T);
        assert_eq!(w.pick(9, T), Some((first, true)), "nothing else may go");
        let second = w.fresh(3, T + STEP_MS);
        assert_eq!(w.pick(9, T + STEP_MS), Some((idle[0], false)));
        assert_eq!(w.pick(9, T + STEP_MS), Some((idle[1], false)));
        assert_eq!(w.pick(9, T + STEP_MS), Some((second, true)), "the rest");
        let slow = w.fresh(3, T + STEP_MS);
        w.settled(4, 0);
        let at = T + STEP_MS + FRESH_GRACE_MS;
        assert_eq!(w.pick(9, at), Some((slow, true)), "had its time");
    }

    #[test]
    fn the_minimum_idle_time_rises_again_after_the_shortage() {
        let mut p = Pressure::default();
        let steps = |p: &mut Pressure, at| {
            p.shortage(at);
            p.level(at)
        };
        assert_eq!(steps(&mut p, 0), 0);
        assert_eq!(steps(&mut p, STEP_MS - 1), 0);
        assert_eq!(steps(&mut p, STEP_MS), 1);
        assert_eq!(steps(&mut p, STEP_MS + 1), 1);
        assert_eq!(steps(&mut p, 3 * STEP_MS), 3);
        assert_eq!(steps(&mut p, 9 * STEP_MS), MAX_LEVEL);
        let end = 9 * STEP_MS;
        assert_eq!(p.level(end + RAISE_MS - 1), MAX_LEVEL);
        assert_eq!(p.level(end + RAISE_MS), MAX_LEVEL - 1);
        assert_eq!(p.level(end + 4 * RAISE_MS), 0);
        assert_eq!(steps(&mut p, end + 4 * RAISE_MS), MAX_LEVEL, "still on");
        let end = end + 4 * RAISE_MS;
        assert_eq!(steps(&mut p, end + CALM_MS), 0, "a new shortage");
        assert_eq!(steps(&mut p, end + CALM_MS + STEP_MS), 1);
    }

    #[test]
    fn displacements_are_forgotten_and_the_table_is_bounded() {
        let mut d = Displaced::default();
        d.add(ip(1), 0);
        d.add(ip(1), 10);
        assert_eq!(d.count(ip(1), 10), 2);
        assert_eq!(d.count(ip(2), 10), 0);
        assert_eq!(d.count(ip(1), 9 + DISPLACED_MS), 2);
        assert_eq!(d.count(ip(1), 10 + DISPLACED_MS), 0);
        for n in 0..2 * u32::try_from(DISPLACED_SOURCES).unwrap() {
            d.add(ip(n), 20 + u64::from(n));
        }
        assert_eq!(d.by.len(), DISPLACED_SOURCES);
        assert_eq!(d.order.len(), DISPLACED_SOURCES);
        d.add(ip(0), 40_000 + DISPLACED_MS);
        assert_eq!((d.by.len(), d.order.len()), (1, 1));
        assert_eq!(d.count(ip(0), 40_000 + DISPLACED_MS), 1);
    }

    #[test]
    fn closing_and_settled_entries_are_corrected() {
        let mut w = World::default();
        let gone = w.fresh(1, OLD);
        let spoke = w.fresh(2, OLD);
        let fresh = w.fresh(3, OLD);
        w.set(gone, Now::Gone);
        w.set(spoke, Now::LastTraffic(T - 10));
        assert_eq!(w.pick(9, T), Some((fresh, true)));
        assert_eq!(w.room.index.len(), 1);
        assert_eq!(w.room.index.fresh_len(), 0);
        assert_eq!(w.pick(9, T), None);
        assert_eq!(w.pick(9, T + IDLE.base), Some((spoke, false)));
        let i = &w.room.index;
        assert!(i.is_empty() && i.sources.is_empty());
        assert!(i.fresh_ranks.is_empty() && i.idle_ranks.is_empty());
    }

    #[test]
    fn a_search_is_bounded_and_active_entries_are_looked_at_once() {
        let mut w = World::default();
        let sources = 140_u32;
        for s in 1..=sources {
            for _ in 0..s {
                w.settled(s, 0);
            }
        }
        let n = w.room.index.len();
        for k in 1..=n as u64 {
            w.set(k, Now::LastTraffic(T));
        }
        let mut picks = 0;
        let start = std::time::Instant::now();
        loop {
            let before = w.asked.get();
            assert_eq!(w.pick(9_999, T + 50), None, "everything is active");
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
            assert_eq!(w.pick(9_999, T + 50), None);
        }
        let refused = start.elapsed() / 1_000;
        eprintln!(
            "NUMBERS evict_index: {n} active entries of {sources} sources with different counts corrected in {corrected:?} over {picks} picks, then {refused:?} per pick that finds none"
        );
        assert_eq!(w.asked.get() as usize, n);
        assert!(refused < std::time::Duration::from_millis(5), "{refused:?}");
    }
}
