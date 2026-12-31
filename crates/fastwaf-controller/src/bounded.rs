//! A cache with a limit in bytes that the namespaces share.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Keeps the values used last, up to `max` bytes as the caller counts them. Tenants decide what
/// is read, so every cache of their documents has to be bounded. When it is full, the namespace that
/// takes the most gives way, so one namespace cannot push out what the others use.
pub(crate) struct Bounded<K, V> {
    entries: HashMap<K, Entry<V>>,
    bytes: usize,
    max: usize,
    clock: u64,
}

struct Entry<V> {
    value: V,
    bytes: usize,
    used: u64,
    at: Instant,
    owner: String,
}

/// What an entry costs besides its value.
const OVERHEAD: usize = 256;

impl<K: Hash + Eq + Clone, V: Clone> Bounded<K, V> {
    pub(crate) fn new(max: usize) -> Self {
        Bounded {
            entries: HashMap::new(),
            bytes: 0,
            max,
            clock: 0,
        }
    }

    pub(crate) fn get<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.clock += 1;
        let entry = self.entries.get_mut(key)?;
        entry.used = self.clock;
        entry.at = Instant::now();
        Some(entry.value.clone())
    }

    /// Adds a value of `owner`. While the cache is full, the owner with the most bytes loses the
    /// value it did not use for longest; when that is `owner` and nothing of it is left, the new
    /// value is not kept. Neither is one that is larger than the whole cache.
    pub(crate) fn insert(&mut self, owner: &str, key: K, value: V, bytes: usize) {
        let bytes = bytes.saturating_add(OVERHEAD);
        self.remove(&key);
        if bytes > self.max {
            return;
        }
        while self.bytes + bytes > self.max {
            let mut shares: HashMap<&str, usize> = HashMap::from([(owner, bytes)]);
            for e in self.entries.values() {
                *shares.entry(&e.owner).or_default() += e.bytes;
            }
            let most = shares.values().copied().max().unwrap_or_default();
            let of_most = |o: &str| shares.get(o) == Some(&most);
            let oldest = self
                .entries
                .iter()
                .filter(|(_, e)| of_most(&e.owner))
                .min_by_key(|(_, e)| e.used);
            let Some(oldest) = oldest.map(|(k, _)| k.clone()) else {
                return;
            };
            self.remove(&oldest);
        }
        self.clock += 1;
        self.bytes += bytes;
        let entry = Entry {
            value,
            bytes,
            used: self.clock,
            at: Instant::now(),
            owner: owner.to_owned(),
        };
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &K) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.bytes;
        }
    }

    /// Drops the values that were not used for `time`.
    pub(crate) fn drop_unused(&mut self, time: Duration) {
        self.entries.retain(|_, e| {
            let keep = e.at.elapsed() < time;
            if !keep {
                self.bytes -= e.bytes;
            }
            keep
        });
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

/// The length of `value` as JSON, without keeping it.
pub(crate) fn json_size<T: serde::Serialize>(value: &T) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_value_not_used_for_longest_goes_first() {
        let mut c = Bounded::new(3 * (OVERHEAD + 100));
        for k in ["a", "b", "c"] {
            c.insert("shop", k, k, 100);
        }
        assert_eq!(c.get("a"), Some("a"));
        c.insert("shop", "d", "d", 100);
        assert_eq!((c.get("b"), c.get("a")), (None, Some("a")));
        c.insert("shop", "huge", "huge", 5000);
        assert_eq!(c.get("huge"), None);
        assert_eq!(c.get("d"), Some("d"));
        c.insert("shop", "d", "e", 2 * (OVERHEAD + 100));
        assert_eq!(c.get("d"), Some("e"));
        assert!(c.bytes <= c.max);
        assert_eq!(c.entries.len(), 1);
        assert_eq!(json_size(&["ab", "c"]), 10);
    }

    #[test]
    fn a_namespace_makes_room_from_its_own_values() {
        let one = OVERHEAD + 100;
        let mut c = Bounded::new(4 * one);
        c.insert("shop", 1, "shop", 100);
        for k in 10..30 {
            c.insert("busy", k, "busy", 100);
        }
        assert_eq!(c.get(&1), Some("shop"));
        assert_eq!((c.get(&28), c.get(&29)), (Some("busy"), Some("busy")));
        c.insert("busy", 99, "large", 3 * one);
        assert_eq!(c.get(&1), Some("shop"));
        assert_eq!(c.get(&99), None);
        c.insert("shop", 2, "shop", 100);
        c.insert("shop", 3, "shop", 100);
        assert_eq!((c.get(&1), c.get(&3)), (Some("shop"), Some("shop")));
        assert!(c.bytes <= c.max);
    }

    #[test]
    fn unused_values_are_given_back() {
        let mut c = Bounded::new(4 * OVERHEAD);
        c.insert("shop", 1, (), 0);
        c.drop_unused(Duration::from_secs(60));
        assert_eq!(c.get(&1), Some(()));
        c.drop_unused(Duration::ZERO);
        assert_eq!((c.get(&1), c.bytes), (None, 0));
    }
}
