//! A cache with a limit in bytes.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

/// Keeps the values used last, up to `max` bytes as the caller counts them. Tenants decide what
/// is read, so every cache of their documents has to be bounded.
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
        Some(entry.value.clone())
    }

    /// Adds a value and drops those not used for longest. One that is larger than the whole
    /// cache is not kept.
    pub(crate) fn insert(&mut self, key: K, value: V, bytes: usize) {
        let bytes = bytes.saturating_add(OVERHEAD);
        if let Some(old) = self.entries.remove(&key) {
            self.bytes -= old.bytes;
        }
        if bytes > self.max {
            return;
        }
        while self.bytes + bytes > self.max {
            let oldest = self.entries.iter().min_by_key(|(_, e)| e.used);
            let Some(oldest) = oldest.map(|(k, _)| k.clone()) else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes -= old.bytes;
            }
        }
        self.clock += 1;
        self.bytes += bytes;
        let used = self.clock;
        self.entries.insert(key, Entry { value, bytes, used });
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
            c.insert(k, k, 100);
        }
        assert_eq!(c.get("a"), Some("a"));
        c.insert("d", "d", 100);
        assert_eq!((c.get("b"), c.get("a")), (None, Some("a")));
        c.insert("huge", "huge", 5000);
        assert_eq!(c.get("huge"), None);
        assert_eq!(c.get("d"), Some("d"));
        c.insert("d", "e", 2 * (OVERHEAD + 100));
        assert_eq!(c.get("d"), Some("e"));
        assert!(c.bytes <= c.max);
        assert_eq!(c.entries.len(), 1);
        assert_eq!(json_size(&["ab", "c"]), 10);
    }
}
