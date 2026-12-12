//! The data-plane object cache (contract §5.1): verified uncompressed object bytes by digest,
//! bounded by a byte budget (default 512 MiB).
//!
//! Eviction order when an insert needs room: objects referenced by neither the current nor the
//! previous manifest, then objects only the previous manifest references, then objects of the
//! current manifest; oldest first within each tier. Objects of the manifest being applied
//! (`pinned`) are never evicted; if they alone do not fit, the insert fails with a budget error.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use fastwaf_core::{Digest, SnapshotError};

use crate::codec::MAX_CACHED_DIGESTS;

#[derive(Debug)]
struct Entry {
    bytes: Arc<[u8]>,
    order: u64,
}

/// Bounded object cache.
#[derive(Debug)]
pub struct ObjectCache {
    budget: u64,
    used: u64,
    next: u64,
    entries: HashMap<Digest, Entry>,
    current: HashSet<Digest>,
    previous: HashSet<Digest>,
    evicted: u64,
}

impl ObjectCache {
    /// An empty cache with a byte budget.
    pub fn new(budget: u64) -> Self {
        ObjectCache {
            budget,
            used: 0,
            next: 0,
            entries: HashMap::new(),
            current: HashSet::new(),
            previous: HashSet::new(),
            evicted: 0,
        }
    }

    /// Bytes held.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Byte budget.
    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// Objects held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Objects evicted since start.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Whether the object is cached.
    pub fn contains(&self, digest: &Digest) -> bool {
        self.entries.contains_key(digest)
    }

    /// The object's bytes.
    pub fn get(&self, digest: &Digest) -> Option<Arc<[u8]>> {
        self.entries.get(digest).map(|e| Arc::clone(&e.bytes))
    }

    /// Records the objects of a newly applied manifest: its set becomes `current` and the old
    /// current set becomes `previous`.
    pub fn set_current(&mut self, objects: impl IntoIterator<Item = Digest>) {
        let next: HashSet<Digest> = objects.into_iter().collect();
        self.previous = std::mem::replace(&mut self.current, next);
    }

    /// Up to [`MAX_CACHED_DIGESTS`] cached digests for `HelloAck.cached`: current manifest
    /// first, then previous, then the rest, newest first.
    pub fn advertised(&self) -> Vec<Digest> {
        let mut all: Vec<(&Digest, &Entry)> = self.entries.iter().collect();
        all.sort_by_key(|(d, e)| (std::cmp::Reverse(self.tier(d)), std::cmp::Reverse(e.order)));
        all.into_iter()
            .take(MAX_CACHED_DIGESTS)
            .map(|(d, _)| *d)
            .collect()
    }

    fn tier(&self, digest: &Digest) -> u8 {
        if self.current.contains(digest) {
            2
        } else if self.previous.contains(digest) {
            1
        } else {
            0
        }
    }

    /// Inserts verified bytes, evicting as described in the module docs. `pinned` objects are
    /// never evicted.
    pub fn insert(
        &mut self,
        digest: Digest,
        bytes: Arc<[u8]>,
        pinned: &HashSet<Digest>,
    ) -> Result<(), SnapshotError> {
        if self.entries.contains_key(&digest) {
            return Ok(());
        }
        let size = bytes.len() as u64;
        if size > self.budget {
            return Err(SnapshotError::Budget {
                message: format!(
                    "object {digest} ({size} bytes) exceeds the cache budget {}",
                    self.budget
                ),
            });
        }
        while self.used + size > self.budget {
            let victim = self
                .entries
                .iter()
                .filter(|(d, _)| !pinned.contains(*d))
                .min_by_key(|(d, e)| (self.tier(d), e.order))
                .map(|(d, _)| *d);
            let Some(victim) = victim else {
                return Err(SnapshotError::Budget {
                    message: format!(
                        "object cache budget {} bytes is too small for the snapshot",
                        self.budget
                    ),
                });
            };
            if let Some(e) = self.entries.remove(&victim) {
                self.used -= e.bytes.len() as u64;
                self.evicted += 1;
            }
        }
        self.used += size;
        self.next += 1;
        self.entries.insert(
            digest,
            Entry {
                bytes,
                order: self.next,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(tag: &str, len: usize) -> (Digest, Arc<[u8]>) {
        (Digest::sha256(tag.as_bytes()), vec![0_u8; len].into())
    }

    #[test]
    fn evicts_unreferenced_then_previous_then_current() {
        let mut cache = ObjectCache::new(30);
        let none = HashSet::new();
        let (a, ab) = obj("a", 10);
        let (b, bb) = obj("b", 10);
        let (c, cb) = obj("c", 10);
        cache.insert(a, ab, &none).unwrap();
        cache.insert(b, bb, &none).unwrap();
        cache.insert(c, cb, &none).unwrap();
        cache.set_current([a]);
        cache.set_current([b]);
        assert_eq!(cache.advertised(), vec![b, a, c]);

        let (d, db) = obj("d", 10);
        cache.insert(d, db, &none).unwrap();
        assert!(!cache.contains(&c), "unreferenced goes first");
        let (e, eb) = obj("e", 10);
        cache.insert(e, eb, &none).unwrap();
        assert!(!cache.contains(&d), "then the next unreferenced");
        let (f, fb) = obj("f", 10);
        cache.insert(f, fb, &HashSet::from([e])).unwrap();
        assert!(!cache.contains(&a), "then previous");
        assert!(cache.contains(&b) && cache.contains(&e) && cache.contains(&f));
        assert_eq!(cache.used(), 30);
        assert_eq!(cache.evicted(), 3);

        let (g, gb) = obj("g", 25);
        let pinned = HashSet::from([b, e, f]);
        assert!(matches!(
            cache.insert(g, gb, &pinned),
            Err(SnapshotError::Budget { .. })
        ));
        let (h, hb) = obj("h", 31);
        assert!(cache.insert(h, hb, &none).is_err());
    }
}
