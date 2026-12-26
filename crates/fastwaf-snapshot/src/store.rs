//! The snapshot a request runs on and the atomic store (contract §5.3, ADR-05, FW-R70, FW-R71).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwapOption;
use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, SnapshotError};
use fastwaf_ir::{BindingTableIr, SettingsIr};

use crate::manifest::Manifest;

/// A binding index: anything that can list the policy digests it points to.
///
/// Night 1 uses [`BindingTableIr`] itself; night 3 replaces it with an index keyed by
/// `BindingKey` built from the `BINDINGS` object.
pub trait Bindings: Send + Sync + 'static {
    /// Every policy digest the bindings reference.
    fn referenced_policies(&self) -> Vec<Digest>;
}

impl Bindings for BindingTableIr {
    fn referenced_policies(&self) -> Vec<Digest> {
        self.policy_digests().copied().collect()
    }
}

/// What the `ArcSwap` holds (§4.3).
///
/// `P` is the compiled policy and `B` the binding index. They are type parameters because the
/// compiled policy belongs to `fastwaf-engine`, which does not exist yet; night 3 makes this
/// crate depend on the engine and instantiates `Snapshot<CompiledPolicy, BindingIndex>` (a type
/// alias keeps call sites short).
#[derive(Debug)]
pub struct Snapshot<P, B = BindingTableIr> {
    /// The manifest this snapshot was built from.
    pub manifest: Manifest,
    /// Binding index.
    pub bindings: B,
    /// Compiled policies by `PolicyIr` digest.
    pub policies: HashMap<Digest, Arc<P>>,
    /// Policy for unmapped requests (the baseline policy, ADR-07).
    pub unmapped: Arc<P>,
    /// Installation settings.
    pub settings: Arc<SettingsIr>,
}

impl<P, B: Bindings> Snapshot<P, B> {
    /// Builds a snapshot, checking that every binding points to a compiled policy (§5.3 step 4).
    pub fn new(
        manifest: Manifest,
        bindings: B,
        policies: HashMap<Digest, Arc<P>>,
        unmapped: Arc<P>,
        settings: Arc<SettingsIr>,
    ) -> Result<Self, SnapshotError> {
        let missing: Vec<Diagnostic> = bindings
            .referenced_policies()
            .into_iter()
            .filter(|d| !policies.contains_key(d))
            .map(|d| {
                Diagnostic::error(
                    codes::SNAPSHOT_UNBOUND_POLICY,
                    format!("binding points to policy {d} that is not compiled"),
                )
            })
            .collect();
        if !missing.is_empty() {
            return Err(SnapshotError::Compile {
                object: manifest.bindings.to_string(),
                diagnostics: missing,
            });
        }
        Ok(Snapshot {
            manifest,
            bindings,
            policies,
            unmapped,
            settings,
        })
    }
}

impl<P, B> Snapshot<P, B> {
    /// The compiled policy with this digest.
    pub fn policy(&self, digest: &Digest) -> Option<&Arc<P>> {
        self.policies.get(digest)
    }
}

/// Whether an offered manifest should be applied (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// `(epoch, sequence)` is greater than the current one, or there is no snapshot yet.
    Apply,
    /// Same digest as the current snapshot.
    NoOp,
    /// Older or equal position with a different digest.
    Stale,
}

/// Counters for metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Successful swaps since start (the store generation).
    pub generation: u64,
    /// Successful applies (`fastwaf_snapshot_apply_total{result="ok"}`).
    pub applied_ok: u64,
    /// Failed applies (`fastwaf_snapshot_apply_total{result="error"}`).
    pub applied_error: u64,
}

/// The atomic snapshot store.
///
/// Reads are lock-free: a request calls [`Store::load`] once at its first message and keeps the
/// returned `Arc` to the end (ADR-05), so in-flight requests finish on the generation they
/// started with. Writers go through [`Store::apply`], one at a time; a failed apply leaves the
/// current (last good) snapshot in place. Before the first successful apply there is no
/// snapshot and `load` returns `None` (the data plane answers with `noSnapshotAction`).
pub struct Store<P, B = BindingTableIr> {
    current: ArcSwapOption<Snapshot<P, B>>,
    apply_lock: Mutex<()>,
    generation: AtomicU64,
    applied_ok: AtomicU64,
    applied_error: AtomicU64,
}

impl<P, B> Default for Store<P, B> {
    fn default() -> Self {
        Store {
            current: ArcSwapOption::empty(),
            apply_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            applied_ok: AtomicU64::new(0),
            applied_error: AtomicU64::new(0),
        }
    }
}

impl<P, B> Store<P, B> {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current snapshot, if any. Take it once per request and keep it.
    pub fn load(&self) -> Option<Arc<Snapshot<P, B>>> {
        self.current.load_full()
    }

    /// True after the first successful swap.
    pub fn has_snapshot(&self) -> bool {
        self.current.load().is_some()
    }

    /// Replaces the snapshot and returns the previous one. Holders of the old `Arc` keep it.
    pub fn swap(&self, snapshot: Arc<Snapshot<P, B>>) -> Option<Arc<Snapshot<P, B>>> {
        let old = self.current.swap(Some(snapshot));
        self.generation.fetch_add(1, Ordering::AcqRel);
        old
    }

    /// Builds and installs a snapshot, one apply at a time (§5.3 steps 3–6).
    ///
    /// `build` receives the current snapshot (to reuse compiled objects by digest). On error the
    /// current snapshot stays, the error counter increases and the error is returned for
    /// `Applied{ok: false}`.
    pub fn apply<F>(&self, build: F) -> Result<Arc<Snapshot<P, B>>, SnapshotError>
    where
        F: FnOnce(Option<&Snapshot<P, B>>) -> Result<Snapshot<P, B>, SnapshotError>,
    {
        // A poisoned lock only means an earlier build panicked; the guarded state is `()`.
        let _guard = self
            .apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.load();
        match build(current.as_deref()) {
            Ok(snapshot) => {
                let snapshot = Arc::new(snapshot);
                self.swap(Arc::clone(&snapshot));
                self.applied_ok.fetch_add(1, Ordering::AcqRel);
                Ok(snapshot)
            }
            Err(e) => {
                self.applied_error.fetch_add(1, Ordering::AcqRel);
                Err(e)
            }
        }
    }

    /// Decides whether an offered (verified) manifest should be applied (§5.1).
    pub fn admission(&self, offered: &Manifest) -> Admission {
        match self.current.load().as_deref() {
            None => Admission::Apply,
            Some(current) if current.manifest.digest == offered.digest => Admission::NoOp,
            Some(current) if offered.position() > current.manifest.position() => Admission::Apply,
            Some(_) => Admission::Stale,
        }
    }

    /// Counters.
    pub fn stats(&self) -> StoreStats {
        StoreStats {
            generation: self.generation.load(Ordering::Acquire),
            applied_ok: self.applied_ok.load(Ordering::Acquire),
            applied_error: self.applied_error.load(Ordering::Acquire),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;
    use fastwaf_core::RouteKind;
    use fastwaf_ir::{RouteBindingIr, TestModeIr, UnmappedAction, UnmappedBindingIr};
    use std::sync::atomic::AtomicBool;
    use std::thread;

    type TestSnapshot = Snapshot<u64>;

    fn settings() -> Arc<SettingsIr> {
        Arc::new(SettingsIr {
            unmapped_action: UnmappedAction::Baseline,
            baseline_policy: Digest::sha256(b"base"),
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
            runtime: None,
        })
    }

    fn table(policy: Digest) -> BindingTableIr {
        BindingTableIr {
            routes: vec![RouteBindingIr {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
                rule: Some(0),
                policy,
            }],
            glue: vec![],
            unmapped: UnmappedBindingIr {
                action: UnmappedAction::Baseline,
                policy: None,
            },
        }
    }

    /// A snapshot whose compiled "policy" is its own sequence number.
    fn snap(sequence: u64) -> TestSnapshot {
        let p = Digest::sha256(b"policy");
        Snapshot::new(
            sample(1, sequence),
            table(p),
            HashMap::from([(p, Arc::new(sequence))]),
            Arc::new(sequence),
            settings(),
        )
        .unwrap()
    }

    #[test]
    fn unbound_policy_is_rejected() {
        let r: Result<TestSnapshot, _> = Snapshot::new(
            sample(1, 1),
            table(Digest::sha256(b"other")),
            HashMap::new(),
            Arc::new(0),
            settings(),
        );
        assert!(matches!(r, Err(SnapshotError::Compile { .. })));
    }

    #[test]
    fn held_arc_survives_swap() {
        let store: Store<u64> = Store::new();
        assert!(store.load().is_none());
        store
            .apply(|cur| {
                assert!(cur.is_none());
                Ok(snap(1))
            })
            .unwrap();
        let held = store.load().unwrap();
        let old = store.swap(Arc::new(snap(2))).unwrap();
        assert!(Arc::ptr_eq(&held, &old));
        assert_eq!(held.manifest.sequence, 1);
        assert_eq!(*held.unmapped, 1);
        assert_eq!(store.load().unwrap().manifest.sequence, 2);
        drop(old);
        assert_eq!(
            held.policy(&Digest::sha256(b"policy")).map(|p| **p),
            Some(1)
        );
        assert_eq!(store.stats().generation, 2);
    }

    #[test]
    fn failed_apply_keeps_last_good() {
        let store: Store<u64> = Store::new();
        store.apply(|_| Ok(snap(1))).unwrap();
        let err = store
            .apply(|cur| {
                assert_eq!(cur.map(|c| c.manifest.sequence), Some(1));
                Err(SnapshotError::Decode {
                    object: "sha256:x".into(),
                    message: "bad".into(),
                })
            })
            .unwrap_err();
        assert_eq!(err.code(), "decode");
        assert_eq!(store.load().unwrap().manifest.sequence, 1);
        assert_eq!(
            store.stats(),
            StoreStats {
                generation: 1,
                applied_ok: 1,
                applied_error: 1
            }
        );

        let empty: Store<u64> = Store::new();
        assert!(
            empty
                .apply(|_| Err(SnapshotError::Budget {
                    message: "x".into()
                }))
                .is_err()
        );
        assert!(!empty.has_snapshot());
    }

    #[test]
    fn panicking_build_keeps_last_good() {
        let store: Arc<Store<u64>> = Arc::new(Store::new());
        store.apply(|_| Ok(snap(1))).unwrap();
        let s = Arc::clone(&store);
        let joined = thread::spawn(move || {
            let _ =
                s.apply(|_| -> Result<TestSnapshot, SnapshotError> { panic!("build panicked") });
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(store.load().unwrap().manifest.sequence, 1);
        store.apply(|_| Ok(snap(2))).unwrap();
        assert_eq!(store.load().unwrap().manifest.sequence, 2);
    }

    #[test]
    fn admission_rules() {
        let store: Store<u64> = Store::new();
        let m1 = sample(1, 5);
        assert_eq!(store.admission(&m1), Admission::Apply);
        store.apply(|_| Ok(snap(5))).unwrap();
        assert_eq!(store.admission(&sample(1, 5)), Admission::NoOp);
        assert_eq!(store.admission(&sample(1, 6)), Admission::Apply);
        assert_eq!(store.admission(&sample(2, 1)), Admission::Apply);
        assert_eq!(store.admission(&sample(1, 4)), Admission::Stale);
        assert_eq!(store.admission(&sample(0, 99)), Admission::Stale);
    }

    #[test]
    fn concurrent_load_and_swap() {
        const SWAPS: u64 = 500;
        let store: Arc<Store<u64>> = Arc::new(Store::new());
        store.apply(|_| Ok(snap(0))).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let store = Arc::clone(&store);
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    let mut last = 0;
                    let mut loads = 0_u64;
                    while !done.load(Ordering::Acquire) || loads == 0 {
                        let s = store.load().unwrap();
                        let seq = s.manifest.sequence;
                        assert!(seq >= last, "went back from {last} to {seq}");
                        assert_eq!(*s.unmapped, seq);
                        assert_eq!(s.policies.values().next().map(|p| **p), Some(seq));
                        last = seq;
                        loads += 1;
                    }
                    loads
                })
            })
            .collect();
        let writer = {
            let store = Arc::clone(&store);
            thread::spawn(move || {
                for i in 1..=SWAPS {
                    store.apply(|_| Ok(snap(i))).unwrap();
                }
            })
        };
        writer.join().unwrap();
        done.store(true, Ordering::Release);
        for r in readers {
            assert!(r.join().unwrap() > 0);
        }
        assert_eq!(store.load().unwrap().manifest.sequence, SWAPS);
        assert_eq!(store.stats().generation, SWAPS + 1);
    }
}
