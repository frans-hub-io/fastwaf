//! FastWAF snapshots: the manifest and the atomic snapshot store (contract §5.1, §5.3).
//!
//! This crate owns the manifest and object kinds ([`Manifest`], [`ObjectKind`]) and the
//! [`Store`]: an `ArcSwap` of [`Snapshot`] with lock-free [`Store::load`], one-at-a-time
//! [`Store::apply`] with last-good semantics, and generation counters. Later it also holds the
//! object codec and cache, the hand-written `fastwaf.snapshot.v1` proto messages and the
//! `SnapshotSink` server and client (night 3); none of that exists yet.
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `openapi`, `rules` ← `engine` ← `snapshot` ←
//! `dataplane`. This crate may depend on `fastwaf-core`, `fastwaf-ir` and (from night 3)
//! `fastwaf-engine`; it must never depend on `fastwaf-dataplane`, `fastwaf-controller`, `kube`,
//! gateway glue types or Enterprise code. The compiled policy and the binding index are type
//! parameters of [`Snapshot`] and [`Store`]; [`EngineSnapshot`] instantiates them with the
//! engine's `CompiledPolicy` and the binding table.

pub mod engine;
pub mod manifest;
pub mod store;

pub use engine::{EngineSnapshot, EngineStore};
pub use manifest::{
    MANIFEST_FORMAT, MAX_OBJECT_BYTES, MAX_OBJECTS, Manifest, ObjectKind, ObjectRef,
    SUPPORTED_MANIFEST_FORMATS, SUPPORTED_OBJECT_FORMATS,
};
pub use store::{Admission, Bindings, Snapshot, Store, StoreStats};
