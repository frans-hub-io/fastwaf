//! FastWAF snapshots: the manifest and the atomic snapshot store (contract §5.1, §5.3).
//!
//! This crate owns the manifest and object kinds ([`Manifest`], [`ObjectKind`]) and the
//! [`Store`]: an `ArcSwap` of [`Snapshot`] with lock-free [`Store::load`], one-at-a-time
//! [`Store::apply`] with last-good semantics, and generation counters. It also holds the
//! delivery protocol (§5.2): the hand-written `fastwaf.snapshot.v1` messages and gRPC service
//! ([`proto`]), the object codec ([`codec`]) and cache ([`cache`]), snapshot building
//! ([`apply`]), the data-plane [`SnapshotSinkService`] with its [`SinkSource`] hook ([`sink`]),
//! the controller-side [`SnapshotPusher`] ([`pusher`]), the internal mTLS ([`tls`]) and the
//! per-RPC authorization of the internal listener by identity ([`peer`]).
//!
//! Dependency direction (§2.1): `core` ← `ir` ← `openapi`, `rules` ← `engine` ← `snapshot` ←
//! `dataplane`. This crate may depend on `fastwaf-core`, `fastwaf-ir` and (from night 3)
//! `fastwaf-engine`; it must never depend on `fastwaf-dataplane`, `fastwaf-controller`, `kube`,
//! gateway glue types or Enterprise code. The compiled policy and the binding index are type
//! parameters of [`Snapshot`] and [`Store`]; [`EngineSnapshot`] instantiates them with the
//! engine's `CompiledPolicy` and the binding table.

pub mod apply;
pub mod cache;
pub mod codec;
pub mod engine;
pub mod manifest;
pub mod peer;
pub mod proto;
pub mod pusher;
pub mod sink;
pub mod store;
pub mod tls;

pub use engine::{EngineSnapshot, EngineStore};
pub use manifest::{
    GATEWAY_MANIFEST_FORMAT, MANIFEST_FORMAT, MAX_OBJECT_BYTES, MAX_OBJECTS, Manifest, ObjectKind,
    ObjectRef, SUPPORTED_GATEWAY_MANIFEST_FORMATS, SUPPORTED_MANIFEST_FORMATS,
    SUPPORTED_OBJECT_FORMATS,
};
pub use peer::{
    ConsoleTrust, MethodTable, PeerAuth, PeerIdentity, PeerRpc, PeerRpcObserver, PeerTrust,
};
pub use pusher::{PodEndpoint, PodStatus, Programmed, PublishError, PusherConfig, SnapshotPusher};
pub use sink::{
    ApplyEvent, ApplyObserver, MAX_EPOCH_STEP, SinkConfig, SinkSource, SinkStats,
    SnapshotSinkService,
};
pub use store::{Admission, Bindings, Snapshot, Store, StoreStats};
pub use tls::{
    AddRoutes, ClientTls, PeerExtra, PeerServerConfig, SinkServer, SinkServerConfig, TlsError,
    TlsFiles, TrustChanged, serve_peer, serve_sink,
};
