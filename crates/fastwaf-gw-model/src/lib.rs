//! FastWAF Gateway shared model (L4 gateway contract §3.1, §4.2, §4.3).
//!
//! - [`ids`]: [`ListenerId`] and [`RouteId`].
//! - [`ir`]: the snapshot IR of the gateway object kinds and [`ir::validate`].
//! - [`http`]: the IR of HTTP listeners, `HTTPRoute` and `GRPCRoute`.
//! - [`waf`]: the WAF part of a gateway snapshot, [`waf::waf_manifest`].
//! - [`builder`]: [`SnapshotBuilder`], gateway objects in, a sealed format-2 manifest out.
//! - [`store`]: the compiled [`GatewaySnapshot`] and the lock-free [`GatewayStore`] (track B).
//! - [`client_chain`]: the size limit of a presented client certificate chain.
//! - [`apply`]: building a snapshot from a manifest (track B).
//! - [`policy`]: the per-message policy interface and the compiled MQTT policy (track A).
//!
//! This crate does no I/O. It must not depend directly on `tokio`, `kube` or `fastwaf-mqtt`.

pub mod apply;
pub mod builder;
pub mod client_chain;
pub mod http;
pub mod ids;
pub mod ir;
pub mod policy;
pub mod store;
pub mod waf;

pub use builder::{GATEWAY_OBJECT_FORMAT, SealedSnapshot, SnapshotBuilder};
pub use ids::{ListenerId, RouteId};
pub use policy::{
    CompiledMqttPolicy, ConnCtx, Decision, DenyReason, MessageCtx, Operation, Outcome,
    compile_mqtt_policy,
};
pub use store::{CompiledListener, CompiledRoute, GatewaySnapshot, GatewayStore};
pub use waf::waf_manifest;
