//! The FastWAF Community binary (contract §2.1, §10.4): wires the built-in plugins and exposes
//! the subcommands. This library half holds what the subcommands share and what tests reuse;
//! other binaries built on the FastWAF crates reuse it through [`wiring::Wiring`] and
//! [`cli::main_with`], so every edition has the same subcommands and configuration; an edition
//! adds its own subcommands through [`wiring::Wiring::commands`] ([`cli::ExtraCommand`]).
//!
//! - `fastwaf dataplane`: configuration from `FASTWAF_CONFIG` (default
//!   `/etc/fastwaf/dataplane.yaml`), environment and flags; runs [`fastwaf_dataplane::run_dataplane`].
//! - `fastwaf version`: version and edition (`community`).
//! - `fastwaf snapshot build`: [`devsnap::build_snapshot`].
//! - `fastwaf controller`: [`fastwaf_controller::run_controller`] with the Community plugins.
//! - `fastwaf crd`: the FastWAF CRDs.
//! - `fastwaf rules gate`: [`gate::run_gate`], the mechanical gate for CVE rule packs.
//! - `fastwaf compile`, `fastwaf glue`: [`compile_cmd`], over the controller's offline
//!   reconcile ([`fastwaf_controller::offline`]).
//! - `fastwaf test`: [`test_cmd`], HAR requests through the compiled snapshot.
//! - `fastwaf conformance`: [`conformance`], go-ftw tests from OpenAPI specs.
//! - `fastwaf migrate ingress-nginx`: [`migrate`], [`migrate_routes`].
//! - `fastwaf migrate config-maps`: [`migrate_objects`].
//! - `fastwaf snapshot inspect`: [`inspect`].
//! - `fastwaf check-config`: [`check_config`].
//! - `fastwaf explain`: [`explain`], an audit line explained (FW-R110).
//! - `fastwaf watch`: [`watch`], requests as they are decided, from every pod.
//! - `fastwaf mcp`: [`mcp`], the read-only MCP server (FW-R111).
//! - `fastwaf feed sync|verify`: [`fastwaf_rule_feed`], the client of the signed rule feed.
//! - `fastwaf gateway controller|proxy|rbac`: [`gateway_cmd`], the L4 gateway.

pub mod apis;
pub mod check_config;
pub mod cli;
pub mod compile_cmd;
pub mod conformance;
pub mod controller_cmd;
pub mod devsnap;
pub mod explain;
pub mod gate;
pub mod gateway_cmd;
pub mod inspect;
mod key_sets;
pub mod mcp;
pub mod migrate;
pub mod migrate_objects;
pub mod migrate_routes;
pub mod migrate_v1beta1;
pub mod scripts;
pub mod test_cmd;
pub mod tooling;
pub mod tune;
pub mod watch;
pub mod wiring;

pub use wiring::{Licensing, Wiring};

/// The edition this binary reports.
pub const EDITION: &str = "community";

/// The plugin registry of the Community edition: the engine's built-in `sqli` and `xss`
/// detectors are always available to rules; [`fastwaf_inspect`] adds the inspection plugins.
pub fn community_registry() -> fastwaf_core::PluginRegistry {
    let mut registry = fastwaf_core::PluginRegistry::new();
    fastwaf_inspect::register(&mut registry);
    registry
}
