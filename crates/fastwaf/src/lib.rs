//! The FastWAF Community binary (contract §2.1, §10.4): wires the built-in plugins and exposes
//! the subcommands. This library half holds what the subcommands share and what tests reuse;
//! other binaries built on the FastWAF crates reuse it through [`wiring::Wiring`] and
//! [`cli::main_with`], so every edition has the same subcommands and configuration.
//!
//! - `fastwaf dataplane`: configuration from `FASTWAF_CONFIG` (default
//!   `/etc/fastwaf/dataplane.yaml`), environment and flags; runs [`fastwaf_dataplane::run_dataplane`].
//! - `fastwaf version`: version and edition (`community`).
//! - `fastwaf snapshot build`: [`devsnap::build_snapshot`].
//! - `fastwaf controller`: [`fastwaf_controller::run_controller`] with the Community plugins.
//! - `fastwaf crd`: the FastWafPolicy CRD.
//! - `fastwaf rules gate`: [`gate::run_gate`], the mechanical gate for CVE rule packs.

pub mod cli;
pub mod controller_cmd;
pub mod devsnap;
pub mod gate;
pub mod wiring;

pub use wiring::{Licensing, Wiring};

/// The edition this binary reports.
pub const EDITION: &str = "community";

/// The plugin registry of the Community edition: the engine's built-in `sqli` and `xss`
/// detectors are always available to rules, so no extra plugins are registered.
pub fn community_registry() -> fastwaf_core::PluginRegistry {
    fastwaf_core::PluginRegistry::new()
}
