//! The client of the FastWAF rule feed.
//!
//! A feed is one JSON document ([`format::Feed`]) with CVE rule packs and, optionally, an IP
//! reputation list, and a detached signature of its bytes. `fastwaf feed sync` ([`sync`])
//! downloads it from an HTTPS location or an OCI registry, verifies the signature with the
//! configured key and writes `FastWafRuleSet` objects.
//!
//! What the client never does:
//! - use a document whose signature does not verify, or one older than the newest it accepted;
//! - let a new or changed rule block before it counted for the staging window. The rule it
//!   replaces keeps blocking until then ([`stage`]);
//! - write an object it does not own, or anything but rule sets and its own state.
//!
//! The controller installs the packs that are built into FastWAF. [`fastwaf_controller::ruleset`]
//! says which of the two writes a pack.

pub mod cli;
pub mod config;
pub mod format;
pub mod stage;
pub mod sync;
