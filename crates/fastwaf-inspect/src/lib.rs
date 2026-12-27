//! Inspection plugins of the FastWAF data plane. Each works only for policies that name it.
//!
//! - [`response`]: responses against the OpenAPI model, and data that must not leave;
//! - [`graphql`] and [`grpc`]: operations and messages with limits and schemas;
//! - [`traffic`]: WebSocket messages, MCP servers and LLM APIs;
//! - [`guard`]: IP reputation and adaptive layer-7 protection;
//! - [`identity`]: rate-limit keys from a verified JWT claim or an API key;
//! - [`token`]: the caller of a request from its verified token.

mod endpoints;
pub mod graphql;
pub mod grpc;
pub mod guard;
pub mod identity;
mod json;
pub mod response;
pub mod token;
pub mod traffic;

use fastwaf_core::PluginRegistry;

/// Registers every plugin. None needs data-plane configuration, so the controller and the offline
/// subcommands compile policies with the same ones as the data plane.
pub fn register(registry: &mut PluginRegistry) {
    response::register(registry);
    graphql::register(registry);
    grpc::register(registry);
    traffic::register(registry);
    guard::register(registry);
    identity::register(registry);
    token::register(registry);
}
