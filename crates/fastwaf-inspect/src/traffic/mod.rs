//! Inspection of traffic that is not a plain request:
//!
//! - [`websocket`]: complete WebSocket messages (`websocket`);
//! - [`ai`]: Model Context Protocol servers and LLM APIs (`ai-traffic`);
//! - [`budget`]: token budgets of LLM APIs (`llm-budget`, `llm-usage`).

pub mod ai;
pub mod budget;
mod mcp;
mod signals;
pub mod websocket;

use std::sync::Arc;

use fastwaf_core::PluginRegistry;

/// Registers the plugins.
pub fn register(registry: &mut PluginRegistry) {
    registry
        .message_inspectors
        .push(Arc::new(websocket::WebSocket));
    registry.detectors.push(Arc::new(ai::AiTraffic));
    registry.guards.push(Arc::new(budget::Budgets));
    registry.response_processors.push(Arc::new(budget::Usage));
}
