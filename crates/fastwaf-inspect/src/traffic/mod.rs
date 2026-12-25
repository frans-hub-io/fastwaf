//! Inspection of traffic that is not a plain request:
//!
//! - [`websocket`]: complete WebSocket messages (`websocket`);
//! - [`ai`]: Model Context Protocol servers and LLM APIs (`ai-traffic`).

pub mod ai;
mod json;
mod signals;
pub mod websocket;

use std::sync::Arc;

use fastwaf_core::PluginRegistry;

/// Registers both plugins.
pub fn register(registry: &mut PluginRegistry) {
    registry
        .message_inspectors
        .push(Arc::new(websocket::WebSocket));
    registry.detectors.push(Arc::new(ai::AiTraffic));
}
