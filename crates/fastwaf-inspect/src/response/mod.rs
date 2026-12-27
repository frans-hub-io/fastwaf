//! Response inspection.
//!
//! - [`validation`]: responses against the documented responses of the OpenAPI model;
//! - [`dlp`]: data that must not leave (payment cards, keys, tokens, custom patterns), logged,
//!   masked or refused, and stack traces and database errors of the application;
//! - [`headers`]: headers that tell the browser to protect the page.
//!
//! Findings name the rule, never the value that matched.

pub mod dlp;
pub mod headers;
mod leaks;
mod patterns;
pub mod validation;

use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{CompileError, Diagnostic, PluginRegistry};

/// Adds the response processors to a registry.
pub fn register(registry: &mut PluginRegistry) {
    registry
        .response_processors
        .push(Arc::new(validation::ResponseValidation));
    registry
        .response_processors
        .push(Arc::new(dlp::ResponseDlp));
    registry
        .response_processors
        .push(Arc::new(headers::SecurityHeaders));
}

fn invalid(message: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::error(codes::POLICY_INVALID, message))
}
