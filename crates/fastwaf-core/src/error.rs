//! Error types of the data-plane layers (contract §3.4).
//!
//! `ReconcileError` belongs to `fastwaf-controller` and `LicenseError` to Enterprise; request
//! inspection never returns an error to the adapter (problems become [`Reason`]s).

use crate::decision::Reason;
use crate::diag::Diagnostic;

fn first_error(diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .find(|d| d.is_error())
        .or_else(|| diagnostics.first())
        .map(ToString::to_string)
        .unwrap_or_else(|| "no diagnostics".to_owned())
}

/// Spec import failed; the diagnostics hold at least one error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("spec import failed: {}", first_error(.diagnostics))]
pub struct ImportError {
    /// All diagnostics, errors and warnings.
    pub diagnostics: Vec<Diagnostic>,
}

impl ImportError {
    /// An import error from one diagnostic.
    pub fn from_diagnostic(diagnostic: Diagnostic) -> Self {
        ImportError {
            diagnostics: vec![diagnostic],
        }
    }
}

/// Rule, policy or plugin compile failed; the diagnostics hold at least one error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("compile failed: {}", first_error(.diagnostics))]
pub struct CompileError {
    /// All diagnostics, errors and warnings.
    pub diagnostics: Vec<Diagnostic>,
}

impl CompileError {
    /// A compile error from one diagnostic.
    pub fn from_diagnostic(diagnostic: Diagnostic) -> Self {
        CompileError {
            diagnostics: vec![diagnostic],
        }
    }
}

/// A body-level detector could not finish; mapped to a [`Reason`] by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InspectError {
    /// The request byte/CPU budget is exhausted (failure mode).
    #[error("request budget exceeded")]
    BudgetExceeded,
    /// The body does not parse as the claimed media type.
    #[error("body does not parse")]
    Parse,
    /// A structural limit was exceeded.
    #[error("limit exceeded")]
    Limit,
    /// Internal detector failure (failure mode).
    #[error("internal detector error")]
    Internal,
}

impl InspectError {
    /// The verdict reason this error becomes.
    pub fn reason(self) -> Reason {
        match self {
            InspectError::BudgetExceeded => Reason::BudgetExceeded,
            InspectError::Parse => Reason::ParseError,
            InspectError::Limit => Reason::LimitExceeded,
            InspectError::Internal => Reason::InternalError,
        }
    }
}

/// Snapshot apply failed; the last good snapshot is kept (§5.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// A manifest or object digest does not match its bytes.
    #[error("digest mismatch for {object}")]
    Digest {
        /// Object digest or `manifest`.
        object: String,
    },
    /// Unknown object kind or unsupported format.
    #[error("unsupported format: {message}")]
    Format {
        /// What is unsupported.
        message: String,
    },
    /// An object does not decode.
    #[error("cannot decode {object}: {message}")]
    Decode {
        /// Object digest.
        object: String,
        /// Decoder message.
        message: String,
    },
    /// An object does not compile, or a binding or extension cannot be satisfied.
    #[error("cannot compile {object}: {}", first_error(.diagnostics))]
    Compile {
        /// Object digest.
        object: String,
        /// Compile diagnostics.
        diagnostics: Vec<Diagnostic>,
    },
    /// A size or count budget was exceeded.
    #[error("budget exceeded: {message}")]
    Budget {
        /// Which budget.
        message: String,
    },
    /// The peer is not authorized.
    #[error("not authorized: {message}")]
    Auth {
        /// Why.
        message: String,
    },
}

impl SnapshotError {
    /// `ApplyError.code` value.
    pub fn code(&self) -> &'static str {
        match self {
            SnapshotError::Digest { .. } => "digest",
            SnapshotError::Format { .. } => "format",
            SnapshotError::Decode { .. } => "decode",
            SnapshotError::Compile { .. } => "compile",
            SnapshotError::Budget { .. } => "budget",
            SnapshotError::Auth { .. } => "auth",
        }
    }
}

/// Invalid configuration file; the binary exits with code 2.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {message}")]
pub struct ConfigError {
    /// YAML path of the offending key.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::codes;

    #[test]
    fn messages_and_codes() {
        let e = CompileError {
            diagnostics: vec![
                Diagnostic::warning(codes::ROUTE_CONFLICT, "w"),
                Diagnostic::error(codes::RULE_UNKNOWN_TARGET, "bad target"),
            ],
        };
        assert_eq!(
            e.to_string(),
            "compile failed: rule.unknownTarget: bad target"
        );
        let s = SnapshotError::Budget {
            message: "objects".into(),
        };
        assert_eq!(s.code(), "budget");
        assert_eq!(InspectError::Parse.reason(), Reason::ParseError);
    }
}
