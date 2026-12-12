//! The only place `fancy-regex` is used (ADR-11): rules with `engine: backtrack`, compiled with
//! a backtrack limit and the same delegate size limits as linear patterns. Every call is
//! charged to the request budget by the evaluator; hitting the backtrack limit (or the VM's
//! stack bound) is reported to the caller instead of being treated as "no match".

use fancy_regex::{BytesMode, RegexBuilder};

use crate::limits::CompileLimits;

/// A compiled backtracking pattern.
pub(crate) struct BacktrackRegex {
    re: fancy_regex::Regex,
    approx_bytes: usize,
}

/// Outcome of one backtracking search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BacktrackOutcome {
    /// The pattern matched.
    Match,
    /// The pattern did not match.
    NoMatch,
    /// The backtrack limit or the VM stack bound was hit.
    LimitExceeded,
}

impl BacktrackRegex {
    /// Compiles `pattern` over bytes (Unicode classes, non-UTF-8 input allowed, like the linear
    /// engine's byte mode).
    pub(crate) fn compile(pattern: &str, limits: &CompileLimits) -> Result<Self, String> {
        let re = RegexBuilder::new(pattern)
            .backtrack_limit(limits.backtrack_limit)
            .delegate_size_limit(limits.regex_size_limit)
            .delegate_dfa_size_limit(limits.regex_dfa_size_limit)
            .bytes_mode(BytesMode::UnicodeBytes)
            .build()
            .map_err(|e| e.to_string())?;
        let approx_bytes = 64 * 1024 + pattern.len().saturating_mul(256);
        Ok(BacktrackRegex { re, approx_bytes })
    }

    /// Estimated heap size: `fancy-regex` does not report its memory, so this is a fixed
    /// per-pattern overhead plus 256 bytes per pattern byte.
    pub(crate) fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    /// Searches `haystack`.
    pub(crate) fn is_match(&self, haystack: &[u8]) -> BacktrackOutcome {
        match self.re.is_match(haystack) {
            Ok(true) => BacktrackOutcome::Match,
            Ok(false) => BacktrackOutcome::NoMatch,
            Err(_) => BacktrackOutcome::LimitExceeded,
        }
    }
}
