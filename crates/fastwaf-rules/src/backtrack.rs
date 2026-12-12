//! The only place `fancy-regex` is used (ADR-11): rules with `engine: backtrack`, compiled with
//! a backtrack limit and the same delegate size limits as linear patterns. Every call is
//! charged to the request budget by the evaluator; hitting the backtrack limit (or the VM's
//! stack bound) is reported to the evaluator, which counts the rule as not matching that field
//! and records the rule id for a metric and an audit note.

use fancy_regex::{BytesMode, RegexBuilder};

use crate::limits::CompileLimits;

/// A compiled backtracking pattern.
pub(crate) struct BacktrackRegex {
    re: fancy_regex::Regex,
    approx_bytes: usize,
}

/// If `pattern` starts with a flag group like `(?sm-u)` or `(?-u)`, returns the pattern with
/// `u` removed from the group's negated flags (the group dropped when nothing is left).
fn strip_leading_no_unicode(pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix("(?")?;
    let end = rest.find(')')?;
    let flags = &rest[..end];
    if !flags.bytes().all(|b| b"imsxuUR-".contains(&b)) {
        return None;
    }
    let (on, off) = flags.split_once('-')?;
    if !off.contains('u') || on.contains('u') {
        return None;
    }
    let off: String = off.chars().filter(|c| *c != 'u').collect();
    let group = match (on.is_empty(), off.is_empty()) {
        (true, true) => String::new(),
        (_, true) => format!("(?{on})"),
        _ => format!("(?{on}-{off})"),
    };
    Some(format!("{group}{}", &rest[end + 1..]))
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
    /// engine's byte mode). A pattern that starts with a flag group turning Unicode off (for
    /// example `(?sm-u)`, as the CRS transpiler writes) runs in `fancy-regex`'s ASCII bytes mode
    /// with the `u` flag removed from the group, so it means the same as on the linear engine
    /// (`fancy-regex` does not accept `-u` inline).
    pub(crate) fn compile(pattern: &str, limits: &CompileLimits) -> Result<Self, String> {
        let (pattern, mode) = match strip_leading_no_unicode(pattern) {
            Some(p) => (p, BytesMode::Ascii),
            None => (pattern.to_owned(), BytesMode::UnicodeBytes),
        };
        let pattern = pattern.as_str();
        let re = RegexBuilder::new(pattern)
            .backtrack_limit(limits.backtrack_limit)
            .delegate_size_limit(limits.regex_size_limit)
            .delegate_dfa_size_limit(limits.regex_dfa_size_limit)
            .bytes_mode(mode)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_no_unicode_group() {
        assert_eq!(
            strip_leading_no_unicode("(?sm-u)a").as_deref(),
            Some("(?sm)a")
        );
        assert_eq!(strip_leading_no_unicode("(?-u)a").as_deref(), Some("a"));
        assert_eq!(
            strip_leading_no_unicode("(?s-iu)a").as_deref(),
            Some("(?s-i)a")
        );
        assert_eq!(strip_leading_no_unicode("(?i)a"), None);
        assert_eq!(strip_leading_no_unicode("(?:a)"), None);
        assert_eq!(strip_leading_no_unicode("a(?-u)"), None);
        let limits = CompileLimits::default();
        let re = BacktrackRegex::compile("(?sm-u)\\A\\xbe(?=x)", &limits).unwrap();
        assert_eq!(re.is_match(b"\xbex"), BacktrackOutcome::Match);
        assert_eq!(re.is_match("\u{be}x".as_bytes()), BacktrackOutcome::NoMatch);
        let re = BacktrackRegex::compile("(?i)\\w(?=x)", &limits).unwrap();
        assert_eq!(re.is_match("\u{e9}x".as_bytes()), BacktrackOutcome::Match);
    }
}
