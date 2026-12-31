//! libinjection-class SQL injection and XSS detection for FastWAF.
//!
//! A native, safe Rust port of [libinjection] (BSD-3-Clause) version
//! [`UPSTREAM_VERSION`]: the SQLi tokenizer, folder and fingerprint matcher
//! (`libinjection_sqli.c`), the HTML5 tokenizer (`libinjection_html5.c`) and
//! the XSS detector (`libinjection_xss.c`). The port reproduces upstream
//! results byte for byte on the whole upstream test corpus, which is vendored
//! under `tests/data/` and run by `cargo test`.
//!
//! The crate has no dependencies, contains no `unsafe` code, never panics on
//! any input and runs in time linear in the input length. Upstream has no
//! input length limit and neither does this port; callers bound the bytes
//! they scan (the FastWAF request budget does), and [`detect_sqli_span_until`] and
//! [`detect_xss_reason_until`] ask a caller's function every [`STOP_CHECK_BYTES`] whether to
//! go on.
//!
//! ```
//! use fastwaf_libinjection::{detect_sqli, detect_xss};
//!
//! let m = detect_sqli(b"1' OR '1'='1").expect("sqli");
//! assert_eq!(m.as_bytes(), b"s&sos");
//! assert!(detect_sqli(b"https://example.com/search?q=shoes").is_none());
//!
//! assert!(detect_xss(b"<script>alert(1)</script>"));
//! assert!(!detect_xss(b"see https://example.com for details"));
//! ```
//!
//! [libinjection]: https://github.com/libinjection/libinjection

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod html5;
pub mod precheck;
pub mod sqli;
mod stop;
pub mod xss;

#[rustfmt::skip]
mod sqli_data;
#[rustfmt::skip]
mod xss_data;

pub use stop::{STOP_CHECK_BYTES, StopFn, Stopped};
pub use xss::{
    XssContext, XssReason, XssTrigger, detect_xss, detect_xss_reason, detect_xss_reason_until,
};

/// Upstream libinjection version this crate is a port of.
pub const UPSTREAM_VERSION: &str = "4.0.3";

/// Upstream git commit (tag `v4.0.3`) this crate is a port of.
pub const UPSTREAM_COMMIT: &str = "40946c5c6a0800a6d6c77d829635e66a6353a934";

/// A SQL injection detection: the libinjection fingerprint that matched.
///
/// The fingerprint is a sequence of 1 to 5 token-type characters (see the
/// `TYPE_*` constants in [`sqli`]), for example `s&sos` for `1' OR '1'='1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SqliMatch {
    /// Fingerprint bytes; only the first [`SqliMatch::len`] are meaningful, the rest are 0.
    pub fingerprint: [u8; 8],
    /// Number of fingerprint bytes (1 to 5).
    pub len: u8,
}

impl SqliMatch {
    /// The fingerprint bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.fingerprint[..usize::from(self.len).min(self.fingerprint.len())]
    }

    /// The fingerprint as text; fingerprints are always ASCII.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

/// A SQL injection detection with the byte range of its fingerprint's tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SqliSpan {
    /// The fingerprint that matched.
    pub matched: SqliMatch,
    /// Byte offset of the first token of the fingerprint.
    pub offset: usize,
    /// Bytes from `offset` to the end of the last token (token values are capped at 31
    /// bytes, so a long last token ends the range early).
    pub length: usize,
}

/// [`detect_sqli`] with the byte range of the fingerprint's tokens: `Some` exactly when
/// [`detect_sqli`] returns `Some`, with the same fingerprint.
pub fn detect_sqli_span(input: &[u8]) -> Option<SqliSpan> {
    span_of(input, sqli::SqliState::new(input, sqli::Flags::NONE)).unwrap_or(None)
}

/// [`detect_sqli_span`] that asks `stop` every [`STOP_CHECK_BYTES`] of tokenizer progress and
/// gives [`Stopped`] once it returns true. An answer other than [`Stopped`] is the one of
/// [`detect_sqli_span`].
pub fn detect_sqli_span_until(input: &[u8], stop: StopFn<'_>) -> Result<Option<SqliSpan>, Stopped> {
    span_of(
        input,
        sqli::SqliState::new(input, sqli::Flags::NONE).with_stop(stop),
    )
}

fn span_of(input: &[u8], mut state: sqli::SqliState<'_>) -> Result<Option<SqliSpan>, Stopped> {
    if !precheck::sqli_may_match(input) {
        return Ok(None);
    }
    let found = state.is_sqli();
    if state.stopped() {
        return Err(Stopped);
    }
    if !found {
        return Ok(None);
    }
    let fp = state.fingerprint_bytes();
    let mut fingerprint = [0u8; 8];
    let len = fp.len().min(fingerprint.len());
    fingerprint[..len].copy_from_slice(&fp[..len]);
    let mut lo = input.len();
    let mut hi = 0usize;
    for i in 0..len {
        if let Some(t) = state.token(i).filter(|t| t.token_type != 0) {
            lo = lo.min(t.pos);
            hi = hi.max(t.pos.saturating_add(t.len.max(1)));
        }
    }
    let hi = hi.min(input.len());
    let lo = lo.min(hi);
    Ok(Some(SqliSpan {
        matched: SqliMatch {
            fingerprint,
            len: len as u8,
        },
        offset: lo,
        length: hi - lo,
    }))
}

/// Detects SQL injection in `input` (upstream `libinjection_sqli`).
///
/// Returns the matching fingerprint, or `None` for benign input. The input
/// is analysed as-is and, if it contains quotes, as if it started inside a
/// quoted string, in ANSI and MySQL comment modes. Inputs that
/// [`precheck::sqli_may_match`] proves benign (single words, numbers, inputs
/// under two bytes) skip the tokenizer; the result is the same.
pub fn detect_sqli(input: &[u8]) -> Option<SqliMatch> {
    if !precheck::sqli_may_match(input) {
        return None;
    }
    let mut state = sqli::SqliState::new(input, sqli::Flags::NONE);
    if !state.is_sqli() {
        return None;
    }
    let fp = state.fingerprint_bytes();
    let mut fingerprint = [0u8; 8];
    let len = fp.len().min(fingerprint.len());
    fingerprint[..len].copy_from_slice(&fp[..len]);
    Some(SqliMatch {
        fingerprint,
        len: len as u8,
    })
}
