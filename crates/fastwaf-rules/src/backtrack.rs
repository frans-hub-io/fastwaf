//! The only place `fancy-regex` is used (ADR-11): rules with `engine: backtrack`, compiled with
//! a backtrack limit and the same delegate size limits as linear patterns. Every call is
//! charged to the request budget by the evaluator; hitting the backtrack limit (or the VM's
//! stack bound) is reported to the evaluator, which counts the rule as not matching that field
//! and records the rule id for a metric and an audit note.
//!
//! The backtrack limit bounds how often a search goes back, not how long it runs: a look-ahead
//! that reads to the end of the field at every position never goes back. The search therefore
//! reads the field through [`Watched`], which looks at the time and ends it.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use fancy_regex::{BytesMode, RegexBuilder};

use crate::bounded::{StopFn, Width};
use crate::limits::CompileLimits;

/// Field bytes times automaton states of the pattern up to which a search is started. The
/// linear parts of a pattern run in one piece that nothing can stop; this bounds one piece to
/// about 150 ms at worst.
const MAX_STEPS: u64 = 64 * 1024 * 1024;

/// A compiled backtracking pattern.
pub(crate) struct BacktrackRegex {
    re: fancy_regex::Regex,
    states: u64,
    approx_bytes: usize,
}

/// The field of a running search. The engine asks for its bytes before every piece of work;
/// every `every`-th time the clock is read, and a search out of time is unwound.
struct Watched<'a> {
    field: &'a [u8],
    stop: StopFn<'a>,
    every: u32,
    left: Cell<u32>,
}

/// The payload a search is unwound with.
struct OutOfTime;

impl<'a> Watched<'a> {
    fn new(field: &'a [u8], stop: StopFn<'a>) -> Self {
        // One piece of work may read the field to its end.
        let every = (4 * 1024 * 1024 / field.len().max(1)).clamp(4, 64) as u32;
        Watched {
            field,
            stop,
            every,
            left: Cell::new(every),
        }
    }

    fn look(&self) {
        let left = self.left.get();
        if left > 1 {
            self.left.set(left - 1);
            return;
        }
        self.left.set(self.every);
        if (self.stop)() {
            resume_unwind(Box::new(OutOfTime));
        }
    }
}

impl fancy_regex::Input for Watched<'_> {
    type Match<'t>
        = ()
    where
        Self: 't;

    fn len(&self) -> usize {
        self.field.len()
    }

    fn as_bytes(&self) -> &[u8] {
        self.look();
        self.field
    }

    fn is_char_boundary(&self, ix: usize) -> bool {
        fancy_regex::Input::is_char_boundary(self.field, ix)
    }

    fn is_ascii(&self) -> bool {
        self.field.is_ascii()
    }

    fn prev_codepoint_ix(&self, i: usize) -> usize {
        fancy_regex::Input::prev_codepoint_ix(self.field, i)
    }

    fn make_match<'t>(&'t self, _start: usize, _end: usize) -> Self::Match<'t> {}

    fn advance_position(&self, i: usize) -> usize {
        self.look();
        fancy_regex::Input::advance_position(self.field, i)
    }
}

/// The automaton states of `pattern`, read from its text: `regex-syntax` does not know
/// look-around. Groups, classes, alternatives and counted repetitions count as
/// [`BoundedRegex`](crate::bounded::BoundedRegex) counts them; anything else counts as itself.
fn states(pattern: &str) -> u64 {
    let b = pattern.as_bytes();
    let mut open: Vec<Width> = Vec::new();
    let mut all = Width::new();
    let mut last = Width::new();
    let mut i = 0;
    while i < b.len() {
        let mut item = Width::new();
        match b[i] {
            b'(' => {
                last.repeat_into(1, &mut all);
                open.push(std::mem::replace(&mut all, Width::new()));
                last = Width::new();
                i += 1;
                continue;
            }
            b')' => {
                last.repeat_into(1, &mut all);
                last = match open.pop() {
                    Some(outer) => std::mem::replace(&mut all, outer),
                    None => Width::new(),
                };
                i += 1;
                continue;
            }
            b'{' => {
                let end = b[i..].iter().position(|c| *c == b'}').map(|n| i + n);
                let times = end.and_then(|end| {
                    let (min, max) = pattern[i + 1..end]
                        .split_once(',')
                        .unwrap_or((&pattern[i + 1..end], ""));
                    max.trim().parse().or_else(|_| min.trim().parse()).ok()
                });
                if let (Some(end), Some(times)) = (end, times) {
                    let once = std::mem::replace(&mut last, Width::new());
                    once.repeat_into(u64::max(times, 1), &mut last);
                    i = end + 1;
                    continue;
                }
                item.range(b'{', b'{', 1);
            }
            b'[' => {
                let mut depth = 1;
                let mut j = i + 1;
                j += usize::from(b.get(j) == Some(&b'^'));
                j += usize::from(b.get(j) == Some(&b']'));
                while j < b.len() && depth > 0 {
                    match b[j] {
                        b'\\' => j += 1,
                        b'[' => depth += 1,
                        b']' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                item.range(0, 0xff, 1);
                i = j.min(b.len());
                last.repeat_into(1, &mut all);
                last = item;
                continue;
            }
            b'\\' => {
                item.range(0, 0xff, 1);
                i += 1;
            }
            b'.' => item.range(0, 0xff, 1),
            b'|' | b'*' | b'+' | b'?' => all.branch(1),
            c => {
                item.range(c.to_ascii_lowercase(), c.to_ascii_lowercase(), 1);
                if c.is_ascii_alphabetic() {
                    item.range(c.to_ascii_uppercase(), c.to_ascii_uppercase(), 1);
                }
            }
        }
        last.repeat_into(1, &mut all);
        last = item;
        i += 1;
    }
    last.repeat_into(1, &mut all);
    for outer in open {
        outer.repeat_into(1, &mut all);
    }
    all.states()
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
    /// The time is over, or the field is too large for this pattern to answer in time.
    OutOfTime,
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
        Ok(BacktrackRegex {
            re,
            states: states(pattern),
            approx_bytes,
        })
    }

    /// Estimated heap size: `fancy-regex` does not report its memory, so this is a fixed
    /// per-pattern overhead plus 256 bytes per pattern byte.
    pub(crate) fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    /// Searches `haystack` until `stop` returns true.
    pub(crate) fn is_match(&self, haystack: &[u8], stop: StopFn<'_>) -> BacktrackOutcome {
        if self.states.saturating_mul(haystack.len() as u64) > MAX_STEPS {
            return BacktrackOutcome::OutOfTime;
        }
        let field = Watched::new(haystack, stop);
        match catch_unwind(AssertUnwindSafe(|| self.re.is_match(&field))) {
            Ok(Ok(true)) => BacktrackOutcome::Match,
            Ok(Ok(false)) => BacktrackOutcome::NoMatch,
            Ok(Err(_)) => BacktrackOutcome::LimitExceeded,
            Err(payload) if payload.is::<OutOfTime>() => BacktrackOutcome::OutOfTime,
            Err(payload) => resume_unwind(payload),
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
        let never = || false;
        let re = BacktrackRegex::compile("(?sm-u)\\A\\xbe(?=x)", &limits).unwrap();
        assert_eq!(re.is_match(b"\xbex", &never), BacktrackOutcome::Match);
        assert_eq!(
            re.is_match("\u{be}x".as_bytes(), &never),
            BacktrackOutcome::NoMatch
        );
        let re = BacktrackRegex::compile("(?i)\\w(?=x)", &limits).unwrap();
        assert_eq!(
            re.is_match("\u{e9}x".as_bytes(), &never),
            BacktrackOutcome::Match
        );
    }

    #[test]
    fn states_are_read_from_the_text() {
        for (pattern, low, high) in [
            ("abc", 1, 8),
            ("(?=.*x)a", 1, 16),
            ("(?!a.{500}b)c", 500, 600),
            ("(?:(?:ab){20}c){30}(?<!x)", 600, 4000),
            ("[]a-z{9}]{40}(?=x)", 40, 100),
            ("a\\{900}(?=x)", 1, 1000),
            ("a{,}{x}(((", 1, 32),
        ] {
            let n = states(pattern);
            assert!((low..=high).contains(&n), "{pattern}: {n}");
        }
    }

    /// Nothing here goes back, so the backtrack limit does not end it.
    #[test]
    fn a_search_out_of_time_ends() {
        use std::time::{Duration, Instant};
        let limits = CompileLimits::default();
        let field = b"a ".repeat(512 * 1024);
        for pattern in [
            "(?s)(?=.*z)y",
            "(?s)(?:a(?=.*[^y]) )+(?=.*z)q",
            "(?<!b)a(?!.*c)x",
        ] {
            let re = BacktrackRegex::compile(pattern, &limits).unwrap();
            let start = Instant::now();
            let stop = || start.elapsed() > Duration::from_millis(20);
            let got = re.is_match(&field, &stop);
            let t = start.elapsed();
            println!("{pattern}: {got:?} after {t:?}");
            assert!(t < Duration::from_secs(5), "{pattern} took {t:?}");
        }
        let re = BacktrackRegex::compile("(?s)x(?!a[a-z ]{4000}b)", &limits).unwrap();
        assert_eq!(
            re.is_match(&field, &|| false),
            BacktrackOutcome::OutOfTime,
            "a piece that cannot be stopped is not started"
        );
    }
}
