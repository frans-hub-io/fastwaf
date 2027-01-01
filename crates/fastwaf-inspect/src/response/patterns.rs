//! Data detectors: where a payment card number, a key, a token or a custom pattern is in a
//! window, and how much of the end of a window could still become one.

use std::ops::Range;

use fastwaf_core::{CompileError, MAX_RESPONSE_HOLD};
use fastwaf_engine::bounded::{BoundedRegex, StopFn, Stopped};
use fastwaf_ir::plugins::DlpDetectIr;
use regex_automata::{meta, util::syntax};

use crate::response::invalid;

/// Longest custom match.
const MAX_CUSTOM: u32 = 4096;
/// Bytes that a custom pattern holds back of a body whose bytes all wait for its end: a match
/// longer than its `maxLength` says is found there too.
const WIDE_TAIL: usize = MAX_CUSTOM as usize;
/// Digits and separators of the longest card number.
const MAX_CARD: usize = 19 + 18;
/// Longest key held back while it may continue in the next part.
const MAX_KEY: usize = 512;
/// Longest token held back while it may continue in the next part. A token and a private key
/// are found at any length up to [`MAX_RESPONSE_HOLD`] in a body that waits for its end.
const MAX_TOKEN: usize = 16 * 1024;
/// Longest private key block held back.
const MAX_PEM: usize = 16 * 1024;

const PEM_BEGIN: &[u8] = b"-----BEGIN ";

/// An access key: a fixed prefix and a run of `class` characters.
struct Key {
    prefix: &'static [u8],
    class: fn(u8) -> bool,
    min: usize,
    max: usize,
    /// Nothing that belongs to a word may follow.
    whole: bool,
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn upper(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn dashed(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn url_safe(b: u8) -> bool {
    word(b) || b == b'-'
}

const fn key(prefix: &'static [u8], class: fn(u8) -> bool, min: usize, max: usize) -> Key {
    Key {
        prefix,
        class,
        min,
        max,
        whole: false,
    }
}

const KEYS: &[Key] = &[
    Key {
        whole: true,
        ..key(b"AKIA", upper, 16, 16)
    },
    Key {
        whole: true,
        ..key(b"ASIA", upper, 16, 16)
    },
    key(b"ghp_", word, 36, 255),
    key(b"gho_", word, 36, 255),
    key(b"ghu_", word, 36, 255),
    key(b"ghs_", word, 36, 255),
    key(b"ghr_", word, 36, 255),
    key(b"github_pat_", word, 36, 255),
    key(b"glpat-", url_safe, 20, 64),
    key(b"xoxa-", dashed, 10, 250),
    key(b"xoxb-", dashed, 10, 250),
    key(b"xoxe-", dashed, 10, 250),
    key(b"xoxo-", dashed, 10, 250),
    key(b"xoxp-", dashed, 10, 250),
    key(b"xoxr-", dashed, 10, 250),
    key(b"xoxs-", dashed, 10, 250),
    key(b"AIza", url_safe, 35, 35),
    key(b"rk_live_", alnum, 20, 200),
    key(b"sk_live_", alnum, 20, 200),
    key(b"sk-ant-", url_safe, 20, 250),
    key(b"sk-proj-", url_safe, 20, 250),
    key(b"sk-svcacct-", url_safe, 20, 250),
    key(b"npm_", alnum, 36, 36),
];

/// One compiled detector.
pub(super) enum Detector {
    Card,
    Keys,
    Tokens,
    Custom {
        regex: Box<BoundedRegex>,
        max: usize,
    },
}

fn compile(pattern: &str, limit: usize) -> Result<BoundedRegex, CompileError> {
    let config = meta::Config::new()
        .utf8_empty(false)
        .nfa_size_limit(Some(limit))
        .hybrid_cache_capacity(4 << 20);
    BoundedRegex::new(
        &[pattern],
        syntax::Config::new().unicode(false).utf8(false),
        config,
    )
    .map_err(|_| invalid("a data pattern is not a valid linear regular expression"))
}

impl Detector {
    pub(super) fn new(ir: &DlpDetectIr) -> Result<Self, CompileError> {
        Ok(match ir {
            DlpDetectIr::CardNumber => Detector::Card,
            DlpDetectIr::Secrets => Detector::Keys,
            DlpDetectIr::SignedTokens => Detector::Tokens,
            DlpDetectIr::Pattern { regex, max_length } => {
                if !(1..=MAX_CUSTOM).contains(max_length) || regex.len() > 4096 {
                    return Err(invalid("a data pattern allows maxLength 1-4096"));
                }
                let regex = Box::new(compile(regex, 1 << 20)?);
                if regex.plain().is_match(b"") {
                    return Err(invalid("a data pattern matches the empty string"));
                }
                Detector::Custom {
                    regex,
                    max: *max_length as usize,
                }
            }
        })
    }

    /// Bytes at the end of a window that may be the start of a match; `wide` when it costs the
    /// client nothing to keep more.
    pub(super) fn tail(&self, w: &[u8], wide: bool) -> usize {
        match self {
            Detector::Card => run(w, MAX_CARD, |b| {
                b.is_ascii_digit() || matches!(b, b' ' | b'-')
            }),
            Detector::Keys => {
                let pem = open_pem(w, if wide { MAX_RESPONSE_HOLD } else { MAX_PEM });
                let key = run(w, MAX_KEY, |b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
                });
                pem.max(key)
            }
            Detector::Tokens => {
                let max = if wide { MAX_RESPONSE_HOLD } else { MAX_TOKEN };
                run(w, max, |b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                })
            }
            Detector::Custom { max, .. } if wide => WIDE_TAIL.max(*max).min(w.len()),
            Detector::Custom { max, .. } => (*max).min(w.len()),
        }
    }

    /// Matches in the window `text[from..]`; `text[..from]` is the end of what was in front of
    /// it. Linear in the length of the window for all but `Custom`, which asks `stop`.
    pub(super) fn find(
        &self,
        text: &[u8],
        from: usize,
        stop: StopFn<'_>,
        out: &mut Vec<Range<usize>>,
    ) -> Result<(), Stopped> {
        let (before, w) = text.split_at(from);
        match self {
            Detector::Card => cards(w, before, out),
            Detector::Keys => {
                pem(w, out);
                keys(w, before, out);
            }
            Detector::Tokens => tokens(w, before, out),
            Detector::Custom { regex, .. } => {
                regex.find_each(text, from, stop, &mut |m| {
                    let (start, end) = (m.start - from, m.end - from);
                    // The letter of an escape is not part of the text.
                    let start = start + inside_escape(w, start, before);
                    if start < end {
                        out.push(start..end);
                    }
                })?;
            }
        }
        Ok(())
    }
}

/// Bytes in front of a window that decide how its first bytes are read.
pub(super) const LOOK_BEHIND: usize = 8;

/// The bytes in front of `w[at]`, the nearest first.
fn behind<'a>(w: &'a [u8], at: usize, before: &'a [u8]) -> impl Iterator<Item = u8> + Clone + 'a {
    let all = w[..at].iter().rev().chain(before.iter().rev());
    all.take(LOOK_BEHIND).copied()
}

/// True when an odd number of backslashes is next.
fn escaping(bytes: impl Iterator<Item = u8>) -> bool {
    bytes.take_while(|b| *b == b'\\').count() % 2 == 1
}

/// Bytes from `at` to the end of the JSON escape that starts in front of it; 0 outside one.
fn inside_escape(w: &[u8], at: usize, before: &[u8]) -> usize {
    let back = behind(w, at, before);
    if escaping(back.clone()) {
        return match w.get(at) {
            Some(b'u') => 5,
            Some(b'n' | b'r' | b't' | b'b' | b'f' | b'"' | b'\\' | b'/') => 1,
            _ => 0,
        };
    }
    for digits in 0..4 {
        let mut b = back.clone();
        if !b.by_ref().take(digits).all(|c| c.is_ascii_hexdigit()) {
            break;
        }
        if b.next() == Some(b'u') && escaping(b) {
            return 4 - digits;
        }
    }
    0
}

/// True when a word may start at `at`: no letter, digit or `_` is in front of it, except as
/// the end of a JSON escape.
fn starts_word(w: &[u8], at: usize, before: &[u8]) -> bool {
    let mut back = behind(w, at, before);
    let Some(prev) = back.next().filter(|b| word(*b)) else {
        return true;
    };
    if matches!(prev, b'n' | b'r' | b't' | b'b' | b'f') && escaping(back) {
        return true;
    }
    let mut back = behind(w, at, before);
    back.by_ref().take(4).filter(u8::is_ascii_hexdigit).count() == 4
        && back.next() == Some(b'u')
        && escaping(back)
}

fn keys(w: &[u8], before: &[u8], out: &mut Vec<Range<usize>>) {
    let mut at = 0;
    while at < w.len() {
        let found = matches!(w[at], b'A' | b'g' | b'x' | b'r' | b's' | b'n')
            .then(|| KEYS.iter().find_map(|k| k.at(w, at)))
            .flatten()
            .filter(|_| starts_word(w, at, before));
        if let Some(end) = found {
            out.push(at..end);
            at = end;
        } else {
            at += 1;
        }
    }
}

impl Key {
    /// The end of a key that starts at `at`.
    fn at(&self, w: &[u8], at: usize) -> Option<usize> {
        let rest = w[at..].strip_prefix(self.prefix)?;
        let run = rest.iter().take(self.max).take_while(|b| (self.class)(**b));
        let n = run.count();
        let ends = !self.whole || rest.get(n).is_none_or(|b| !word(*b));
        (n >= self.min && ends).then_some(at + self.prefix.len() + n)
    }
}

/// `eyJ<8 or more>.eyJ<8 or more>.<16 or more>`, all base64url.
fn tokens(w: &[u8], before: &[u8], out: &mut Vec<Range<usize>>) {
    const HEAD: &[u8] = b"eyJ";
    const PART: usize = 3 + 8;
    let part = |from: usize| from + w[from..].iter().take_while(|b| url_safe(**b)).count();
    let mut at = 0;
    while at < w.len() {
        if !url_safe(w[at]) {
            at += 1;
            continue;
        }
        let first = part(at);
        let start = (at..first).find(|i| w[*i..].starts_with(HEAD) && starts_word(w, *i, before));
        let start = start.filter(|i| first - i >= PART && w.get(first) == Some(&b'.'));
        let Some(start) = start.filter(|_| w[first + 1..].starts_with(HEAD)) else {
            at = first + 1;
            continue;
        };
        let second = part(first + 1);
        if second - (first + 1) < PART || w.get(second) != Some(&b'.') {
            at = second + 1;
            continue;
        }
        let end = part(second + 1);
        if end - (second + 1) >= 16 {
            out.push(start..end);
            at = end;
        } else {
            // The second part may be the first one of another token.
            at = first + 1;
        }
    }
}

const PEM_END: &[u8] = b"-----END ";

/// The end of `<label>-----` when the label names a private key.
fn private_key_label(w: &[u8], from: usize) -> Option<usize> {
    let rest = &w[from..w.len().min(from + 64)];
    let n = rest
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || **b == b' ')
        .count();
    let label = &rest[..n];
    let label = label.strip_suffix(b" BLOCK").unwrap_or(label);
    (label.ends_with(b"PRIVATE KEY") && rest[n..].starts_with(b"-----")).then_some(from + n + 5)
}

/// Private key blocks, also with escaped line ends.
fn pem(w: &[u8], out: &mut Vec<Range<usize>>) {
    let text = |i: usize| match w[i] {
        b'\\' => matches!(w.get(i + 1), Some(b'n' | b'r' | b't' | b'/')),
        b => b.is_ascii_alphanumeric() || b"+/=:,. \r\n\t-".contains(&b),
    };
    let mut at = 0;
    while let Some(start) = find(&w[at..], PEM_BEGIN).map(|i| at + i) {
        let Some(body) = private_key_label(w, start + PEM_BEGIN.len()) else {
            at = start + PEM_BEGIN.len();
            continue;
        };
        let mut i = body;
        let mut end = None;
        while i < w.len() && text(i) {
            if w[i..].starts_with(PEM_END) {
                end = private_key_label(w, i + PEM_END.len());
                if end.is_some() {
                    break;
                }
            }
            i += 1;
        }
        if let Some(end) = end {
            out.push(start..end);
            at = end;
        } else {
            // Nothing up to `i` ends a key, so no block that starts there does.
            at = i.max(body);
        }
    }
}

/// Length of the run of `class` bytes at the end, at most `max`.
fn run(w: &[u8], max: usize, class: impl Fn(u8) -> bool) -> usize {
    w.iter().rev().take(max).take_while(|b| class(**b)).count()
}

/// Length of an unfinished private key block at the end.
fn open_pem(w: &[u8], max: usize) -> usize {
    let from = w.len().saturating_sub(max);
    let tail = &w[from..];
    if let Some(i) = rfind(tail, PEM_BEGIN) {
        let open = &tail[i..];
        let closed = find(open, b"-----END ").is_some_and(|e| {
            let rest = &open[e + 9..];
            find(rest, b"-----").is_some()
        });
        return if closed { 0 } else { open.len() };
    }
    (1..PEM_BEGIN.len().min(w.len() + 1))
        .rev()
        .find(|n| w.ends_with(&PEM_BEGIN[..*n]))
        .unwrap_or(0)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Card numbers: starts at a digit group, single separators, 13 to 19 digits.
fn cards(w: &[u8], before: &[u8], out: &mut Vec<Range<usize>>) {
    let mut i = 0;
    while i < w.len() {
        if !w[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let escape = inside_escape(w, i, before);
        if escape > 0 {
            i += escape;
            continue;
        }
        let prev = behind(w, i, before).next();
        if prev == Some(b'.') || !starts_word(w, i, before) {
            i += w[i..].iter().take_while(|b| b.is_ascii_digit()).count();
            continue;
        }
        if let Some(end) = card_at(w, i) {
            out.push(i..end);
            i = end;
        } else {
            i += w[i..].iter().take_while(|b| b.is_ascii_digit()).count();
        }
    }
}

fn card_at(w: &[u8], start: usize) -> Option<usize> {
    let mut digits = [0_u8; 19];
    let mut n = 0;
    let mut at = start;
    let mut best = None;
    while at < w.len() {
        let b = w[at];
        if b.is_ascii_digit() {
            if n == digits.len() {
                break;
            }
            digits[n] = b - b'0';
            n += 1;
            at += 1;
            let next = w.get(at).copied();
            let ends = next.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_');
            if n >= 13 && ends && issuer(&digits[..n]) && luhn(&digits[..n]) {
                best = Some(at);
            }
        } else if matches!(b, b' ' | b'-') && w.get(at + 1).is_some_and(u8::is_ascii_digit) {
            at += 1;
        } else {
            break;
        }
    }
    best
}

/// Issuer prefixes with the lengths they are issued in.
fn issuer(d: &[u8]) -> bool {
    let p = |n: usize| d[..n].iter().fold(0_u32, |a, x| a * 10 + u32::from(*x));
    let n = d.len();
    match d[0] {
        4 => matches!(n, 13 | 16 | 19),
        5 => n == 16 && (51..=55).contains(&p(2)),
        2 => n == 16 && (2221..=2720).contains(&p(4)),
        3 => {
            (n == 15 && matches!(p(2), 34 | 37))
                || ((16..=19).contains(&n) && (3528..=3589).contains(&p(4)))
                || ((14..=19).contains(&n)
                    && ((300..=305).contains(&p(3)) || matches!(p(2), 36 | 38 | 39)))
        }
        6 => {
            (16..=19).contains(&n)
                && (p(4) == 6011 || matches!(p(2), 62 | 65) || (644..=649).contains(&p(3)))
        }
        _ => false,
    }
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, x)| {
            let v = u32::from(*x) * if i % 2 == 1 { 2 } else { 1 };
            if v > 9 { v - 9 } else { v }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// `m` with its letters and digits overwritten, except the last `keep`. The length and the
/// escapes of a JSON string stay as they are; `digit` is what a digit becomes.
pub(super) fn mask(m: &[u8], keep: usize, digit: u8) -> Vec<u8> {
    let mut out = m.to_vec();
    let mut keep = keep;
    let mut hidden: Vec<usize> = Vec::with_capacity(m.len());
    let mut i = 0;
    while i < m.len() {
        if m[i] == b'\\' && i + 1 < m.len() {
            i += if m[i + 1] == b'u' { 6 } else { 2 };
            continue;
        }
        if m[i].is_ascii_alphanumeric() {
            hidden.push(i);
        }
        i += 1;
    }
    for at in hidden.into_iter().rev() {
        if keep > 0 {
            keep -= 1;
            continue;
        }
        out[at] = if m[at].is_ascii_digit() { digit } else { b'*' };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(d: &Detector, text: &str) -> Vec<String> {
        let mut r = Vec::new();
        d.find(text.as_bytes(), 0, &|| false, &mut r).unwrap();
        r.into_iter().map(|r| text[r].to_owned()).collect()
    }

    #[test]
    fn card_numbers_need_an_issuer_a_length_and_a_check_digit() {
        let d = Detector::Card;
        for (text, n) in [
            ("4111111111111111", 1),
            ("card 4111 1111 1111 1111.", 1),
            ("4111-1111-1111-1111", 1),
            ("378282246310005", 1),
            ("4111111111111112", 0),
            ("1234567812345670", 0),
            ("0.4111111111111111", 0),
            ("a4111111111111111", 0),
            ("41111111111111110000000", 0),
            ("12 4111 1111 1111 1111", 1),
            ("4111  1111 1111 1111", 0),
            (r"Card:\n4111 1111 1111 1111", 1),
            (r"\u00a04111111111111111", 1),
            (r"\\n4111111111111111", 0),
            ("n4111111111111111", 0),
        ] {
            assert_eq!(found(&d, text).len(), n, "{text}");
        }
    }

    #[test]
    fn keys_and_tokens() {
        let d = Detector::new(&DlpDetectIr::Secrets).expect("keys");
        let aws = concat!("AKIA", "ABCDEFGHIJKLMNOP");
        assert_eq!(found(&d, &format!("key={aws};")), vec![aws]);
        let pem = concat!(
            "-----BEGIN RSA PRIVATE",
            " KEY-----\\nMIIE+/a=\\n-----END RSA PRIVATE",
            " KEY-----"
        );
        assert_eq!(found(&d, &format!("{{\"k\":\"{pem}\"}}")), vec![pem]);
        assert_eq!(
            found(&d, "-----BEGIN CERTIFICATE-----"),
            Vec::<String>::new()
        );
        assert_eq!(d.tail(b"xx -----BEGIN PRIVATE KEY-----\nMII", false), 31);
        assert_eq!(d.tail(b"done. ---", false), 3);
        let t = Detector::new(&DlpDetectIr::SignedTokens).expect("tokens");
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLWJ5dGVz";
        assert_eq!(found(&t, &format!("Bearer {jwt}\"")), vec![jwt]);
        assert_eq!(found(&t, &format!("a\\t{jwt}")), vec![jwt]);
        assert_eq!(found(&t, &format!("x{jwt}")), Vec::<String>::new());
        assert_eq!(found(&t, &format!("eyJ.{jwt} {jwt}")), vec![jwt, jwt]);
        assert_eq!(found(&d, &format!("a\\n{aws}")), vec![aws]);
        assert_eq!(found(&d, &format!("x{aws} {aws}Z")), Vec::<String>::new());
    }

    #[test]
    fn escapes_in_front_of_a_custom_match_stay() {
        let d = Detector::new(&DlpDetectIr::Pattern {
            regex: "[a-z0-9]+@[a-z]+".into(),
            max_length: 40,
        })
        .expect("pattern");
        for text in [r"\nbob@example", r"\u00e9bob@example", r" bob@example"] {
            assert_eq!(found(&d, text), ["bob@example"], "{text}");
        }
        assert_eq!(found(&d, r"\\nbob@example"), ["nbob@example"]);
        let mut split = Vec::new();
        d.find(br"\u00e9bob@example", 3, &|| false, &mut split)
            .unwrap();
        assert_eq!(split, vec![3..14]);
    }

    #[test]
    fn repeated_starts_cost_linear_time() {
        let start = std::time::Instant::now();
        for (d, unit) in [
            (Detector::Tokens, "-eyJ"),
            (Detector::Tokens, "eyJabcdefgh.eyJabcdefgh.x "),
            (Detector::Keys, "-sk-ant-AIza."),
            (Detector::Keys, concat!("-----BEGIN PRIVATE", " KEY-----")),
            (Detector::Keys, "-----END "),
        ] {
            let text = unit.repeat((1 << 20) / unit.len());
            assert_eq!(found(&d, &text).len(), 0, "{unit}");
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn masks_keep_the_length_and_the_escapes() {
        assert_eq!(
            mask(b"4111 1111 1111 1111", 4, b'*'),
            b"**** **** **** 1111"
        );
        assert_eq!(mask(b"ab\\ncd\\u00e9e", 0, b'*'), b"**\\n**\\u00e9*");
        assert_eq!(mask(b"4111", 0, b'9'), b"9999");
    }

    #[test]
    fn bad_patterns_are_refused() {
        for (regex, max_length) in [("a*", 10), ("(", 10), ("(?=a)b", 10), ("a", 0), ("a", 5000)] {
            let ir = DlpDetectIr::Pattern {
                regex: regex.into(),
                max_length,
            };
            assert!(Detector::new(&ir).is_err(), "{regex}");
        }
    }
}
