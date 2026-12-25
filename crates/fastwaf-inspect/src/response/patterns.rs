//! Data detectors: where a payment card number, a key, a token or a custom pattern is in a
//! window, and how much of the end of a window could still become one.

use std::ops::Range;

use fastwaf_core::CompileError;
use fastwaf_ir::plugins::DlpDetectIr;
use regex::bytes::Regex;

use crate::response::invalid;

/// Longest custom match.
const MAX_CUSTOM: u32 = 4096;
/// Digits and separators of the longest card number.
const MAX_CARD: usize = 19 + 18;
/// Longest key held back while it may continue in the next part.
const MAX_KEY: usize = 512;
/// Longest token held back while it may continue in the next part.
const MAX_TOKEN: usize = 16 * 1024;
/// Longest private key block held back.
const MAX_PEM: usize = 16 * 1024;

const PEM_BEGIN: &[u8] = b"-----BEGIN ";

/// Access keys with a fixed prefix, and private key blocks (also with escaped line ends).
const KEYS: &str = concat!(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"|\bgh[pousr]_[A-Za-z0-9]{36,255}",
    r"|\bgithub_pat_[A-Za-z0-9_]{36,255}",
    r"|\bglpat-[A-Za-z0-9_-]{20,64}",
    r"|\bxox[abeoprs]-[A-Za-z0-9-]{10,250}",
    r"|\bAIza[0-9A-Za-z_-]{35}",
    r"|\b[rs]k_live_[0-9A-Za-z]{20,200}",
    r"|\bsk-(?:ant|proj|svcacct)-[A-Za-z0-9_-]{20,250}",
    r"|\bnpm_[A-Za-z0-9]{36}",
    r"|-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----",
    r"(?:[A-Za-z0-9+/=:,. \r\n\t-]|\\[nrt/]){0,16000}?-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----",
);

const TOKENS: &str =
    r"\beyJ[A-Za-z0-9_-]{8,8192}\.eyJ[A-Za-z0-9_-]{8,16384}\.[A-Za-z0-9_-]{16,2048}";

/// One compiled detector.
pub(super) enum Detector {
    Card,
    Keys(Regex),
    Tokens(Regex),
    Custom { regex: Regex, max: usize },
}

fn compile(pattern: &str, limit: usize) -> Result<Regex, CompileError> {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(limit)
        .dfa_size_limit(4 << 20)
        .build()
        .map_err(|_| invalid("a data pattern is not a valid linear regular expression"))
}

impl Detector {
    pub(super) fn new(ir: &DlpDetectIr) -> Result<Self, CompileError> {
        Ok(match ir {
            DlpDetectIr::CardNumber => Detector::Card,
            DlpDetectIr::Secrets => Detector::Keys(compile(KEYS, 32 << 20)?),
            DlpDetectIr::SignedTokens => Detector::Tokens(compile(TOKENS, 32 << 20)?),
            DlpDetectIr::Pattern { regex, max_length } => {
                if !(1..=MAX_CUSTOM).contains(max_length) || regex.len() > 4096 {
                    return Err(invalid("a data pattern allows maxLength 1-4096"));
                }
                let regex = compile(regex, 1 << 20)?;
                if regex.is_match(b"") {
                    return Err(invalid("a data pattern matches the empty string"));
                }
                Detector::Custom {
                    regex,
                    max: *max_length as usize,
                }
            }
        })
    }

    /// Bytes at the end of a window that may be the start of a match.
    pub(super) fn tail(&self, w: &[u8]) -> usize {
        match self {
            Detector::Card => run(w, MAX_CARD, |b| {
                b.is_ascii_digit() || matches!(b, b' ' | b'-')
            }),
            Detector::Keys(_) => {
                let pem = open_pem(w);
                let key = run(w, MAX_KEY, |b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
                });
                pem.max(key)
            }
            Detector::Tokens(_) => run(w, MAX_TOKEN, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
            }),
            Detector::Custom { max, .. } => (*max).min(w.len()),
        }
    }

    /// Every match, in order. `before` is the byte in front of the window.
    pub(super) fn find(&self, w: &[u8], before: Option<u8>, out: &mut Vec<Range<usize>>) {
        match self {
            Detector::Card => cards(w, before, out),
            Detector::Keys(r) | Detector::Tokens(r) | Detector::Custom { regex: r, .. } => {
                out.extend(r.find_iter(w).filter(|m| !m.is_empty()).map(|m| m.range()));
            }
        }
    }
}

/// Length of the run of `class` bytes at the end, at most `max`.
fn run(w: &[u8], max: usize, class: impl Fn(u8) -> bool) -> usize {
    w.iter().rev().take(max).take_while(|b| class(**b)).count()
}

/// Length of an unfinished private key block at the end.
fn open_pem(w: &[u8]) -> usize {
    let from = w.len().saturating_sub(MAX_PEM);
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
fn cards(w: &[u8], before: Option<u8>, out: &mut Vec<Range<usize>>) {
    let mut i = 0;
    while i < w.len() {
        if !w[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let prev = if i == 0 { before } else { Some(w[i - 1]) };
        if prev.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_')) {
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
        d.find(text.as_bytes(), None, &mut r);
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
        assert_eq!(d.tail(b"xx -----BEGIN PRIVATE KEY-----\nMII"), 31);
        assert_eq!(d.tail(b"done. ---"), 3);
        let t = Detector::new(&DlpDetectIr::SignedTokens).expect("tokens");
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLWJ5dGVz";
        assert_eq!(found(&t, &format!("Bearer {jwt}\"")), vec![jwt]);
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
