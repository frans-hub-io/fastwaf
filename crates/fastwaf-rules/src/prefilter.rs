//! Required-literal extraction for the Aho-Corasick prefilter (contract §4.4).
//!
//! A rule's literal set `L` is a sound prefilter when every match of the rule's pattern
//! contains at least one literal of `L`. Literals extracted here come from `regex-syntax`'s
//! prefix (then suffix) extractor run on the exact HIR the regex engine compiles: when the
//! extracted sequence is finite and has no empty literal, every match starts (ends) with one
//! of them. Literals are then lowercased (ASCII) and truncated to [`MAX_LITERAL_BYTES`]; the
//! prefilter automaton matches ASCII case-insensitively, so both steps only widen the
//! condition and soundness is kept.
//!
//! When neither the prefix nor the suffix extractor gives a set whose shortest literal has at
//! least [`MIN_GOOD_LITERAL`] bytes, a required-factor analysis runs on the HIR: a literal run
//! (literal bytes and single-letter case classes such as `[Ss]`, look-arounds skipped as
//! zero-width) inside a concatenation must occur in every match, an alternation requires the
//! union of its branches' factors, a repetition with a minimum of at least one requires its
//! body's factors. This finds `select` in `(?i)\bunion\s+select\b`-style CRS patterns whose
//! prefixes are not finite.
//!
//! Explicit `prefilter` literals of a rule are verified with [`covers`] (the same structural
//! analysis): every alternative of the pattern must contain at least one of them. If they do
//! not, the compiler drops the explicit list with a warning and extracts literals itself.

use regex_automata::util::syntax;
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{Class, Hir, HirKind};

/// Prefilter literals are truncated to this many bytes (bounds the overlapping-match work per
/// position).
pub const MAX_LITERAL_BYTES: usize = 32;

/// Extracted sets whose shortest literal is shorter than this are compared with the
/// required-factor analysis, and the better set is kept.
pub const MIN_GOOD_LITERAL: usize = 3;

/// Largest factor set the required-factor analysis builds.
pub const MAX_FACTORS: usize = 64;

/// Extracts a sound required-literal set from `pattern`, or `None` when the pattern has no
/// usable literal (the rule is then always evaluated).
pub(crate) fn extract(pattern: &str, config: &syntax::Config) -> Option<Vec<Vec<u8>>> {
    let hir = syntax::parse_with(pattern, config).ok()?;
    let mut found: Option<Vec<Vec<u8>>> = None;
    for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
        let mut ex = Extractor::new();
        ex.kind(kind);
        let seq = ex.extract(&hir);
        if let Some(lits) = seq.literals()
            && !lits.is_empty()
            && lits.iter().all(|l| !l.as_bytes().is_empty())
        {
            found = Some(normalize(lits.iter().map(|l| l.as_bytes())));
            break;
        }
    }
    if found
        .as_ref()
        .is_some_and(|f| min_len(f) >= MIN_GOOD_LITERAL)
    {
        return found;
    }
    let factors = required(&hir).map(|f| normalize(f.iter().map(Vec::as_slice)));
    match (found, factors) {
        (Some(a), Some(b)) => Some(if score(&b) > score(&a) { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// True when every match of `pattern` contains at least one of `literals` (already
/// normalized: ASCII lowercase, compared case-insensitively). `false` when unsure or when the
/// pattern does not parse.
pub(crate) fn covers(pattern: &str, config: &syntax::Config, literals: &[Vec<u8>]) -> bool {
    if literals.is_empty() || literals.iter().any(Vec::is_empty) {
        return false;
    }
    match syntax::parse_with(pattern, config) {
        Ok(hir) => covers_hir(&hir, literals),
        Err(_) => false,
    }
}

fn min_len(set: &[Vec<u8>]) -> usize {
    set.iter().map(Vec::len).min().unwrap_or(0)
}

fn score(set: &[Vec<u8>]) -> (usize, isize) {
    (min_len(set).min(8), -(set.len() as isize))
}

enum Atom {
    Byte(u8),
    Zero,
    Other,
}

/// A class that matches exactly the ASCII case variants of one byte (or one byte).
fn folded_byte(c: &Class) -> Option<u8> {
    let mut members: Vec<u8> = Vec::new();
    match c {
        Class::Unicode(u) => {
            for r in u.iter() {
                let (s, e) = (r.start() as u32, r.end() as u32);
                if e > 0x7f || e - s > 1 || members.len() > 2 {
                    return None;
                }
                for cp in s..=e {
                    members.push(cp as u8);
                }
            }
        }
        Class::Bytes(b) => {
            for r in b.iter() {
                let (s, e) = (r.start(), r.end());
                if e - s > 1 || members.len() > 2 {
                    return None;
                }
                for x in s..=e {
                    members.push(x);
                }
            }
        }
    }
    let first = members.first()?.to_ascii_lowercase();
    members
        .iter()
        .all(|m| m.to_ascii_lowercase() == first && m.is_ascii())
        .then_some(first)
}

fn atom(h: &Hir) -> Atom {
    match h.kind() {
        HirKind::Class(c) => folded_byte(c).map_or(Atom::Other, Atom::Byte),
        HirKind::Look(_) | HirKind::Empty => Atom::Zero,
        _ => Atom::Other,
    }
}

/// Literal runs of a concatenation: maximal sequences of literals and single-letter classes,
/// zero-width items skipped. Each run occurs (case-insensitively) in every match.
fn runs(children: &[Hir]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for c in children {
        if let HirKind::Literal(l) = c.kind() {
            cur.extend(l.0.iter().map(u8::to_ascii_lowercase));
            continue;
        }
        match atom(c) {
            Atom::Byte(b) => cur.push(b),
            Atom::Zero => {}
            Atom::Other => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A set of lowercase literals at least one of which occurs in every match, or `None`.
fn required(h: &Hir) -> Option<Vec<Vec<u8>>> {
    match h.kind() {
        HirKind::Literal(l) if !l.0.is_empty() => {
            Some(vec![l.0.iter().map(u8::to_ascii_lowercase).collect()])
        }
        HirKind::Class(c) => folded_byte(c).map(|b| vec![vec![b]]),
        HirKind::Capture(c) => required(&c.sub),
        HirKind::Repetition(r) if r.min >= 1 => required(&r.sub),
        HirKind::Concat(children) => {
            let mut best: Option<Vec<Vec<u8>>> = None;
            let mut consider = |set: Vec<Vec<u8>>| {
                if best.as_ref().is_none_or(|b| score(&set) > score(b)) {
                    best = Some(set);
                }
            };
            for r in runs(children) {
                consider(vec![r]);
            }
            for c in children {
                if let Some(set) = required(c) {
                    consider(set);
                }
            }
            best
        }
        HirKind::Alternation(branches) => {
            let mut all: Vec<Vec<u8>> = Vec::new();
            for b in branches {
                all.extend(required(b)?);
                if all.len() > MAX_FACTORS * 4 {
                    return None;
                }
            }
            all.sort();
            all.dedup();
            let minimal: Vec<Vec<u8>> = all
                .iter()
                .filter(|l| {
                    !all.iter()
                        .any(|o| o.len() < l.len() && memchr::memmem::find(l, o).is_some())
                })
                .cloned()
                .collect();
            (minimal.len() <= MAX_FACTORS).then_some(minimal)
        }
        _ => None,
    }
}

fn contains_any(s: &[u8], literals: &[Vec<u8>]) -> bool {
    literals
        .iter()
        .any(|l| memchr::memmem::find(s, l).is_some())
}

fn covers_hir(h: &Hir, literals: &[Vec<u8>]) -> bool {
    match h.kind() {
        HirKind::Literal(l) => {
            let low: Vec<u8> = l.0.iter().map(u8::to_ascii_lowercase).collect();
            contains_any(&low, literals)
        }
        HirKind::Class(c) => folded_byte(c).is_some_and(|b| contains_any(&[b], literals)),
        HirKind::Capture(c) => covers_hir(&c.sub, literals),
        HirKind::Repetition(r) => r.min >= 1 && covers_hir(&r.sub, literals),
        HirKind::Concat(children) => {
            runs(children).iter().any(|r| contains_any(r, literals))
                || children.iter().any(|c| covers_hir(c, literals))
        }
        HirKind::Alternation(branches) => branches.iter().all(|b| covers_hir(b, literals)),
        HirKind::Look(_) | HirKind::Empty => false,
    }
}

/// Lowercases (ASCII), truncates, sorts and dedupes literals.
pub(crate) fn normalize<'a>(lits: impl Iterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = lits
        .map(|l| {
            l[..l.len().min(MAX_LITERAL_BYTES)]
                .iter()
                .map(u8::to_ascii_lowercase)
                .collect()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(p: &str) -> Option<Vec<String>> {
        extract(p, &syntax::Config::new().utf8(false)).map(|v| {
            v.into_iter()
                .map(|l| String::from_utf8_lossy(&l).into_owned())
                .collect()
        })
    }

    #[test]
    fn extracts_required_literals() {
        assert_eq!(ex("union\\s+select"), Some(vec!["union".into()]));
        assert_eq!(
            ex("(?:onerror|onload)\\s*="),
            Some(vec!["onerror".into(), "onload".into()])
        );
        assert_eq!(
            ex("(?i)<script"),
            Some(vec!["<script".into(), "<\u{17f}cript".into()])
        );
        assert_eq!(ex("\\d+px$"), Some(vec!["px".into()]));
        assert_eq!(ex("a*"), None);
        assert_eq!(ex("\\w+\\s\\w+"), None);
        assert_eq!(ex("(unclosed"), None);
        let long = ex(&"x".repeat(100)).unwrap();
        assert_eq!(long[0].len(), MAX_LITERAL_BYTES);
    }

    #[test]
    fn required_factors_find_inner_literals() {
        assert_eq!(
            ex("(?-u)(?i)[^a-z]+(?:union|intersect)[\\s(]+select[^a-z]"),
            Some(vec!["select".into()])
        );
        assert_eq!(
            ex("(?-u)(?i)[^a-z](?:sleep|benchmark)\\s*\\("),
            Some(vec!["benchmark".into(), "sleep".into()])
        );
        assert_eq!(ex("[a-z]+(?:x|\\d)"), None);
    }

    fn cov(p: &str, lits: &[&str]) -> bool {
        let lits = normalize(lits.iter().map(|l| l.as_bytes()));
        covers(p, &syntax::Config::new().utf8(false), &lits)
    }

    #[test]
    fn explicit_literals_are_verified() {
        assert!(cov("union\\s+select", &["union"]));
        assert!(cov("union\\s+select", &["SELECT"]));
        assert!(cov("(?i)union\\s+select", &["union"]));
        assert!(cov("(?-u)(?i)\\b(?:or|and)\\b\\s+1", &["or", "and"]));
        assert!(cov("(?:onerror|onload)\\s*=", &["on"]));
        assert!(!cov("(?:onerror|onload|src)\\s*=", &["on"]));
        assert!(!cov("union\\s+select", &["drop"]));
        assert!(!cov("a*b?", &["a"]));
        assert!(!cov("(unclosed", &["a"]));
        assert!(!cov("abc", &[]));
        assert!(cov("x(?:abc)+y", &["abc"]));
        assert!(!cov("x(?:abc)*y", &["abc"]));
    }
}
