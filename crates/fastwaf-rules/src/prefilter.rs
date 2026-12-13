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
//! When the result is still weak (single letters, as for the CRS command-injection patterns
//! that allow quotes and backslashes between the letters of a command), the literals of the
//! pattern restricted to text bytes are compared with it ([`restricted_literals`]): the rare
//! bytes the pattern can match become one-byte literals, and the restricted pattern's own
//! literals (whole command names) are added. The set with the lower estimated candidate rate
//! is kept.
//!
//! Explicit `prefilter` literals of a rule are verified with [`covers`] (the same structural
//! analysis): every alternative of the pattern must contain at least one of them. If they do
//! not, the compiler drops the explicit list with a warning and extracts literals itself.
//!
//! [`byte_clauses`] gives a second, independent necessary condition checked on candidates
//! before their regex runs: sets of bytes of which every match contains at least one.

use regex_automata::util::syntax;
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{
    Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind, Repetition,
};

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
    let base = extract_hir(&hir, 250);
    if base
        .as_ref()
        .is_some_and(|f| min_len(f) >= MIN_GOOD_LITERAL)
    {
        return base;
    }
    match (base, restricted_literals(&hir)) {
        (Some(a), Some(b)) => Some(if cost(&b) < cost(&a) { b } else { a }),
        (a, b) => a.or(b),
    }
}

fn extract_hir(hir: &Hir, limit_total: usize) -> Option<Vec<Vec<u8>>> {
    let mut found: Option<Vec<Vec<u8>>> = None;
    for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
        let mut ex = Extractor::new();
        ex.kind(kind).limit_total(limit_total);
        let seq = ex.extract(hir);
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
    let factors = required(hir).map(|f| normalize(f.iter().map(Vec::as_slice)));
    match (found, factors) {
        (Some(a), Some(b)) => Some(if score(&b) > score(&a) { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Literal set size limit of the extractor on the restricted pattern (the default, 250, keeps
/// only short prefixes of CRS command lists).
const RESTRICTED_LIMIT_TOTAL: usize = 2000;

/// Bytes of benign text: ASCII letters and digits, space, `.,-_:/@!?` and every byte above
/// `0x7F` (UTF-8 text). The *rare* bytes are all others.
fn is_text_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b" .,-_:/@!?".contains(&b) || b >= 0x80
}

/// Estimated share of benign values in which a prefilter set finds a candidate (lower is
/// better): one-byte literals of text bytes are almost always present, rare bytes and longer
/// literals seldom.
fn cost(set: &[Vec<u8>]) -> f64 {
    set.iter()
        .map(|l| match l.len() {
            0 => 1.0,
            1 if is_text_byte(l[0]) => 0.5,
            1 => 0.02,
            2 => 0.08,
            3 => 0.02,
            _ => 0.005,
        })
        .sum()
}

/// Required literals of the pattern restricted to text bytes (see [`is_text_byte`]), plus
/// every rare byte that can occur in a match, as one-byte literals.
///
/// Soundness: let `m` be a match. If `m` contains a rare byte `b`, `b` belongs to a literal
/// or class of the pattern, so `b` is in the set. Otherwise every byte of `m` is a text byte:
/// the accepting path of `m` uses only leaves that keep those bytes after the restriction
/// ([`restrict`]), so the lowercased `m` is a match of the restricted pattern and contains one
/// of its required literals; the prefilter compares ASCII case-insensitively, so it finds
/// that literal in the value.
///
/// CRS command-injection patterns allow evasion bytes (`"`, `'`, `\`, `$`...) between the
/// letters of each command, so their only required literals are single letters; restricted to
/// text bytes, the evasions vanish and whole command names become required.
fn restricted_literals(hir: &Hir) -> Option<Vec<Vec<u8>>> {
    let mut rare = [false; 256];
    leaf_bytes(hir, &mut rare);
    let mut lits: Vec<Vec<u8>> = (0..=255u8)
        .filter(|&b| rare[usize::from(b)] && !is_text_byte(b))
        .map(|b| vec![b])
        .collect();
    if let Some(r) = restrict(hir) {
        let mut best = extract_hir(&r, RESTRICTED_LIMIT_TOTAL);
        for set in concat_tail_literals(&r) {
            if best.as_ref().is_none_or(|b| cost(&set) < cost(b)) {
                best = Some(set);
            }
        }
        lits.extend(best?);
    }
    if lits.is_empty() {
        return None;
    }
    Some(minimize(normalize(lits.iter().map(Vec::as_slice))))
}

/// For a concatenation `c1 c2 ... cn` (inside captures), the prefix literals of each tail
/// `ci ... cn` (i > 1) when that set is finite and has no empty literal: every match of the
/// concatenation contains a match of the tail, which starts with one of them.
fn concat_tail_literals(h: &Hir) -> Vec<Vec<Vec<u8>>> {
    let mut h = h;
    while let HirKind::Capture(c) = h.kind() {
        h = &c.sub;
    }
    let HirKind::Concat(children) = h.kind() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 1..children.len() {
        let tail = Hir::concat(children[i..].to_vec());
        let mut ex = Extractor::new();
        ex.kind(ExtractKind::Prefix)
            .limit_total(RESTRICTED_LIMIT_TOTAL);
        let seq = ex.extract(&tail);
        if let Some(lits) = seq.literals()
            && !lits.is_empty()
            && lits.iter().all(|l| !l.as_bytes().is_empty())
        {
            out.push(normalize(lits.iter().map(|l| l.as_bytes())));
        }
    }
    out
}

/// Drops literals that contain another literal of the set (the shorter one already finds
/// every value the longer one finds).
fn minimize(set: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    set.iter()
        .filter(|l| {
            !set.iter()
                .any(|o| o.len() < l.len() && memchr::memmem::find(l, o).is_some())
        })
        .cloned()
        .collect()
}

/// Marks every byte a literal or class of `h` can match (for Unicode classes, the ASCII
/// members; non-ASCII members are text bytes).
fn leaf_bytes(h: &Hir, out: &mut [bool; 256]) {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => l.0.iter().for_each(|&b| out[usize::from(b)] = true),
        HirKind::Class(Class::Bytes(c)) => {
            for r in c.iter() {
                (r.start()..=r.end()).for_each(|b| out[usize::from(b)] = true);
            }
        }
        HirKind::Class(Class::Unicode(c)) => {
            for r in c.iter() {
                let (s, e) = (r.start() as u32, (r.end() as u32).min(0x7f));
                (s..=e).for_each(|b| out[b as usize] = true);
            }
        }
        HirKind::Repetition(r) => leaf_bytes(&r.sub, out),
        HirKind::Capture(c) => leaf_bytes(&c.sub, out),
        HirKind::Concat(cs) | HirKind::Alternation(cs) => {
            cs.iter().for_each(|c| leaf_bytes(c, out))
        }
    }
}

/// `h` with every rare byte removed from its literals and classes, and ASCII letters
/// lowercased: a literal with a rare byte or a class left empty cannot match, which removes
/// the alternation branch, concatenation or repetition (with a minimum of at least one)
/// around it. `None` when nothing is left. The result matches the ASCII-lowercased form of
/// every match of `h` made of text bytes, at the same position of the lowercased haystack
/// (look-arounds give the same answers there: lowercasing keeps word bytes word bytes and
/// line terminators line terminators).
fn restrict(h: &Hir) -> Option<Hir> {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(h.clone()),
        HirKind::Literal(l) => {
            l.0.iter()
                .all(|&b| is_text_byte(b))
                .then(|| Hir::literal(l.0.to_ascii_lowercase()))
        }
        HirKind::Class(Class::Bytes(c)) => {
            let ranges = c
                .iter()
                .flat_map(|r| r.start()..=r.end())
                .filter(|&b| is_text_byte(b));
            let mut out = ClassBytes::empty();
            for b in ranges {
                let b = b.to_ascii_lowercase();
                out.push(ClassBytesRange::new(b, b));
            }
            (!out.ranges().is_empty()).then(|| Hir::class(Class::Bytes(out)))
        }
        HirKind::Class(Class::Unicode(c)) => {
            let mut out = ClassUnicode::empty();
            for r in c.iter() {
                let (s, e) = (r.start() as u32, r.end() as u32);
                for cp in s..=e.min(0x7f) {
                    let b = (cp as u8).to_ascii_lowercase();
                    if is_text_byte(b) {
                        out.push(ClassUnicodeRange::new(b as char, b as char));
                    }
                }
                if e > 0x7f {
                    let lo = char::from_u32(s.max(0x80)).unwrap_or('\u{80}');
                    out.push(ClassUnicodeRange::new(lo, r.end()));
                }
            }
            (!out.ranges().is_empty()).then(|| Hir::class(Class::Unicode(out)))
        }
        HirKind::Repetition(r) => match restrict(&r.sub) {
            Some(sub) => Some(Hir::repetition(Repetition {
                min: r.min,
                max: r.max,
                greedy: r.greedy,
                sub: Box::new(sub),
            })),
            None => (r.min == 0).then(Hir::empty),
        },
        HirKind::Capture(c) => restrict(&c.sub),
        HirKind::Concat(cs) => Some(Hir::concat(
            cs.iter().map(restrict).collect::<Option<Vec<_>>>()?,
        )),
        HirKind::Alternation(cs) => {
            let kept: Vec<Hir> = cs.iter().filter_map(restrict).collect();
            (!kept.is_empty()).then(|| Hir::alternation(kept))
        }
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

/// A set of byte values (bit `b` of word `b / 64`).
pub(crate) type ByteClass = [u64; 4];

/// Largest number of byte clauses kept per rule.
pub const MAX_CLAUSES: usize = 6;

/// Clauses with more members than this are dropped: almost every value satisfies them.
const MAX_CLAUSE_BYTES: u32 = 160;

fn class_add(c: &mut ByteClass, b: u8) {
    c[usize::from(b >> 6)] |= 1 << (b & 63);
}

fn class_union(a: &ByteClass, b: &ByteClass) -> ByteClass {
    [a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]]
}

fn class_subset(a: &ByteClass, b: &ByteClass) -> bool {
    (0..4).all(|i| a[i] & !b[i] == 0)
}

fn class_len(c: &ByteClass) -> u32 {
    c.iter().map(|w| w.count_ones()).sum()
}

/// How often benign text is expected to contain a byte of the clause: ASCII letters, digits,
/// space and common punctuation weigh much more than other bytes.
fn clause_weight(c: &ByteClass) -> u32 {
    let mut w = 0;
    for b in 0..=255u8 {
        if c[usize::from(b >> 6)] >> (b & 63) & 1 != 0 {
            w += if b.is_ascii_alphanumeric() || b" .,-_:/@\xc3".contains(&b) {
                32
            } else if b >= 0x80 {
                2
            } else {
                1
            };
        }
    }
    w
}

/// Bytes a class can contribute to a match: the class itself for byte classes; for Unicode
/// classes the ASCII members and, if any member is above U+007F, every byte `0x80`–`0xFF`
/// (a superset of the bytes of its UTF-8 encodings).
fn class_bytes(c: &Class) -> ByteClass {
    let mut out = [0u64; 4];
    match c {
        Class::Unicode(u) => {
            for r in u.iter() {
                let (s, e) = (r.start() as u32, r.end() as u32);
                for cp in s..=e.min(0x7f) {
                    class_add(&mut out, cp as u8);
                }
                if e > 0x7f {
                    for b in 0x80..=0xffu8 {
                        class_add(&mut out, b);
                    }
                }
            }
        }
        Class::Bytes(bc) => {
            for r in bc.iter() {
                for b in r.start()..=r.end() {
                    class_add(&mut out, b);
                }
            }
        }
    }
    out
}

/// Keeps the clauses that are not implied by a smaller one (a superset of another clause is
/// implied by it), drops near-full clauses, and keeps the [`MAX_CLAUSES`] most selective.
fn reduce(mut cs: Vec<ByteClass>) -> Vec<ByteClass> {
    cs.retain(|c| class_len(c) <= MAX_CLAUSE_BYTES && class_len(c) > 0);
    cs.sort_by_key(|c| (clause_weight(c), class_len(c), *c));
    cs.dedup();
    let mut out: Vec<ByteClass> = Vec::new();
    for c in cs {
        if !out.iter().any(|o| class_subset(o, &c)) {
            out.push(c);
        }
    }
    out.truncate(MAX_CLAUSES);
    out
}

/// Byte clauses of a pattern: a list of byte sets such that every match of the pattern
/// contains at least one byte of each set (a conjunction of disjunctions over the bytes
/// present in the value). Empty when nothing is required, when the pattern can match the
/// empty string, or when it does not parse.
///
/// The analysis runs on the exact HIR the regex engine compiles: a literal requires each of
/// its bytes; a class requires one of its bytes ([`class_bytes`]); look-arounds and the empty
/// string require nothing; a repetition with a minimum of at least one requires what its body
/// requires; a concatenation requires what each of its parts requires; an alternation
/// requires, for any choice of one clause per branch, the union of the chosen clauses (the
/// branches' clauses are combined rank by rank, most selective first).
pub(crate) fn byte_clauses(pattern: &str, config: &syntax::Config) -> Vec<ByteClass> {
    match syntax::parse_with(pattern, config) {
        Ok(hir) => clauses(&hir),
        Err(_) => Vec::new(),
    }
}

/// Byte clauses required by every phrase of an ASCII case-insensitive phrase list.
pub(crate) fn phrase_clauses(phrases: &[&[u8]]) -> Vec<ByteClass> {
    let per: Vec<Vec<ByteClass>> = phrases
        .iter()
        .map(|p| {
            reduce(
                p.iter()
                    .map(|&b| {
                        let mut c = [0u64; 4];
                        class_add(&mut c, b);
                        if b.is_ascii_alphabetic() {
                            class_add(&mut c, b ^ 0x20);
                        }
                        c
                    })
                    .collect(),
            )
        })
        .collect();
    alternation(per)
}

fn alternation(per: Vec<Vec<ByteClass>>) -> Vec<ByteClass> {
    if per.is_empty() || per.iter().any(Vec::is_empty) {
        return Vec::new();
    }
    let ranks = per.iter().map(Vec::len).max().unwrap_or(0);
    let combined = (0..ranks)
        .map(|i| {
            per.iter().fold([0u64; 4], |acc, c| {
                class_union(&acc, &c[i.min(c.len() - 1)])
            })
        })
        .collect();
    reduce(combined)
}

fn clauses(h: &Hir) -> Vec<ByteClass> {
    if h.properties().minimum_len().is_none_or(|m| m == 0) {
        return Vec::new();
    }
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => Vec::new(),
        HirKind::Literal(l) => reduce(
            l.0.iter()
                .map(|&b| {
                    let mut c = [0u64; 4];
                    class_add(&mut c, b);
                    c
                })
                .collect(),
        ),
        HirKind::Class(c) => reduce(vec![class_bytes(c)]),
        HirKind::Capture(c) => clauses(&c.sub),
        HirKind::Repetition(r) => {
            if r.min >= 1 {
                clauses(&r.sub)
            } else {
                Vec::new()
            }
        }
        HirKind::Concat(children) => reduce(children.iter().flat_map(clauses).collect()),
        HirKind::Alternation(branches) => alternation(branches.iter().map(clauses).collect()),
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

    #[test]
    fn restricted_literals_find_command_names() {
        let p = r#"(?i)c["'\\]*a["'\\]*t(?:\s|;)"#;
        let lits = ex(p).expect("literals");
        assert!(lits.iter().any(|l| l.starts_with("cat")), "{lits:?}");
        assert!(
            lits.contains(&"\\".to_owned()) && lits.contains(&"'".to_owned()),
            "{lits:?}"
        );
        assert!(
            lits.iter()
                .all(|l| l.len() > 1 || !l.as_bytes()[0].is_ascii_alphanumeric())
        );
    }

    #[test]
    fn byte_clauses_of_simple_patterns() {
        let cs = byte_clauses("(?:;|\\|\\|)\\s*ls", &syntax::Config::new().utf8(false));
        let has = |c: &ByteClass, b: u8| c[usize::from(b >> 6)] >> (b & 63) & 1 != 0;
        assert!(
            cs.iter()
                .any(|c| has(c, b';') && has(c, b'|') && !has(c, b'a'))
        );
        assert!(byte_clauses("a*", &syntax::Config::new()).is_empty());
        assert!(byte_clauses("(unclosed", &syntax::Config::new()).is_empty());
    }
}

/// Soundness of the literal sets and byte clauses on generated patterns and values: whenever
/// the pattern matches a value, the value contains one of the rule's prefilter literals (ASCII
/// case-insensitively) and meets every byte clause.
#[cfg(test)]
mod soundness {
    use super::*;
    use proptest::prelude::*;
    use regex_automata::meta::Regex;

    const WORDS: [&str; 12] = [
        "cat", "ls", "id", "time", "env", "select", "union", "nohup", "sh", "a-b", "x_y", "7z",
    ];
    const BYTES: &[u8] = b" ,.;|&$`'\"\\(){}<>=/:@!?-_\t\n\x00\xc3\xa9aZ09";

    fn piece() -> impl Strategy<Value = String> {
        let word = prop::sample::select(WORDS.to_vec());
        prop_oneof![
            3 => word.clone().prop_map(str::to_owned),
            2 => word.clone().prop_map(|w| {
                w.chars().map(|c| format!("{c}[\"'\\\\]*")).collect::<String>()
            }),
            1 => (word.clone(), word.clone()).prop_map(|(a, b)| format!("(?:{a}|{b})")),
            1 => Just("[;|&`]".to_owned()),
            1 => Just("(?:\\|\\||&&)?".to_owned()),
            1 => Just("\\s+".to_owned()),
            1 => Just("[\\s,]".to_owned()),
            1 => Just(".*".to_owned()),
            1 => Just("[a-z]+".to_owned()),
            1 => Just("\\b".to_owned()),
            1 => Just("\\$\\{?".to_owned()),
            1 => Just("(?:^|=)".to_owned()),
            1 => Just("[^a-z]".to_owned()),
            1 => Just("\\d{1,3}".to_owned()),
        ]
    }

    fn pattern() -> impl Strategy<Value = String> {
        (
            any::<bool>(),
            any::<bool>(),
            prop::collection::vec(piece(), 1..6),
        )
            .prop_map(|(ci, bytes, ps)| {
                format!(
                    "{}{}{}",
                    if bytes { "(?s-u)" } else { "" },
                    if ci { "(?i)" } else { "" },
                    ps.concat()
                )
            })
    }

    fn value() -> impl Strategy<Value = Vec<u8>> {
        let chunk = prop_oneof![
            3 => prop::sample::select(WORDS.to_vec()).prop_map(|w| w.as_bytes().to_vec()),
            1 => prop::sample::select(WORDS.to_vec())
                .prop_map(|w| w.to_ascii_uppercase().into_bytes()),
            1 => prop::sample::select(WORDS.to_vec()).prop_map(|w| {
                w.bytes().flat_map(|b| [b, b'\'']).collect()
            }),
            3 => prop::sample::select(BYTES.to_vec()).prop_map(|b| vec![b]),
        ];
        prop::collection::vec(chunk, 0..10).prop_map(|c| c.concat())
    }

    fn contains_ci(v: &[u8], lit: &[u8]) -> bool {
        v.to_ascii_lowercase()
            .windows(lit.len().max(1))
            .any(|w| w == lit)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn matches_contain_literals_and_meet_clauses(p in pattern(), values in prop::collection::vec(value(), 1..12)) {
            let config = syntax::Config::new().utf8(false);
            let Ok(re) = Regex::builder().syntax(config).build(&p) else {
                return Ok(());
            };
            let literals = extract(&p, &config);
            let hir = syntax::parse_with(&p, &config).expect("parses");
            let restricted = restricted_literals(&hir);
            let clauses = byte_clauses(&p, &config);
            let min = hir.properties().minimum_len();
            for v in &values {
                if !re.is_match(v.as_slice()) {
                    continue;
                }
                for set in [&literals, &restricted].into_iter().flatten() {
                    prop_assert!(
                        set.iter().any(|l| contains_ci(v, l)),
                        "{p:?} matches {v:?}, literals {set:?}"
                    );
                }
                let mut present = [0u64; 4];
                v.iter().for_each(|&b| class_add(&mut present, b));
                for c in &clauses {
                    prop_assert!((0..4).any(|i| c[i] & present[i] != 0), "{p:?} {v:?}");
                }
                prop_assert!(min.is_some_and(|m| v.len() >= m), "{p:?} {v:?}");
            }
        }
    }
}
