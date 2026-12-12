//! Required-literal extraction for the Aho-Corasick prefilter (contract §4.4).
//!
//! A rule's literal set `L` is a sound prefilter when every match of the rule's pattern
//! contains at least one literal of `L`. Literals extracted here come from `regex-syntax`'s
//! prefix (then suffix) extractor run on the exact HIR the regex engine compiles: when the
//! extracted sequence is finite and has no empty literal, every match starts (ends) with one
//! of them. Literals are then lowercased (ASCII) and truncated to [`MAX_LITERAL_BYTES`]; the
//! prefilter automaton matches ASCII case-insensitively, so both steps only widen the
//! condition and soundness is kept.

use regex_automata::util::syntax;
use regex_syntax::hir::literal::{ExtractKind, Extractor};

/// Prefilter literals are truncated to this many bytes (bounds the overlapping-match work per
/// position).
pub const MAX_LITERAL_BYTES: usize = 32;

/// Extracts a sound required-literal set from `pattern`, or `None` when the pattern has no
/// usable literal (the rule is then always evaluated).
pub(crate) fn extract(pattern: &str, config: &syntax::Config) -> Option<Vec<Vec<u8>>> {
    let hir = syntax::parse_with(pattern, config).ok()?;
    for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
        let mut ex = Extractor::new();
        ex.kind(kind);
        let seq = ex.extract(&hir);
        if let Some(lits) = seq.literals()
            && !lits.is_empty()
            && lits.iter().all(|l| !l.as_bytes().is_empty())
        {
            return Some(normalize(lits.iter().map(|l| l.as_bytes())));
        }
    }
    None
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
}
