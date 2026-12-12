//! ECMA-262 `pattern` → linear `regex` syntax (FW-R51, §4.5).
//!
//! JSON Schema and OpenAPI patterns are ECMA-262 regular expressions, matched unanchored
//! (search semantics, as `regex::Regex::is_match`), with no flags. The translation assumes the
//! `u` (Unicode) flag, as JSON Schema 2020-12 recommends:
//!
//! - matching is by code point; `\u{10FFFF}` and surrogate pairs `\uD83D\uDE00` denote one code
//!   point; lone surrogates are rejected (a Rust `str` cannot hold them);
//! - identity escapes are allowed only for syntax characters and other ASCII punctuation
//!   (`\/`, `\-`); `\a`-style escapes of letters are rejected;
//! - `\p{…}`/`\P{…}` are passed to `regex` (which accepts the General_Category and Script
//!   forms; an unknown property fails the compile check).
//!
//! ECMA semantics are kept where `regex` differs:
//!
//! - `\d`, `\w`, `\b`, `\B` are ASCII (`[0-9]`, `[0-9A-Za-z_]`, `(?-u:\b)`), not Unicode;
//! - `\s` is ECMA WhiteSpace plus LineTerminator: Unicode `White_Space` without U+0085 and with
//!   U+FEFF;
//! - `.` excludes the four ECMA line terminators (`\n`, `\r`, U+2028, U+2029);
//! - `^`/`$` are input anchors (no `m` flag), which is also what `regex` does;
//! - `[` inside a class is a literal, and `&`, `~`, `-` are escaped so `regex` class set
//!   operations never trigger;
//! - `[]` matches nothing and `[^]` matches any code point.
//!
//! Rejected (`spec.patternRejected`): look-ahead and look-behind, numbered and named
//! back-references, inline modifiers, octal escapes, lone surrogates, malformed escapes, and
//! anything that does not compile within the `regex` size limits. For compatibility with
//! validators that run without the `u` flag, a `{` that does not start a quantifier and a
//! lone `}` or `]` are taken as literals.

use regex_syntax::hir::{Class, Hir, HirKind, Look};

use fastwaf_ir::{Schema, TypeSet};

/// Limits of one pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatternLimits {
    /// Source and translated length in bytes.
    pub max_bytes: usize,
    /// `regex` compiled program size limit.
    pub size_limit: usize,
    /// `regex` lazy DFA cache limit.
    pub dfa_size_limit: usize,
}

impl Default for PatternLimits {
    fn default() -> Self {
        PatternLimits {
            max_bytes: 4 * 1024,
            size_limit: 1024 * 1024,
            dfa_size_limit: 2 * 1024 * 1024,
        }
    }
}

/// Why a pattern was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    /// Longer than [`PatternLimits::max_bytes`] (source or translation).
    #[error("pattern longer than {0} bytes")]
    TooLong(usize),
    /// Look-ahead or look-behind.
    #[error("look-around needs backtracking")]
    LookAround,
    /// Numbered or named back-reference.
    #[error("back-references need backtracking")]
    BackReference,
    /// Not a valid ECMA-262 pattern under the `u` flag, or not expressible.
    #[error("unsupported syntax: {0}")]
    Syntax(&'static str),
    /// The translation does not compile within the size limits.
    #[error("does not compile: {0}")]
    Compile(String),
}

/// What the free-text rule (§4.5) needs to know about a translated pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PatternInfo {
    /// Every match starts at the start of the input (`^`).
    pub anchored_start: bool,
    /// Every match ends at the end of the input (`$`).
    pub anchored_end: bool,
    /// Every literal and character class is within `[A-Za-z0-9_.:+-]`.
    pub restricted_charset: bool,
}

impl PatternInfo {
    /// Anchored at both ends with the restricted character set: values matching it are not
    /// signature-scanned.
    pub fn is_strict(&self) -> bool {
        self.anchored_start && self.anchored_end && self.restricted_charset
    }
}

const DOT: &str = r"[^\n\r\x{2028}\x{2029}]";
const DIGIT: &str = "[0-9]";
const NOT_DIGIT: &str = "[^0-9]";
const WORD: &str = "[0-9A-Za-z_]";
const NOT_WORD: &str = "[^0-9A-Za-z_]";
const SPACE: &str = r"[\s\x{FEFF}--\x{85}]";
const NOT_SPACE: &str = r"[[^\s\x{FEFF}]\x{85}]";
const EMPTY_CLASS: &str = r"[^\x{0}-\x{10FFFF}]";
const ANY_CLASS: &str = r"[\x{0}-\x{10FFFF}]";

struct Parser {
    chars: Vec<char>,
    pos: usize,
    out: String,
}

enum ClassAtom {
    Char(char),
    Set(&'static str),
    Prop(String),
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn hex(&mut self, n: usize) -> Option<u32> {
        let mut v = 0_u32;
        for _ in 0..n {
            let d = self.peek()?.to_digit(16)?;
            self.pos += 1;
            v = v * 16 + d;
        }
        Some(v)
    }

    fn translate(&mut self) -> Result<(), PatternError> {
        let mut groups = 0_usize;
        while let Some(c) = self.next() {
            match c {
                '\\' => self.escape()?,
                '[' => self.class()?,
                '(' => {
                    groups += 1;
                    if self.eat('?') {
                        match self.next() {
                            Some(':') => self.out.push_str("(?:"),
                            Some('=') | Some('!') => return Err(PatternError::LookAround),
                            Some('<') => match self.peek() {
                                Some('=') | Some('!') => return Err(PatternError::LookAround),
                                _ => {
                                    let name = self.group_name()?;
                                    self.out.push_str("(?P<");
                                    self.out.push_str(&name);
                                    self.out.push('>');
                                }
                            },
                            _ => return Err(PatternError::Syntax("inline modifiers")),
                        }
                    } else {
                        self.out.push('(');
                    }
                }
                ')' => {
                    if groups == 0 {
                        return Err(PatternError::Syntax("unbalanced parenthesis"));
                    }
                    groups -= 1;
                    self.out.push(')');
                }
                '.' => self.out.push_str(DOT),
                '^' | '$' | '|' | '*' | '+' | '?' => self.out.push(c),
                '{' => {
                    if let Some(q) = self.quantifier() {
                        self.out.push_str(&q);
                    } else {
                        self.out.push_str(r"\{");
                    }
                }
                '}' => self.out.push_str(r"\}"),
                ']' => self.out.push_str(r"\]"),
                other => push_literal(&mut self.out, other),
            }
        }
        if groups != 0 {
            return Err(PatternError::Syntax("unbalanced parenthesis"));
        }
        Ok(())
    }

    fn group_name(&mut self) -> Result<String, PatternError> {
        let mut name = String::new();
        loop {
            match self.next() {
                Some('>') if !name.is_empty() => return Ok(name),
                Some(c) if c == '_' || c.is_ascii_alphabetic() => name.push(c),
                Some(c) if c.is_ascii_digit() && !name.is_empty() => name.push(c),
                _ => return Err(PatternError::Syntax("invalid group name")),
            }
        }
    }

    fn quantifier(&mut self) -> Option<String> {
        let start = self.pos;
        let mut q = String::from("{");
        let mut digits = 0;
        while let Some(c) = self.peek().filter(char::is_ascii_digit) {
            q.push(c);
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            self.pos = start;
            return None;
        }
        if self.eat(',') {
            q.push(',');
            while let Some(c) = self.peek().filter(char::is_ascii_digit) {
                q.push(c);
                self.pos += 1;
            }
        }
        if self.eat('}') {
            q.push('}');
            Some(q)
        } else {
            self.pos = start;
            None
        }
    }

    fn code_point_escape(&mut self) -> Result<char, PatternError> {
        if self.eat('{') {
            let mut v = 0_u32;
            let mut n = 0;
            while let Some(d) = self.peek().and_then(|c| c.to_digit(16)) {
                self.pos += 1;
                n += 1;
                v = v.saturating_mul(16).saturating_add(d);
            }
            if n == 0 || !self.eat('}') || v > 0x10FFFF {
                return Err(PatternError::Syntax("malformed \\u{...} escape"));
            }
            return char::from_u32(v).ok_or(PatternError::Syntax("lone surrogate"));
        }
        let hi = self
            .hex(4)
            .ok_or(PatternError::Syntax("malformed \\u escape"))?;
        if (0xD800..0xDC00).contains(&hi) {
            if self.peek() == Some('\\') && self.peek_at(1) == Some('u') {
                let save = self.pos;
                self.pos += 2;
                if let Some(lo) = self.hex(4)
                    && (0xDC00..0xE000).contains(&lo)
                {
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return char::from_u32(cp).ok_or(PatternError::Syntax("lone surrogate"));
                }
                self.pos = save;
            }
            return Err(PatternError::Syntax("lone surrogate"));
        }
        char::from_u32(hi).ok_or(PatternError::Syntax("lone surrogate"))
    }

    fn property(&mut self) -> Result<String, PatternError> {
        if !self.eat('{') {
            return Err(PatternError::Syntax("\\p needs braces"));
        }
        let mut body = String::new();
        loop {
            match self.next() {
                Some('}') if !body.is_empty() => return Ok(body),
                Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '=' => body.push(c),
                _ => return Err(PatternError::Syntax("malformed \\p{...}")),
            }
        }
    }

    fn char_escape(&mut self, c: char) -> Result<Option<char>, PatternError> {
        Ok(Some(match c {
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            'v' => '\u{b}',
            'f' => '\u{c}',
            '0' => {
                if self.peek().is_some_and(|d| d.is_ascii_digit()) {
                    return Err(PatternError::Syntax("octal escapes"));
                }
                '\0'
            }
            'c' => match self.next() {
                Some(l) if l.is_ascii_alphabetic() => char::from(l as u8 % 32),
                _ => return Err(PatternError::Syntax("malformed \\c escape")),
            },
            'x' => {
                let v = self
                    .hex(2)
                    .ok_or(PatternError::Syntax("malformed \\x escape"))?;
                char::from_u32(v).ok_or(PatternError::Syntax("malformed \\x escape"))?
            }
            'u' => self.code_point_escape()?,
            '1'..='9' => return Err(PatternError::BackReference),
            'k' => {
                if self.peek() == Some('<') {
                    return Err(PatternError::BackReference);
                }
                return Err(PatternError::Syntax("malformed \\k escape"));
            }
            c if c.is_ascii_punctuation() => c,
            c if c.is_ascii_alphanumeric() => return Ok(None),
            _ => {
                return Err(PatternError::Syntax(
                    "identity escape of a non-ASCII character",
                ));
            }
        }))
    }

    fn escape(&mut self) -> Result<(), PatternError> {
        let c = self
            .next()
            .ok_or(PatternError::Syntax("trailing backslash"))?;
        match c {
            'd' => self.out.push_str(DIGIT),
            'D' => self.out.push_str(NOT_DIGIT),
            'w' => self.out.push_str(WORD),
            'W' => self.out.push_str(NOT_WORD),
            's' => self.out.push_str(SPACE),
            'S' => self.out.push_str(NOT_SPACE),
            'b' => self.out.push_str(r"(?-u:\b)"),
            'B' => self.out.push_str(r"(?-u:\B)"),
            'p' | 'P' => {
                let body = self.property()?;
                self.out.push('\\');
                self.out.push(c);
                self.out.push('{');
                self.out.push_str(&body);
                self.out.push('}');
            }
            _ => match self.char_escape(c)? {
                Some(ch) => push_literal(&mut self.out, ch),
                None => return Err(PatternError::Syntax("unknown escape")),
            },
        }
        Ok(())
    }

    fn class_atom(&mut self) -> Result<ClassAtom, PatternError> {
        let c = self
            .next()
            .ok_or(PatternError::Syntax("unterminated character class"))?;
        if c != '\\' {
            return Ok(ClassAtom::Char(c));
        }
        let e = self
            .next()
            .ok_or(PatternError::Syntax("trailing backslash"))?;
        Ok(match e {
            'd' => ClassAtom::Set("0-9"),
            'D' => ClassAtom::Set(NOT_DIGIT),
            'w' => ClassAtom::Set("0-9A-Za-z_"),
            'W' => ClassAtom::Set(NOT_WORD),
            's' => ClassAtom::Set(SPACE),
            'S' => ClassAtom::Set(NOT_SPACE),
            'b' => ClassAtom::Char('\u{8}'),
            '-' => ClassAtom::Char('-'),
            'p' | 'P' => {
                let body = self.property()?;
                ClassAtom::Prop(format!("\\{e}{{{body}}}"))
            }
            _ => match self.char_escape(e)? {
                Some(ch) => ClassAtom::Char(ch),
                None => return Err(PatternError::Syntax("unknown escape in class")),
            },
        })
    }

    fn class(&mut self) -> Result<(), PatternError> {
        let negated = self.eat('^');
        if self.eat(']') {
            self.out
                .push_str(if negated { ANY_CLASS } else { EMPTY_CLASS });
            return Ok(());
        }
        let mut body = String::new();
        loop {
            match self.peek() {
                None => return Err(PatternError::Syntax("unterminated character class")),
                Some(']') => {
                    self.pos += 1;
                    break;
                }
                _ => {}
            }
            let atom = self.class_atom()?;
            let is_range = self.peek() == Some('-') && self.peek_at(1).is_some_and(|c| c != ']');
            if is_range {
                self.pos += 1;
                let end = self.class_atom()?;
                match (atom, end) {
                    (ClassAtom::Char(a), ClassAtom::Char(b)) => {
                        if a > b {
                            return Err(PatternError::Syntax("class range out of order"));
                        }
                        push_class_char(&mut body, a);
                        body.push('-');
                        push_class_char(&mut body, b);
                    }
                    _ => return Err(PatternError::Syntax("class escape as range bound")),
                }
            } else {
                match atom {
                    ClassAtom::Char(a) => push_class_char(&mut body, a),
                    ClassAtom::Set(s) => body.push_str(s),
                    ClassAtom::Prop(p) => body.push_str(&p),
                }
            }
        }
        self.out.push('[');
        if negated {
            self.out.push('^');
        }
        self.out.push_str(&body);
        self.out.push(']');
        Ok(())
    }
}

fn push_literal(out: &mut String, c: char) {
    if regex_syntax::is_meta_character(c) {
        out.push('\\');
        out.push(c);
    } else if c.is_control() {
        out.push_str(&format!("\\x{{{:X}}}", c as u32));
    } else {
        out.push(c);
    }
}

fn push_class_char(out: &mut String, c: char) {
    if c.is_ascii_punctuation() {
        out.push('\\');
        out.push(c);
    } else if c != ' ' && (c.is_control() || c.is_whitespace()) {
        out.push_str(&format!("\\x{{{:X}}}", c as u32));
    } else {
        out.push(c);
    }
}

/// Translates an ECMA-262 pattern into `regex` syntax with the same matches (see the module
/// documentation for the assumptions). Does not compile the result.
pub fn translate_pattern(source: &str, limits: &PatternLimits) -> Result<String, PatternError> {
    if source.len() > limits.max_bytes {
        return Err(PatternError::TooLong(limits.max_bytes));
    }
    let mut p = Parser {
        chars: source.chars().collect(),
        pos: 0,
        out: String::with_capacity(source.len() + 16),
    };
    p.translate()?;
    if p.out.len() > limits.max_bytes {
        return Err(PatternError::TooLong(limits.max_bytes));
    }
    Ok(p.out)
}

/// Compiles a translated pattern with the size limits (the same check the data plane runs).
pub fn compile_pattern(
    translated: &str,
    limits: &PatternLimits,
) -> Result<regex::Regex, PatternError> {
    regex::RegexBuilder::new(translated)
        .size_limit(limits.size_limit)
        .dfa_size_limit(limits.dfa_size_limit)
        .nest_limit(128)
        .build()
        .map_err(|e| {
            let msg = match e {
                regex::Error::CompiledTooBig(n) => format!("compiled size over {n} bytes"),
                other => other
                    .to_string()
                    .lines()
                    .rfind(|l| l.starts_with("error:"))
                    .unwrap_or("syntax error")
                    .to_owned(),
            };
            PatternError::Compile(msg)
        })
}

/// Analyzes a translated pattern for the free-text rule. A pattern that does not parse gives
/// the default (not strict).
pub fn analyze_pattern(translated: &str) -> PatternInfo {
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .nest_limit(128)
        .build()
        .parse(translated)
    else {
        return PatternInfo::default();
    };
    PatternInfo {
        anchored_start: anchored(&hir, true, 0),
        anchored_end: anchored(&hir, false, 0),
        restricted_charset: restricted(&hir),
    }
}

fn is_zero_width_other(h: &Hir) -> bool {
    match h.kind() {
        HirKind::Empty => true,
        HirKind::Look(l) => !matches!(l, Look::Start | Look::End),
        _ => false,
    }
}

fn anchored(h: &Hir, start: bool, depth: usize) -> bool {
    if depth > 256 {
        return false;
    }
    match h.kind() {
        HirKind::Look(Look::Start) => start,
        HirKind::Look(Look::End) => !start,
        HirKind::Capture(c) => anchored(&c.sub, start, depth + 1),
        HirKind::Alternation(alts) => alts.iter().all(|a| anchored(a, start, depth + 1)),
        HirKind::Concat(items) => {
            let mut iter: Box<dyn Iterator<Item = &Hir>> = if start {
                Box::new(items.iter())
            } else {
                Box::new(items.iter().rev())
            };
            iter.find(|x| !is_zero_width_other(x))
                .is_some_and(|x| anchored(x, start, depth + 1))
        }
        _ => false,
    }
}

const ALLOWED: [(u32, u32); 6] = [
    (0x2B, 0x2B),
    (0x2D, 0x2E),
    (0x30, 0x3A),
    (0x41, 0x5A),
    (0x5F, 0x5F),
    (0x61, 0x7A),
];

fn range_allowed(lo: u32, hi: u32) -> bool {
    ALLOWED.iter().any(|(a, b)| *a <= lo && hi <= *b)
}

fn restricted(h: &Hir) -> bool {
    let mut stack = vec![h];
    while let Some(h) = stack.pop() {
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(lit) => {
                let Ok(s) = std::str::from_utf8(&lit.0) else {
                    return false;
                };
                if !s.chars().all(|c| range_allowed(c as u32, c as u32)) {
                    return false;
                }
            }
            HirKind::Class(Class::Unicode(cls)) => {
                if !cls
                    .ranges()
                    .iter()
                    .all(|r| range_allowed(r.start() as u32, r.end() as u32))
                {
                    return false;
                }
            }
            HirKind::Class(Class::Bytes(cls)) => {
                if !cls
                    .ranges()
                    .iter()
                    .all(|r| range_allowed(u32::from(r.start()), u32::from(r.end())))
                {
                    return false;
                }
            }
            HirKind::Repetition(r) => stack.push(&r.sub),
            HirKind::Capture(c) => stack.push(&c.sub),
            HirKind::Concat(items) | HirKind::Alternation(items) => stack.extend(items.iter()),
        }
    }
    true
}

/// The local free-text derivation of §4.5 for one schema node: string values here are
/// signature-scanned unless the schema has `enum`/`const`, a constrained `format`, a strict
/// pattern (`strict_patterns[id]`, see [`PatternInfo::is_strict`]) or
/// `x-fastwaf-skip-signatures`, or does not admit strings at all. Combinators (`allOf` …) are
/// not looked through; the engine decides on the effective set.
pub fn derive_free_text(schema: &Schema, strict_patterns: &[bool]) -> bool {
    if schema.skip_signatures {
        return false;
    }
    if !(schema.types.is_any() || schema.types.contains(TypeSet::STRING)) {
        return false;
    }
    if schema.enum_values.is_some() || schema.const_value.is_some() {
        return false;
    }
    if let Some(s) = &schema.string {
        if s.format.is_some_and(|f| f.is_constrained()) {
            return false;
        }
        if s.pattern
            .is_some_and(|p| strict_patterns.get(p.0 as usize).copied().unwrap_or(false))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(src: &str) -> Result<String, PatternError> {
        translate_pattern(src, &PatternLimits::default())
    }

    fn m(src: &str, hay: &str) -> bool {
        let tr = t(src).unwrap();
        compile_pattern(&tr, &PatternLimits::default())
            .unwrap()
            .is_match(hay)
    }

    #[test]
    fn rejects_backtracking_constructs() {
        assert_eq!(t("^(?=a)b"), Err(PatternError::LookAround));
        assert_eq!(t("(?!x)"), Err(PatternError::LookAround));
        assert_eq!(t("(?<=a)b"), Err(PatternError::LookAround));
        assert_eq!(t("(?<!a)b"), Err(PatternError::LookAround));
        assert_eq!(t(r"(a)\1"), Err(PatternError::BackReference));
        assert_eq!(t(r"(?<n>a)\k<n>"), Err(PatternError::BackReference));
        assert!(matches!(t("(?i)a"), Err(PatternError::Syntax(_))));
        assert!(matches!(t(r"\012"), Err(PatternError::Syntax(_))));
        assert!(matches!(t(r"\uD800"), Err(PatternError::Syntax(_))));
        assert!(matches!(t(r"\q"), Err(PatternError::Syntax(_))));
        assert!(matches!(t("(a"), Err(PatternError::Syntax(_))));
        assert!(matches!(t("[a"), Err(PatternError::Syntax(_))));
        assert!(matches!(t("[z-a]"), Err(PatternError::Syntax(_))));
        assert_eq!(t(&"a".repeat(5000)), Err(PatternError::TooLong(4096)));
    }

    #[test]
    fn ascii_classes_follow_ecma() {
        assert!(m(r"^\d+$", "0123"));
        assert!(!m(r"^\d+$", "\u{663}"));
        assert!(m(r"^\w+$", "a_Z9"));
        assert!(!m(r"^\w+$", "\u{e9}"));
        assert!(m(r"^\s$", "\u{feff}"));
        assert!(!m(r"^\s$", "\u{85}"));
        assert!(m(r"^\s$", "\u{2028}"));
        assert!(m(r"^\S$", "\u{85}"));
        assert!(!m(r"^\S$", " "));
        assert!(m(r"^[\s]$", "\u{a0}"));
        assert!(!m(r"^[\S]$", "\t"));
        assert!(m(r"^[\D]$", "x"));
        assert!(!m(r"^[^\w]$", "a"));
        assert!(!m(r"^.$", "\n"));
        assert!(!m(r"^.$", "\u{2028}"));
        assert!(m(r"^.$", "\u{1F600}"));
        assert!(m(r"\bfoo\b", "a foo b"));
        assert!(
            m(r"\bfoo\b", "\u{e9}foo"),
            "ASCII \\b treats é as a non-word char"
        );
    }

    #[test]
    fn escapes_and_classes() {
        assert!(m(r"^\u{1F600}$", "\u{1F600}"));
        assert!(m(r"^\uD83D\uDE00$", "\u{1F600}"));
        assert!(m(r"^\x41\u0042\cJ$", "AB\n"));
        assert!(m(r"^a\/b\.c\-$", "a/b.c-"));
        assert!(m(r"^[a-c&~[]+$", "a&~[b"));
        assert!(!m(r"^[a&&b]$", "x"));
        assert!(m(r"^[-a]$", "-"));
        assert!(m(r"^[a-]$", "-"));
        assert!(m(r"^[\b]$", "\u{8}"));
        assert!(!m("[]", "a"));
        assert!(m("^[^]$", "\n"));
        assert!(m(r"^\p{Lu}+$", "AB"));
        assert!(m(r"^\p{Script=Greek}$", "\u{3b1}"));
        assert!(m("^a{2,3}$", "aaa"));
        assert!(m("^{x}$", "{x}"));
        assert!(m("^a}]$", "a}]"));
        assert!(m("^(?<year>[0-9]{4})$", "2026"));
        assert!(m("^a b$", "a b"));
        assert!(m("^#$", "#"));
    }

    #[test]
    fn analysis() {
        let info = |s: &str| analyze_pattern(&t(s).unwrap());
        assert!(info(r"^[a-z0-9-]+$").is_strict());
        assert!(info(r"^\d{4}-\d{2}-\d{2}$").is_strict());
        assert!(info(r"^(abc|de:f)$").is_strict());
        assert!(info(r"^v1\.[0-9]+$").is_strict());
        assert!(!info(r"[a-z]+$").is_strict());
        assert!(!info(r"^[a-z]+").is_strict());
        assert!(!info(r"^.*$").is_strict());
        assert!(!info(r"^\w+ \w+$").is_strict());
        assert!(!info(r"^[a-z/]+$").is_strict());
        assert!(!info(r"^a$|b").is_strict());
        assert!(info(r"^a$|^b$").is_strict());
        assert!(info(r"^\bab$").is_strict());
    }
}
