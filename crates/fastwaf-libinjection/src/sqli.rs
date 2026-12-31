//! SQL injection tokenizer, folder and fingerprint check.
//!
//! A line-by-line port of upstream `src/libinjection_sqli.c`. Function names
//! follow upstream (`parse_word`, `libinjection_sqli_fold`, ...) so the two
//! can be diffed side by side. Behaviour that upstream inherits from C (NUL
//! bytes matched by `strchr`, signed `char` comparisons, 31-byte token values)
//! is reproduced on purpose: the upstream test corpus depends on it.
//!
//! Every parser consumes at least one byte, each byte is examined a bounded
//! number of times, and folding keeps at most eight tokens, so one call of
//! [`SqliState::is_sqli`] is linear in the input length.

use crate::sqli_data::{CHAR_PARSE_MAP, SQL_KEYWORDS};
use crate::stop::{Stop, StopFn};

/// Size of [`Token::val`], including the terminating NUL (`LIBINJECTION_SQLI_TOKEN_SIZE`).
pub const TOKEN_SIZE: usize = 32;

/// Maximum number of tokens in a fingerprint (`LIBINJECTION_SQLI_MAX_TOKENS`).
pub const MAX_TOKENS: usize = 5;

/// Token type of a keyword (`TYPE_KEYWORD`).
pub const TYPE_KEYWORD: u8 = b'k';
/// Token type of `UNION` and its variants (`TYPE_UNION`).
pub const TYPE_UNION: u8 = b'U';
/// Token type of `GROUP BY` and similar (`TYPE_GROUP`).
pub const TYPE_GROUP: u8 = b'B';
/// Token type of an expression keyword such as `SELECT` (`TYPE_EXPRESSION`).
pub const TYPE_EXPRESSION: u8 = b'E';
/// Token type of a SQL type name (`TYPE_SQLTYPE`).
pub const TYPE_SQLTYPE: u8 = b't';
/// Token type of a function name (`TYPE_FUNCTION`).
pub const TYPE_FUNCTION: u8 = b'f';
/// Token type of a bare word (`TYPE_BAREWORD`).
pub const TYPE_BAREWORD: u8 = b'n';
/// Token type of a number (`TYPE_NUMBER`).
pub const TYPE_NUMBER: u8 = b'1';
/// Token type of a variable such as `@foo` (`TYPE_VARIABLE`).
pub const TYPE_VARIABLE: u8 = b'v';
/// Token type of a string literal (`TYPE_STRING`).
pub const TYPE_STRING: u8 = b's';
/// Token type of an operator (`TYPE_OPERATOR`).
pub const TYPE_OPERATOR: u8 = b'o';
/// Token type of a logical operator such as `AND` (`TYPE_LOGIC_OPERATOR`).
pub const TYPE_LOGIC_OPERATOR: u8 = b'&';
/// Token type of a comment (`TYPE_COMMENT`).
pub const TYPE_COMMENT: u8 = b'c';
/// Token type of `COLLATE` (`TYPE_COLLATE`).
pub const TYPE_COLLATE: u8 = b'A';
/// Token type of `(` (`TYPE_LEFTPARENS`).
pub const TYPE_LEFTPARENS: u8 = b'(';
/// Token type of `)` (`TYPE_RIGHTPARENS`).
pub const TYPE_RIGHTPARENS: u8 = b')';
/// Token type of `{` (`TYPE_LEFTBRACE`).
pub const TYPE_LEFTBRACE: u8 = b'{';
/// Token type of `}` (`TYPE_RIGHTBRACE`).
pub const TYPE_RIGHTBRACE: u8 = b'}';
/// Token type of `.` (`TYPE_DOT`).
pub const TYPE_DOT: u8 = b'.';
/// Token type of `,` (`TYPE_COMMA`).
pub const TYPE_COMMA: u8 = b',';
/// Token type of `:` (`TYPE_COLON`).
pub const TYPE_COLON: u8 = b':';
/// Token type of `;` (`TYPE_SEMICOLON`).
pub const TYPE_SEMICOLON: u8 = b';';
/// Token type of a Transact-SQL statement start (`TYPE_TSQL`).
pub const TYPE_TSQL: u8 = b'T';
/// Token type of an unknown character (`TYPE_UNKNOWN`).
pub const TYPE_UNKNOWN: u8 = b'?';
/// Token type of unparsable input; a fingerprint containing it is reduced to `X` (`TYPE_EVIL`).
pub const TYPE_EVIL: u8 = b'X';
/// Keyword-table type of a known SQLi fingerprint (`TYPE_FINGERPRINT`).
pub const TYPE_FINGERPRINT: u8 = b'F';
/// Token type of a backslash (`TYPE_BACKSLASH`).
pub const TYPE_BACKSLASH: u8 = b'\\';

const CHAR_NULL: u8 = 0;
const CHAR_SINGLE: u8 = b'\'';
const CHAR_DOUBLE: u8 = b'"';
const CHAR_TICK: u8 = b'`';

/// Byte set for `strchr(set, ch)`-style membership tests. The C terminator
/// makes NUL a member of every set, so the table always contains 0.
pub(crate) struct CSet(pub(crate) [bool; 256]);

impl CSet {
    const fn new(members: &[u8]) -> CSet {
        let mut table = [false; 256];
        table[0] = true;
        let mut i = 0;
        while i < members.len() {
            table[members[i] as usize] = true;
            i += 1;
        }
        CSet(table)
    }

    fn contains(&self, ch: u8) -> bool {
        self.0[ch as usize]
    }
}

pub(crate) const WORD_DELIMS: CSet =
    CSet::new(b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0");
const VAR_DELIMS: CSet = CSet::new(b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"");
const WHITE: CSet = CSet::new(b" \t\n\x0b\x0c\r\xa0");
const HEX_DIGITS: CSet = CSet::new(b"0123456789ABCDEFabcdef");
const BIN_DIGITS: CSet = CSet::new(b"01");
const MONEY_CHARS: CSet = CSet::new(b"0123456789.,");
const MONEY_LETTERS: CSet = CSet::new(b"abcdefghjiklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");

/// Parser selected by the first byte of a token (`char_parse_map` targets in upstream).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CharClass {
    Word,
    White,
    Operator1,
    Operator2,
    Backslash,
    Dash,
    String,
    Hash,
    Number,
    Slash,
    Char,
    Var,
    Other,
    Money,
    Tick,
    UString,
    QString,
    NqString,
    XString,
    BString,
    EString,
    BWord,
}

/// Tokenizer flags (upstream `enum sqli_flags`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(u32);

impl Flags {
    /// No flags; [`SqliState::new`] turns this into `QUOTE_NONE | SQL_ANSI` (`FLAG_NONE`).
    pub const NONE: Flags = Flags(0);
    /// Input is not inside a quoted string (`FLAG_QUOTE_NONE`).
    pub const QUOTE_NONE: Flags = Flags(1);
    /// Input is assumed to start inside a `'` string (`FLAG_QUOTE_SINGLE`).
    pub const QUOTE_SINGLE: Flags = Flags(2);
    /// Input is assumed to start inside a `"` string (`FLAG_QUOTE_DOUBLE`).
    pub const QUOTE_DOUBLE: Flags = Flags(4);
    /// ANSI SQL comment rules: `--x` is a comment (`FLAG_SQL_ANSI`).
    pub const SQL_ANSI: Flags = Flags(8);
    /// MySQL comment rules: `#` starts a comment (`FLAG_SQL_MYSQL`).
    pub const SQL_MYSQL: Flags = Flags(16);

    /// Raw bit value, identical to upstream.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Flags from a raw upstream bit value.
    pub const fn from_bits(bits: u32) -> Flags {
        Flags(bits)
    }

    /// Both sets of flags (`self | other`), usable in constants.
    pub const fn union(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }

    /// True if any bit of `other` is set in `self` (C `flags & other`).
    pub const fn intersects(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }
}

impl core::ops::BitOr for Flags {
    type Output = Flags;
    fn bitor(self, rhs: Flags) -> Flags {
        self.union(rhs)
    }
}

/// One SQL token (upstream `struct libinjection_sqli_token`, `stoken_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    /// Byte offset of the token in the input.
    pub pos: usize,
    /// Length of the stored value; values longer than 31 bytes are truncated to 31.
    pub len: usize,
    /// Number of `@` in front of a variable (0, 1 or 2).
    pub count: i32,
    /// Token type, one of the `TYPE_*` constants; 0 means no token.
    pub token_type: u8,
    /// Opening quote of a string (`'`, `"`, `` ` ``, `q`, `u`, `$`), 0 if none.
    pub str_open: u8,
    /// Closing quote of a string, 0 if the string ran to the end of input.
    pub str_close: u8,
    /// Token value, NUL-terminated, at most 31 bytes.
    pub val: [u8; TOKEN_SIZE],
}

impl Default for Token {
    fn default() -> Token {
        Token {
            pos: 0,
            len: 0,
            count: 0,
            token_type: CHAR_NULL,
            str_open: CHAR_NULL,
            str_close: CHAR_NULL,
            val: [0; TOKEN_SIZE],
        }
    }
}

impl Token {
    /// The value as upstream prints it with `%s`: bytes up to the first NUL.
    pub fn val_cstr(&self) -> &[u8] {
        let end = self.val.iter().position(|&b| b == 0).unwrap_or(TOKEN_SIZE);
        &self.val[..end]
    }

    /// The first [`Token::len`] bytes of the value (may contain NUL bytes).
    pub fn val_bytes(&self) -> &[u8] {
        &self.val[..self.len.min(TOKEN_SIZE - 1)]
    }
}

/// `st_assign_char`
fn st_assign_char(st: &mut Token, stype: u8, pos: usize, value: u8) {
    st.token_type = stype;
    st.pos = pos;
    st.len = 1;
    st.val[0] = value;
    st.val[1] = CHAR_NULL;
}

/// `st_assign`: copies at most 31 bytes of `value`.
fn st_assign(st: &mut Token, stype: u8, pos: usize, len: usize, value: &[u8]) {
    let last = len.min(TOKEN_SIZE - 1).min(value.len());
    st.token_type = stype;
    st.pos = pos;
    st.len = last;
    st.val[..last].copy_from_slice(&value[..last]);
    st.val[last] = CHAR_NULL;
}

/// `st_is_arithmetic_op`
fn st_is_arithmetic_op(st: &Token) -> bool {
    let ch = st.val[0];
    st.token_type == TYPE_OPERATOR && st.len == 1 && matches!(ch, b'*' | b'/' | b'-' | b'+' | b'%')
}

/// `st_is_unary_op`
fn st_is_unary_op(st: &Token) -> bool {
    if st.token_type != TYPE_OPERATOR {
        return false;
    }
    match st.len {
        1 => matches!(st.val[0], b'+' | b'-' | b'!' | b'~'),
        2 => st.val[0] == b'!' && st.val[1] == b'!',
        3 => cstrcasecmp(b"NOT", &st.val, 3) == 0,
        _ => false,
    }
}

/// `strlenspn`: length of the prefix made of `accept` bytes (NUL included).
fn strlenspn(s: &[u8], accept: &CSet) -> usize {
    s.iter()
        .position(|&c| !accept.contains(c))
        .unwrap_or(s.len())
}

/// `strlencspn`: length of the prefix free of `reject` bytes (NUL included).
fn strlencspn(s: &[u8], reject: &CSet) -> usize {
    s.iter()
        .position(|&c| reject.contains(c))
        .unwrap_or(s.len())
}

/// `char_is_white`: space, `\t\n\v\f\r`, NUL (Oracle) and 0xA0 (Latin-1).
fn char_is_white(ch: u8) -> bool {
    WHITE.contains(ch)
}

/// `cstrcasecmp`: compares an upper-case keyword (implicitly NUL-terminated)
/// with `n` bytes of `b`, ASCII case-insensitive, using signed `char` order.
fn cstrcasecmp(a: &[u8], b: &[u8], n: usize) -> i32 {
    for i in 0..n {
        let ca = a.get(i).copied().unwrap_or(0) as i8 as i32;
        let mut cb = b.get(i).copied().unwrap_or(0);
        if cb.is_ascii_lowercase() {
            cb -= 0x20;
        }
        let cb = cb as i8 as i32;
        if ca != cb {
            return ca - cb;
        } else if ca == 0 {
            return -1;
        }
    }
    if a.get(n).copied().unwrap_or(0) == 0 {
        0
    } else {
        1
    }
}

/// `bsearch_keyword_type`: keyword table lookup of `key[..len]`, returns the type or 0.
///
/// Upstream binary-searches with `cstrcasecmp`, which returns 0 exactly when
/// the keyword has length `len` and equals `key[..len]` with `a`-`z`
/// upper-cased. Keywords are upper-case ASCII without NUL and distinct
/// (checked by a unit test), so an exact lookup of the upper-cased key finds
/// the same entry; this port looks it up in a hash table built once from the
/// keyword table ([`KeywordIndex`]). Keys longer than any keyword (31 bytes)
/// never match.
fn bsearch_keyword_type(key: &[u8], len: usize) -> u8 {
    let mut upper = [0u8; TOKEN_SIZE];
    if len >= TOKEN_SIZE || len > key.len() {
        return CHAR_NULL;
    }
    for (dst, &src) in upper.iter_mut().zip(&key[..len]) {
        *dst = src.to_ascii_uppercase();
    }
    KeywordIndex::get().lookup(&upper[..len])
}

/// Open-addressing hash table over [`SQL_KEYWORDS`]: slot values are keyword
/// indexes plus one (0 is an empty slot), probed linearly from the key's hash.
struct KeywordIndex {
    slots: Box<[u16]>,
    mask: usize,
}

impl KeywordIndex {
    fn get() -> &'static KeywordIndex {
        static INDEX: std::sync::OnceLock<KeywordIndex> = std::sync::OnceLock::new();
        INDEX.get_or_init(|| {
            let size = (SQL_KEYWORDS.len() * 2).next_power_of_two();
            let mut slots = vec![0u16; size].into_boxed_slice();
            let mask = size - 1;
            for (i, (word, _)) in SQL_KEYWORDS.iter().enumerate() {
                let mut at = hash_key(word) & mask;
                while slots[at] != 0 {
                    at = (at + 1) & mask;
                }
                slots[at] = (i + 1) as u16;
            }
            KeywordIndex { slots, mask }
        })
    }

    /// The type of the keyword equal to `upper`, or 0.
    fn lookup(&self, upper: &[u8]) -> u8 {
        let mut at = hash_key(upper) & self.mask;
        loop {
            match self.slots[at] {
                0 => return CHAR_NULL,
                i => {
                    let (word, kind) = SQL_KEYWORDS[usize::from(i) - 1];
                    if word == upper {
                        return kind;
                    }
                }
            }
            at = (at + 1) & self.mask;
        }
    }
}

/// FNV-1a.
fn hash_key(key: &[u8]) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h ^ (h >> 32)) as usize
}

/// Byte-wise lexicographic order (the binary search reference in the tests).
#[cfg(test)]
fn cmp_bytes(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return x.cmp(y);
        }
    }
    a.len().cmp(&b.len())
}

/// Looks up a word (keyword, function, operator, ...) in the upstream keyword
/// table, ASCII case-insensitive; returns its token type or `None`
/// (`libinjection_sqli_lookup_word` with `LOOKUP_WORD`).
pub fn lookup_word(word: &[u8]) -> Option<u8> {
    match bsearch_keyword_type(word, word.len()) {
        CHAR_NULL => None,
        t => Some(t),
    }
}

/// True if `fingerprint` (token types, at most 5) is in the upstream
/// fingerprint list, before the false-positive filter of
/// [`SqliState::check_fingerprint`] (`libinjection_sqli_blacklist`).
pub fn is_known_fingerprint(fingerprint: &[u8]) -> bool {
    let len = fingerprint.len();
    if !(1..=MAX_TOKENS + 1).contains(&len) {
        return false;
    }
    let mut fp2 = [0u8; 8];
    fp2[0] = b'0';
    for (i, &c) in fingerprint.iter().enumerate() {
        fp2[i + 1] = c.to_ascii_uppercase();
    }
    bsearch_keyword_type(&fp2, len + 1) == TYPE_FINGERPRINT
}

/// `flag2delim`
fn flag2delim(flags: Flags) -> u8 {
    if flags.intersects(Flags::QUOTE_SINGLE) {
        CHAR_SINGLE
    } else if flags.intersects(Flags::QUOTE_DOUBLE) {
        CHAR_DOUBLE
    } else {
        CHAR_NULL
    }
}

/// `memchr` over `s[from..to]`, returning an absolute index.
fn memchr(s: &[u8], from: usize, to: usize, c: u8) -> Option<usize> {
    s.get(from..to)?
        .iter()
        .position(|&b| b == c)
        .map(|i| i + from)
}

/// `memchr2`: first index `i` in `[start, start + len - 1)` with `s[i] == c0 && s[i + 1] == c1`.
fn memchr2(s: &[u8], start: usize, len: usize, c0: u8, c1: u8) -> Option<usize> {
    if len < 2 {
        return None;
    }
    s.get(start..start + len)?
        .windows(2)
        .position(|w| w[0] == c0 && w[1] == c1)
        .map(|i| i + start)
}

/// `my_memmem`: first occurrence of `needle` in `s[start..start + hlen]`.
fn my_memmem(s: &[u8], start: usize, hlen: usize, needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || hlen < nlen {
        return None;
    }
    let hay = s.get(start..start + hlen)?;
    (0..=hlen - nlen)
        .find(|&i| hay[i] == needle[0] && &hay[i..i + nlen] == needle)
        .map(|i| i + start)
}

/// `is_backslash_escaped`: odd number of backslashes ending at `end`, not before `start`.
fn is_backslash_escaped(s: &[u8], end: isize, start: usize) -> bool {
    let mut ptr = end;
    while ptr >= start as isize && s.get(ptr as usize) == Some(&b'\\') {
        ptr -= 1;
    }
    (end - ptr) & 1 == 1
}

/// `is_double_delim_escaped`
fn is_double_delim_escaped(s: &[u8], cur: usize, end: usize) -> bool {
    cur + 1 < end && s.get(cur + 1) == s.get(cur)
}

/// `parse_string_core`: string body starting at `pos + offset` up to an
/// unescaped `delim`; `offset == 0` simulates an already open quote.
fn parse_string_core(
    s: &[u8],
    len: usize,
    pos: usize,
    st: &mut Token,
    delim: u8,
    offset: usize,
) -> usize {
    let start = pos + offset;
    let mut qpos = memchr(s, start, len, delim);
    st.str_open = if offset > 0 { delim } else { CHAR_NULL };
    loop {
        match qpos {
            None => {
                st_assign(
                    st,
                    TYPE_STRING,
                    start,
                    len.saturating_sub(start),
                    s.get(start..).unwrap_or(&[]),
                );
                st.str_close = CHAR_NULL;
                return len;
            }
            Some(q) => {
                if is_backslash_escaped(s, q as isize - 1, start) {
                    qpos = memchr(s, q + 1, len, delim);
                } else if is_double_delim_escaped(s, q, len) {
                    qpos = memchr(s, q + 2, len, delim);
                } else {
                    st_assign(st, TYPE_STRING, start, q - start, &s[start..]);
                    st.str_close = delim;
                    return q + 1;
                }
            }
        }
    }
}

/// Tokenizer and fingerprint state (upstream `struct libinjection_sqli_state`, `sfilter`).
///
/// Only the built-in keyword lookup is supported; upstream's
/// `libinjection_sqli_callback` hook is not ported.
#[derive(Clone, Debug)]
pub struct SqliState<'a> {
    s: &'a [u8],
    flags: Flags,
    pos: usize,
    tokenvec: [Token; 8],
    current: usize,
    fingerprint: [u8; 8],
    stats_comment_ddw: u32,
    stats_comment_ddx: u32,
    stats_comment_c: u32,
    stats_comment_hash: u32,
    stats_folds: u32,
    stats_tokens: u32,
    stop: Stop<'a>,
}

impl<'a> SqliState<'a> {
    /// New state over `input` (`libinjection_sqli_init`). [`Flags::NONE`]
    /// means `QUOTE_NONE | SQL_ANSI`.
    pub fn new(input: &'a [u8], flags: Flags) -> SqliState<'a> {
        let flags = if flags.bits() == 0 {
            Flags::QUOTE_NONE | Flags::SQL_ANSI
        } else {
            flags
        };
        SqliState {
            s: input,
            flags,
            pos: 0,
            tokenvec: [Token::default(); 8],
            current: 0,
            fingerprint: [0; 8],
            stats_comment_ddw: 0,
            stats_comment_ddx: 0,
            stats_comment_c: 0,
            stats_comment_hash: 0,
            stats_folds: 0,
            stats_tokens: 0,
            stop: Stop::NEVER,
        }
    }

    /// Asks `stop` during the scan ([`crate::STOP_CHECK_BYTES`]); once it returns true the
    /// input ends there and [`SqliState::is_sqli`] is false.
    pub(crate) fn with_stop(mut self, stop: StopFn<'a>) -> SqliState<'a> {
        self.stop = Stop::new(stop);
        self
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop.stopped()
    }

    /// `libinjection_sqli_reset`
    fn reset(&mut self, flags: Flags) {
        let stop = self.stop.again();
        *self = SqliState::new(self.s, flags);
        self.stop = stop;
    }

    /// The input being analysed.
    pub fn input(&self) -> &'a [u8] {
        self.s
    }

    /// Current flags.
    pub fn flags(&self) -> Flags {
        self.flags
    }

    /// Number of tokens produced so far (`stats_tokens`).
    pub fn stats_tokens(&self) -> u32 {
        self.stats_tokens
    }

    /// Number of folds performed (`stats_folds`).
    pub fn stats_folds(&self) -> u32 {
        self.stats_folds
    }

    /// Number of `--x` comments seen in ANSI mode (`stats_comment_ddx`).
    pub fn stats_comment_ddx(&self) -> u32 {
        self.stats_comment_ddx
    }

    /// Number of `#` seen, counted twice in MySQL mode (`stats_comment_hash`).
    pub fn stats_comment_hash(&self) -> u32 {
        self.stats_comment_hash
    }

    /// Always 0; kept for parity with upstream, which never increments it (`stats_comment_ddw`).
    pub fn stats_comment_ddw(&self) -> u32 {
        self.stats_comment_ddw
    }

    /// Always 0; kept for parity with upstream, which never increments it (`stats_comment_c`).
    pub fn stats_comment_c(&self) -> u32 {
        self.stats_comment_c
    }

    /// The token most recently written by [`SqliState::tokenize`].
    pub fn current(&self) -> &Token {
        &self.tokenvec[self.current]
    }

    /// Token `i` of the folded token vector, `i <= 5` (`libinjection_sqli_get_token`).
    pub fn token(&self, i: usize) -> Option<&Token> {
        if i > MAX_TOKENS {
            None
        } else {
            self.tokenvec.get(i)
        }
    }

    /// The fingerprint computed by the last [`SqliState::fingerprint`] call.
    pub fn fingerprint_bytes(&self) -> &[u8] {
        &self.fingerprint[..self.fingerprint_len()]
    }

    fn fingerprint_len(&self) -> usize {
        self.fingerprint.iter().position(|&b| b == 0).unwrap_or(8)
    }

    fn at(&self, i: usize) -> u8 {
        self.s.get(i).copied().unwrap_or(0)
    }

    fn cur(&mut self) -> &mut Token {
        &mut self.tokenvec[self.current]
    }

    /// `parse_white`
    fn parse_white(&mut self) -> usize {
        self.pos + 1
    }

    /// `parse_operator1`
    fn parse_operator1(&mut self) -> usize {
        let pos = self.pos;
        let ch = self.at(pos);
        st_assign_char(self.cur(), TYPE_OPERATOR, pos, ch);
        pos + 1
    }

    /// `parse_other`
    fn parse_other(&mut self) -> usize {
        let pos = self.pos;
        let ch = self.at(pos);
        st_assign_char(self.cur(), TYPE_UNKNOWN, pos, ch);
        pos + 1
    }

    /// `parse_char`
    fn parse_char(&mut self) -> usize {
        let pos = self.pos;
        let ch = self.at(pos);
        st_assign_char(self.cur(), ch, pos, ch);
        pos + 1
    }

    /// `parse_eol_comment`
    fn parse_eol_comment(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        let rest = s.get(pos..).unwrap_or(&[]);
        match memchr(s, pos, slen, b'\n') {
            None => {
                st_assign(self.cur(), TYPE_COMMENT, pos, slen - pos, rest);
                slen
            }
            Some(end) => {
                st_assign(self.cur(), TYPE_COMMENT, pos, end - pos, rest);
                end + 1
            }
        }
    }

    /// `parse_hash`: an operator in ANSI mode, an end-of-line comment in MySQL mode.
    fn parse_hash(&mut self) -> usize {
        self.stats_comment_hash += 1;
        if self.flags.intersects(Flags::SQL_MYSQL) {
            self.stats_comment_hash += 1;
            self.parse_eol_comment()
        } else {
            let pos = self.pos;
            st_assign_char(self.cur(), TYPE_OPERATOR, pos, b'#');
            pos + 1
        }
    }

    /// `parse_dash`
    #[allow(
        clippy::if_same_then_else,
        reason = "keeps the branch structure of upstream for side-by-side review"
    )]
    fn parse_dash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 < slen && self.at(pos + 1) == b'-' && char_is_white(self.at(pos + 2)) {
            self.parse_eol_comment()
        } else if pos + 2 == slen && self.at(pos + 1) == b'-' {
            self.parse_eol_comment()
        } else if pos + 1 < slen
            && self.at(pos + 1) == b'-'
            && self.flags.intersects(Flags::SQL_ANSI)
        {
            self.stats_comment_ddx += 1;
            self.parse_eol_comment()
        } else {
            st_assign_char(self.cur(), TYPE_OPERATOR, pos, b'-');
            pos + 1
        }
    }

    /// `parse_slash`: `/` operator or `/* */` comment; nested or MySQL `/*!` comments are evil.
    fn parse_slash(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        let pos1 = pos + 1;
        if pos1 == slen || self.at(pos1) != b'*' {
            return self.parse_operator1();
        }
        let ptr = memchr2(s, pos + 2, slen - (pos + 2), b'*', b'/');
        let clen = match ptr {
            None => slen - pos,
            Some(p) => p + 2 - pos,
        };
        let nested = ptr.is_some_and(|p| memchr2(s, pos + 2, p - (pos + 1), b'/', b'*').is_some());
        let ctype = if nested || is_mysql_comment(s, slen, pos) {
            TYPE_EVIL
        } else {
            TYPE_COMMENT
        };
        st_assign(self.cur(), ctype, pos, clen, &s[pos..]);
        pos + clen
    }

    /// `parse_backslash`: `\N` is MySQL's NULL.
    fn parse_backslash(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 1 < s.len() && s[pos + 1] == b'N' {
            st_assign(self.cur(), TYPE_NUMBER, pos, 2, &s[pos..]);
            pos + 2
        } else {
            let ch = self.at(pos);
            st_assign_char(self.cur(), TYPE_BACKSLASH, pos, ch);
            pos + 1
        }
    }

    /// `parse_operator2`
    fn parse_operator2(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        if pos + 1 >= slen {
            return self.parse_operator1();
        }
        if pos + 2 < slen && s[pos] == b'<' && s[pos + 1] == b'=' && s[pos + 2] == b'>' {
            st_assign(self.cur(), TYPE_OPERATOR, pos, 3, &s[pos..]);
            return pos + 3;
        }
        let ch = bsearch_keyword_type(&s[pos..], 2);
        if ch != CHAR_NULL {
            st_assign(self.cur(), ch, pos, 2, &s[pos..]);
            return pos + 2;
        }
        if s[pos] == b':' {
            st_assign(self.cur(), TYPE_COLON, pos, 1, &s[pos..]);
            pos + 1
        } else {
            self.parse_operator1()
        }
    }

    /// `parse_string`: called when the first byte is `'` or `"`.
    fn parse_string(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        let delim = self.at(pos);
        let cur = self.current;
        parse_string_core(s, s.len(), pos, &mut self.tokenvec[cur], delim, 1)
    }

    /// `parse_estring`: `N'...'` / `E'...'`.
    fn parse_estring(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 2 >= s.len() || s[pos + 1] != CHAR_SINGLE {
            return self.parse_word();
        }
        let cur = self.current;
        parse_string_core(s, s.len(), pos, &mut self.tokenvec[cur], CHAR_SINGLE, 2)
    }

    /// `parse_ustring`: `U&'...'`.
    fn parse_ustring(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 2 < s.len() && s[pos + 1] == b'&' && s[pos + 2] == b'\'' {
            self.pos += 2;
            let next = self.parse_string();
            let cur = self.cur();
            cur.str_open = b'u';
            if cur.str_close == b'\'' {
                cur.str_close = b'u';
            }
            next
        } else {
            self.parse_word()
        }
    }

    /// `parse_qstring_core`: Oracle `q'X...X'` strings.
    fn parse_qstring_core(&mut self, offset: usize) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos + offset;
        if pos >= slen
            || (s[pos] != b'q' && s[pos] != b'Q')
            || pos + 2 >= slen
            || s[pos + 1] != b'\''
        {
            return self.parse_word();
        }
        let mut ch = s[pos + 2];
        if (ch as i8) < 33 {
            return self.parse_word();
        }
        ch = match ch {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            other => other,
        };
        let body = &s[pos + 3..];
        match memchr2(s, pos + 3, slen - pos - 3, ch, b'\'') {
            None => {
                let cur = self.cur();
                st_assign(cur, TYPE_STRING, pos + 3, slen - pos - 3, body);
                cur.str_open = b'q';
                cur.str_close = CHAR_NULL;
                slen
            }
            Some(end) => {
                let cur = self.cur();
                st_assign(cur, TYPE_STRING, pos + 3, end - pos - 3, body);
                cur.str_open = b'q';
                cur.str_close = b'q';
                end + 2
            }
        }
    }

    /// `parse_qstring`
    fn parse_qstring(&mut self) -> usize {
        self.parse_qstring_core(0)
    }

    /// `parse_nqstring`: MySQL `N'...'` or Oracle `nq'...'`.
    fn parse_nqstring(&mut self) -> usize {
        let pos = self.pos;
        if pos + 2 < self.s.len() && self.at(pos + 1) == CHAR_SINGLE {
            return self.parse_estring();
        }
        self.parse_qstring_core(1)
    }

    /// `parse_bstring` and `parse_xstring`: `b'0101'` / `x'beef'` literals.
    fn parse_digit_string(&mut self, digits: &CSet) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        if pos + 2 >= slen || s[pos + 1] != b'\'' {
            return self.parse_word();
        }
        let wlen = strlenspn(&s[pos + 2..], digits);
        if pos + 2 + wlen >= slen || s[pos + 2 + wlen] != b'\'' {
            return self.parse_word();
        }
        st_assign(self.cur(), TYPE_NUMBER, pos, wlen + 3, &s[pos..]);
        pos + 2 + wlen + 1
    }

    /// `parse_bword`: SQL Server `[bracket words]`.
    fn parse_bword(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        match memchr(s, pos, slen, b']') {
            None => {
                st_assign(self.cur(), TYPE_BAREWORD, pos, slen - pos, &s[pos..]);
                slen
            }
            Some(end) => {
                st_assign(self.cur(), TYPE_BAREWORD, pos, end - pos + 1, &s[pos..]);
                end + 1
            }
        }
    }

    /// `parse_word`
    fn parse_word(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        let rest = s.get(pos..).unwrap_or(&[]);

        // Upstream measures the whole word first. A keyword before a `.` or a backtick ends the
        // token there, so the rest of the word is read again as the next token; looking at the
        // stored part of the word first reads every byte a bounded number of times.
        let head = &rest[..rest.len().min(TOKEN_SIZE - 1)];
        let mut wlen = head.len();
        for (i, &delim) in head.iter().enumerate() {
            if WORD_DELIMS.contains(delim) {
                wlen = i;
                break;
            }
            if delim == b'.' || delim == b'`' {
                let ch = bsearch_keyword_type(head, i);
                if ch != CHAR_NULL && ch != TYPE_BAREWORD {
                    let cur = self.cur();
                    *cur = Token::default();
                    st_assign(cur, ch, pos, i, rest);
                    return pos + i;
                }
            }
        }

        if wlen == TOKEN_SIZE - 1 {
            wlen += strlencspn(&rest[wlen..], &WORD_DELIMS);
        }
        st_assign(self.cur(), TYPE_BAREWORD, pos, wlen, rest);
        let cur = self.current;
        if wlen < TOKEN_SIZE {
            let ch = bsearch_keyword_type(&self.tokenvec[cur].val, wlen);
            self.cur().token_type = if ch == CHAR_NULL { TYPE_BAREWORD } else { ch };
        }
        pos + wlen
    }

    /// `parse_tick`: MySQL backtick identifiers.
    fn parse_tick(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        let cur = self.current;
        let next = parse_string_core(s, s.len(), pos, &mut self.tokenvec[cur], CHAR_TICK, 1);
        let token = &mut self.tokenvec[cur];
        let ch = bsearch_keyword_type(&token.val, token.len);
        token.token_type = if ch == TYPE_FUNCTION {
            TYPE_FUNCTION
        } else {
            TYPE_BAREWORD
        };
        next
    }

    /// `parse_var`: `@var`, `@@var`, ``@@`var` ``, `@'var'`.
    fn parse_var(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = self.pos + 1;
        if pos < slen && s[pos] == b'@' {
            pos += 1;
            self.cur().count = 2;
        } else {
            self.cur().count = 1;
        }
        if pos < slen {
            if s[pos] == b'`' {
                self.pos = pos;
                let next = self.parse_tick();
                self.cur().token_type = TYPE_VARIABLE;
                return next;
            } else if s[pos] == CHAR_SINGLE || s[pos] == CHAR_DOUBLE {
                self.pos = pos;
                let next = self.parse_string();
                self.cur().token_type = TYPE_VARIABLE;
                return next;
            }
        }
        let rest = s.get(pos..).unwrap_or(&[]);
        let xlen = strlencspn(rest, &VAR_DELIMS);
        st_assign(self.cur(), TYPE_VARIABLE, pos, xlen, rest);
        pos + xlen
    }

    /// `parse_money`: `$1,000.00`, PostgreSQL `$$...$$` and `$tag$...$tag$` strings.
    fn parse_money(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        if pos + 1 == slen {
            st_assign_char(self.cur(), TYPE_BAREWORD, pos, b'$');
            return slen;
        }
        let xlen = strlenspn(&s[pos + 1..], &MONEY_CHARS);
        if xlen == 0 {
            if s[pos + 1] == b'$' {
                let body = &s[pos + 2..];
                match memchr2(s, pos + 2, slen - pos - 2, b'$', b'$') {
                    None => {
                        let cur = self.cur();
                        st_assign(cur, TYPE_STRING, pos + 2, slen - (pos + 2), body);
                        cur.str_open = b'$';
                        cur.str_close = CHAR_NULL;
                        slen
                    }
                    Some(end) => {
                        let cur = self.cur();
                        st_assign(cur, TYPE_STRING, pos + 2, end - (pos + 2), body);
                        cur.str_open = b'$';
                        cur.str_close = b'$';
                        end + 2
                    }
                }
            } else {
                let xlen = strlenspn(&s[pos + 1..], &MONEY_LETTERS);
                if xlen == 0 {
                    st_assign_char(self.cur(), TYPE_BAREWORD, pos, b'$');
                    return pos + 1;
                }
                if pos + xlen + 1 == slen || s[pos + xlen + 1] != b'$' {
                    st_assign_char(self.cur(), TYPE_BAREWORD, pos, b'$');
                    return pos + 1;
                }
                let start = pos + xlen + 2;
                let body = &s[start..];
                match my_memmem(s, start, slen - start, &s[pos..start]) {
                    None => {
                        let cur = self.cur();
                        st_assign(cur, TYPE_STRING, start, slen - start, body);
                        cur.str_open = b'$';
                        cur.str_close = CHAR_NULL;
                        slen
                    }
                    Some(end) => {
                        let cur = self.cur();
                        st_assign(cur, TYPE_STRING, start, end - start, body);
                        cur.str_open = b'$';
                        cur.str_close = b'$';
                        end + xlen + 2
                    }
                }
            }
        } else if xlen == 1 && s[pos + 1] == b'.' {
            self.parse_word()
        } else {
            st_assign(self.cur(), TYPE_NUMBER, pos, 1 + xlen, &s[pos..]);
            pos + 1 + xlen
        }
    }

    /// `parse_number`
    #[allow(
        clippy::if_same_then_else,
        reason = "keeps the branch structure of upstream for side-by-side review"
    )]
    fn parse_number(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = self.pos;
        let mut have_e = false;
        let mut have_exp = false;

        if s[pos] == b'0' && pos + 1 < slen {
            let digits = match s[pos + 1] {
                b'X' | b'x' => Some(&HEX_DIGITS),
                b'B' | b'b' => Some(&BIN_DIGITS),
                _ => None,
            };
            if let Some(digits) = digits {
                let xlen = strlenspn(&s[pos + 2..], digits);
                if xlen == 0 {
                    st_assign(self.cur(), TYPE_BAREWORD, pos, 2, &s[pos..]);
                    return pos + 2;
                } else {
                    st_assign(self.cur(), TYPE_NUMBER, pos, 2 + xlen, &s[pos..]);
                    return pos + 2 + xlen;
                }
            }
        }

        let start = pos;
        while pos < slen && s[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos < slen && s[pos] == b'.' {
            pos += 1;
            while pos < slen && s[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos - start == 1 {
                st_assign_char(self.cur(), TYPE_DOT, start, b'.');
                return pos;
            }
        }
        if pos < slen && (s[pos] == b'E' || s[pos] == b'e') {
            have_e = true;
            pos += 1;
            if pos < slen && (s[pos] == b'+' || s[pos] == b'-') {
                pos += 1;
            }
            while pos < slen && s[pos].is_ascii_digit() {
                have_exp = true;
                pos += 1;
            }
        }
        if pos < slen && matches!(s[pos], b'd' | b'D' | b'f' | b'F') {
            if pos + 1 == slen {
                pos += 1;
            } else if char_is_white(s[pos + 1]) || s[pos + 1] == b';' {
                pos += 1;
            } else if s[pos + 1] == b'u' || s[pos + 1] == b'U' {
                pos += 1;
            }
        }
        if !(have_e && !have_exp) {
            st_assign(self.cur(), TYPE_NUMBER, start, pos - start, &s[start..]);
        }
        pos
    }

    /// Produces the next token into [`SqliState::current`]; false at end of
    /// input (`libinjection_sqli_tokenize`).
    pub fn tokenize(&mut self) -> bool {
        let s = self.s;
        let slen = s.len();
        if slen == 0 {
            return false;
        }
        *self.cur() = Token::default();

        if self.pos == 0
            && self
                .flags
                .intersects(Flags::QUOTE_SINGLE | Flags::QUOTE_DOUBLE)
        {
            let delim = flag2delim(self.flags);
            let cur = self.current;
            self.pos = parse_string_core(s, slen, 0, &mut self.tokenvec[cur], delim, 0);
            self.stats_tokens += 1;
            return true;
        }

        while self.pos < slen {
            if self.stop.at(self.pos) {
                return false;
            }
            let ch = s[self.pos];
            self.pos = match CHAR_PARSE_MAP[ch as usize] {
                CharClass::Word => self.parse_word(),
                CharClass::White => self.parse_white(),
                CharClass::Operator1 => self.parse_operator1(),
                CharClass::Operator2 => self.parse_operator2(),
                CharClass::Backslash => self.parse_backslash(),
                CharClass::Dash => self.parse_dash(),
                CharClass::String => self.parse_string(),
                CharClass::Hash => self.parse_hash(),
                CharClass::Number => self.parse_number(),
                CharClass::Slash => self.parse_slash(),
                CharClass::Char => self.parse_char(),
                CharClass::Var => self.parse_var(),
                CharClass::Other => self.parse_other(),
                CharClass::Money => self.parse_money(),
                CharClass::Tick => self.parse_tick(),
                CharClass::UString => self.parse_ustring(),
                CharClass::QString => self.parse_qstring(),
                CharClass::NqString => self.parse_nqstring(),
                CharClass::XString => self.parse_digit_string(&HEX_DIGITS),
                CharClass::BString => self.parse_digit_string(&BIN_DIGITS),
                CharClass::EString => self.parse_estring(),
                CharClass::BWord => self.parse_bword(),
            };
            if self.cur().token_type != CHAR_NULL {
                self.stats_tokens += 1;
                return true;
            }
        }
        false
    }

    /// `syntax_merge_words`: merges two words into a known phrase such as `UNION ALL`.
    fn syntax_merge_words(&mut self, a: usize, b: usize) -> bool {
        let (ta, tb) = (&self.tokenvec[a], &self.tokenvec[b]);
        if !matches!(
            ta.token_type,
            TYPE_KEYWORD
                | TYPE_BAREWORD
                | TYPE_OPERATOR
                | TYPE_UNION
                | TYPE_FUNCTION
                | TYPE_EXPRESSION
                | TYPE_TSQL
                | TYPE_SQLTYPE
        ) {
            return false;
        }
        if !matches!(
            tb.token_type,
            TYPE_KEYWORD
                | TYPE_BAREWORD
                | TYPE_OPERATOR
                | TYPE_UNION
                | TYPE_FUNCTION
                | TYPE_EXPRESSION
                | TYPE_TSQL
                | TYPE_SQLTYPE
                | TYPE_LOGIC_OPERATOR
        ) {
            return false;
        }
        let sz1 = ta.len;
        let sz2 = tb.len;
        let sz3 = sz1 + sz2 + 1;
        if sz3 >= TOKEN_SIZE {
            return false;
        }
        let mut tmp = [0u8; TOKEN_SIZE];
        tmp[..sz1].copy_from_slice(&ta.val[..sz1]);
        tmp[sz1] = b' ';
        tmp[sz1 + 1..sz3].copy_from_slice(&tb.val[..sz2]);
        let ch = bsearch_keyword_type(&tmp, sz3);
        if ch != CHAR_NULL {
            let pos = self.tokenvec[a].pos;
            st_assign(&mut self.tokenvec[a], ch, pos, sz3, &tmp);
            true
        } else {
            false
        }
    }

    fn ty(&self, i: usize) -> u8 {
        self.tokenvec[i].token_type
    }

    fn tok_is(&self, i: usize, word: &[u8]) -> bool {
        let t = &self.tokenvec[i];
        cstrcasecmp(word, &t.val, t.len) == 0
    }

    /// Reads the next token into slot `pos`, keeping a trailing comment
    /// aside; returns the new `pos` (inner loops of `libinjection_sqli_fold`).
    fn fold_fetch(
        &mut self,
        more: &mut bool,
        mut pos: usize,
        left: usize,
        want: usize,
        last_comment: &mut Token,
    ) -> usize {
        while *more && pos <= MAX_TOKENS && pos.wrapping_sub(left) < want {
            self.current = pos;
            *more = self.tokenize();
            if *more {
                if self.cur().token_type == TYPE_COMMENT {
                    *last_comment = *self.cur();
                } else {
                    last_comment.token_type = CHAR_NULL;
                    pos += 1;
                }
            }
        }
        pos
    }

    /// Tokenizes and folds the input into at most five tokens; returns the
    /// number of tokens, readable with [`SqliState::token`] (`libinjection_sqli_fold`).
    ///
    /// Like upstream, `{` followed by an empty backtick word as tokens five
    /// and six returns `MAX_TOKENS + 1`, with token 5 of type [`TYPE_EVIL`];
    /// [`SqliState::fingerprint`] then reduces the result to `X`.
    #[allow(
        clippy::if_same_then_else,
        reason = "keeps the branch structure of upstream for side-by-side review"
    )]
    pub fn fold(&mut self) -> usize {
        let mut last_comment = Token::default();
        let mut pos: usize = 0;
        let mut left: usize = 0;
        let mut more = true;

        self.current = 0;
        while more {
            more = self.tokenize();
            let cur = self.cur();
            if !(cur.token_type == TYPE_COMMENT
                || cur.token_type == TYPE_LEFTPARENS
                || cur.token_type == TYPE_SQLTYPE
                || st_is_unary_op(cur))
            {
                break;
            }
        }
        if !more {
            return 0;
        }
        pos += 1;

        loop {
            if pos >= MAX_TOKENS {
                let t: [u8; 5] = core::array::from_fn(|i| self.ty(i));
                if (t[0] == TYPE_NUMBER
                    && (t[1] == TYPE_OPERATOR || t[1] == TYPE_COMMA)
                    && t[2] == TYPE_LEFTPARENS
                    && t[3] == TYPE_NUMBER
                    && t[4] == TYPE_RIGHTPARENS)
                    || (t[0] == TYPE_BAREWORD
                        && t[1] == TYPE_OPERATOR
                        && t[2] == TYPE_LEFTPARENS
                        && (t[3] == TYPE_BAREWORD || t[3] == TYPE_NUMBER)
                        && t[4] == TYPE_RIGHTPARENS)
                    || (t[0] == TYPE_NUMBER
                        && t[1] == TYPE_RIGHTPARENS
                        && t[2] == TYPE_COMMA
                        && t[3] == TYPE_LEFTPARENS
                        && t[4] == TYPE_NUMBER)
                    || (t[0] == TYPE_BAREWORD
                        && t[1] == TYPE_RIGHTPARENS
                        && t[2] == TYPE_OPERATOR
                        && t[3] == TYPE_LEFTPARENS
                        && t[4] == TYPE_BAREWORD)
                {
                    if pos > MAX_TOKENS {
                        self.tokenvec[1] = self.tokenvec[MAX_TOKENS];
                        pos = 2;
                        left = 0;
                    } else {
                        pos = 1;
                        left = 0;
                    }
                }
            }

            if !more || left >= MAX_TOKENS {
                left = pos;
                break;
            }

            pos = self.fold_fetch(&mut more, pos, left, 2, &mut last_comment);
            if pos.wrapping_sub(left) < 2 {
                left = pos;
                continue;
            }

            let (l0, l1) = (self.ty(left), self.ty(left + 1));
            if l0 == TYPE_STRING && l1 == TYPE_STRING {
                pos -= 1;
                self.stats_folds += 1;
                continue;
            } else if l0 == TYPE_SEMICOLON && l1 == TYPE_SEMICOLON {
                pos -= 1;
                self.stats_folds += 1;
                continue;
            } else if (l0 == TYPE_OPERATOR || l0 == TYPE_LOGIC_OPERATOR)
                && (st_is_unary_op(&self.tokenvec[left + 1]) || l1 == TYPE_SQLTYPE)
            {
                pos -= 1;
                self.stats_folds += 1;
                left = 0;
                continue;
            } else if l0 == TYPE_LEFTPARENS && st_is_unary_op(&self.tokenvec[left + 1]) {
                pos -= 1;
                self.stats_folds += 1;
                left = left.saturating_sub(1);
                continue;
            } else if self.syntax_merge_words(left, left + 1) {
                pos -= 1;
                self.stats_folds += 1;
                left = left.saturating_sub(1);
                continue;
            } else if l0 == TYPE_SEMICOLON
                && l1 == TYPE_FUNCTION
                && (self.tokenvec[left + 1].val[0] == b'I'
                    || self.tokenvec[left + 1].val[0] == b'i')
                && (self.tokenvec[left + 1].val[1] == b'F'
                    || self.tokenvec[left + 1].val[1] == b'f')
            {
                self.tokenvec[left + 1].token_type = TYPE_TSQL;
                continue;
            } else if (l0 == TYPE_BAREWORD || l0 == TYPE_VARIABLE)
                && l1 == TYPE_LEFTPARENS
                && (self.tok_is(left, b"USER_ID")
                    || self.tok_is(left, b"USER_NAME")
                    || self.tok_is(left, b"DATABASE")
                    || self.tok_is(left, b"PASSWORD")
                    || self.tok_is(left, b"USER")
                    || self.tok_is(left, b"CURRENT_USER")
                    || self.tok_is(left, b"CURRENT_DATE")
                    || self.tok_is(left, b"CURRENT_TIME")
                    || self.tok_is(left, b"CURRENT_TIMESTAMP")
                    || self.tok_is(left, b"LOCALTIME")
                    || self.tok_is(left, b"LOCALTIMESTAMP"))
            {
                self.tokenvec[left].token_type = TYPE_FUNCTION;
                continue;
            } else if l0 == TYPE_KEYWORD
                && (self.tok_is(left, b"IN") || self.tok_is(left, b"NOT IN"))
            {
                self.tokenvec[left].token_type = if l1 == TYPE_LEFTPARENS {
                    TYPE_OPERATOR
                } else {
                    TYPE_BAREWORD
                };
                continue;
            } else if l0 == TYPE_OPERATOR
                && (self.tok_is(left, b"LIKE") || self.tok_is(left, b"NOT LIKE"))
            {
                if l1 == TYPE_LEFTPARENS
                    && !(left > 0
                        && matches!(
                            self.ty(left - 1),
                            TYPE_NUMBER
                                | TYPE_STRING
                                | TYPE_BAREWORD
                                | TYPE_VARIABLE
                                | TYPE_RIGHTPARENS
                        ))
                {
                    self.tokenvec[left].token_type = TYPE_FUNCTION;
                }
            } else if l0 == TYPE_SQLTYPE
                && matches!(
                    l1,
                    TYPE_BAREWORD
                        | TYPE_NUMBER
                        | TYPE_SQLTYPE
                        | TYPE_LEFTPARENS
                        | TYPE_FUNCTION
                        | TYPE_VARIABLE
                        | TYPE_STRING
                )
            {
                self.tokenvec[left] = self.tokenvec[left + 1];
                pos -= 1;
                self.stats_folds += 1;
                left = 0;
                continue;
            } else if l0 == TYPE_COLLATE && l1 == TYPE_BAREWORD {
                if self.tokenvec[left + 1].val_cstr().contains(&b'_') {
                    self.tokenvec[left + 1].token_type = TYPE_SQLTYPE;
                    left = 0;
                }
            } else if l0 == TYPE_BACKSLASH {
                if st_is_arithmetic_op(&self.tokenvec[left + 1]) {
                    self.tokenvec[left].token_type = TYPE_NUMBER;
                } else {
                    self.tokenvec[left] = self.tokenvec[left + 1];
                    pos -= 1;
                    self.stats_folds += 1;
                }
                left = 0;
                continue;
            } else if l0 == TYPE_LEFTPARENS && l1 == TYPE_LEFTPARENS {
                pos -= 1;
                left = 0;
                self.stats_folds += 1;
                continue;
            } else if l0 == TYPE_RIGHTPARENS && l1 == TYPE_RIGHTPARENS {
                pos -= 1;
                left = 0;
                self.stats_folds += 1;
                continue;
            } else if l0 == TYPE_LEFTBRACE && l1 == TYPE_BAREWORD {
                if self.tokenvec[left + 1].len == 0 {
                    self.tokenvec[left + 1].token_type = TYPE_EVIL;
                    return left + 2;
                }
                left = 0;
                pos -= 2;
                self.stats_folds += 2;
                continue;
            } else if l1 == TYPE_RIGHTBRACE {
                pos -= 1;
                left = 0;
                self.stats_folds += 1;
                continue;
            }

            pos = self.fold_fetch(&mut more, pos, left, 3, &mut last_comment);
            if pos.wrapping_sub(left) < 3 {
                left = pos;
                continue;
            }

            let (l0, l1, l2) = (self.ty(left), self.ty(left + 1), self.ty(left + 2));
            let unary1 = st_is_unary_op(&self.tokenvec[left + 1]);
            if l0 == TYPE_NUMBER && l1 == TYPE_OPERATOR && l2 == TYPE_NUMBER {
                pos -= 2;
                left = 0;
                continue;
            } else if l0 == TYPE_OPERATOR && l1 != TYPE_LEFTPARENS && l2 == TYPE_OPERATOR {
                left = 0;
                pos -= 2;
                continue;
            } else if l0 == TYPE_LOGIC_OPERATOR && l2 == TYPE_LOGIC_OPERATOR {
                pos -= 2;
                left = 0;
                continue;
            } else if l0 == TYPE_VARIABLE
                && l1 == TYPE_OPERATOR
                && matches!(l2, TYPE_VARIABLE | TYPE_NUMBER | TYPE_BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if (l0 == TYPE_BAREWORD || l0 == TYPE_NUMBER)
                && l1 == TYPE_OPERATOR
                && (l2 == TYPE_NUMBER || l2 == TYPE_BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(
                l0,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_VARIABLE | TYPE_STRING
            ) && l1 == TYPE_OPERATOR
                && self.tokenvec[left + 1].val_cstr() == b"::"
                && l2 == TYPE_SQLTYPE
            {
                pos -= 2;
                left = 0;
                self.stats_folds += 2;
                continue;
            } else if matches!(
                l0,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_STRING | TYPE_VARIABLE
            ) && l1 == TYPE_COMMA
                && matches!(
                    l2,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_STRING | TYPE_VARIABLE
                )
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(l0, TYPE_EXPRESSION | TYPE_GROUP | TYPE_COMMA)
                && unary1
                && l2 == TYPE_LEFTPARENS
            {
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if matches!(l0, TYPE_KEYWORD | TYPE_EXPRESSION | TYPE_GROUP)
                && unary1
                && matches!(
                    l2,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING | TYPE_FUNCTION
                )
            {
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if l0 == TYPE_COMMA
                && unary1
                && matches!(
                    l2,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING
                )
            {
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                left = 0;
                pos = pos.saturating_sub(3);
                continue;
            } else if l0 == TYPE_COMMA && unary1 && l2 == TYPE_FUNCTION {
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if l0 == TYPE_BAREWORD && l1 == TYPE_DOT && l2 == TYPE_BAREWORD {
                pos = pos.saturating_sub(2);
                left = 0;
                continue;
            } else if l0 == TYPE_EXPRESSION && l1 == TYPE_DOT && l2 == TYPE_BAREWORD {
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if l0 == TYPE_FUNCTION
                && l1 == TYPE_LEFTPARENS
                && l2 != TYPE_RIGHTPARENS
                && self.tok_is(left, b"USER")
            {
                self.tokenvec[left].token_type = TYPE_BAREWORD;
            }

            left += 1;
        }

        if left < MAX_TOKENS && last_comment.token_type == TYPE_COMMENT {
            self.tokenvec[left] = last_comment;
            left += 1;
        }
        left.min(MAX_TOKENS)
    }

    /// Resets the state with `flags`, folds the input and returns the
    /// fingerprint (token types, at most 5 bytes; `X` for unparsable input)
    /// (`libinjection_sqli_fingerprint`).
    pub fn fingerprint(&mut self, flags: Flags) -> &[u8] {
        self.reset(flags);
        let tlen = self.fold();

        if tlen > 2 {
            let last = &mut self.tokenvec[tlen - 1];
            if last.token_type == TYPE_BAREWORD
                && last.str_open == CHAR_TICK
                && last.len == 0
                && last.str_close == CHAR_NULL
            {
                last.token_type = TYPE_COMMENT;
            }
        }

        for i in 0..tlen {
            self.fingerprint[i] = self.tokenvec[i].token_type;
        }
        self.fingerprint[tlen] = CHAR_NULL;

        let fplen = self.fingerprint_len();
        if self.fingerprint[..fplen].contains(&TYPE_EVIL) {
            self.fingerprint[..MAX_TOKENS + 1].fill(0);
            self.tokenvec[0].val = [0; TOKEN_SIZE];
            self.fingerprint[0] = TYPE_EVIL;
            self.tokenvec[0].token_type = TYPE_EVIL;
            self.tokenvec[0].val[0] = TYPE_EVIL;
            self.tokenvec[1].token_type = CHAR_NULL;
        }
        self.fingerprint_bytes()
    }

    /// True if the current fingerprint is a known SQLi pattern and survives
    /// the false-positive filter (`libinjection_sqli_check_fingerprint`).
    pub fn check_fingerprint(&self) -> bool {
        !self.stop.stopped() && self.blacklist() && self.not_whitelist()
    }

    /// `libinjection_sqli_blacklist`
    fn blacklist(&self) -> bool {
        is_known_fingerprint(self.fingerprint_bytes())
    }

    /// `libinjection_sqli_not_whitelist`: heuristics that drop common false positives.
    fn not_whitelist(&self) -> bool {
        let fp = self.fingerprint_bytes();
        let tlen = fp.len();
        let tv = &self.tokenvec;

        if tlen > 1
            && fp[tlen - 1] == TYPE_COMMENT
            && my_memmem(self.s, 0, self.s.len(), b"sp_password").is_some()
        {
            return true;
        }

        match tlen {
            2 => {
                if fp[1] == TYPE_UNION {
                    return self.stats_tokens != 2;
                }
                if tv[1].val[0] == b'#' {
                    return false;
                }
                if tv[0].token_type == TYPE_BAREWORD
                    && tv[1].token_type == TYPE_COMMENT
                    && tv[1].val[0] != b'/'
                {
                    return false;
                }
                if tv[0].token_type == TYPE_NUMBER
                    && tv[1].token_type == TYPE_COMMENT
                    && tv[1].val[0] == b'/'
                {
                    return true;
                }
                if tv[0].token_type == TYPE_NUMBER && tv[1].token_type == TYPE_COMMENT {
                    if self.stats_tokens > 2 {
                        return true;
                    }
                    let ch = self.at(tv[0].len);
                    if (ch as i8) <= 32 {
                        return true;
                    }
                    if ch == b'/' && self.at(tv[0].len + 1) == b'*' {
                        return true;
                    }
                    if ch == b'-' && self.at(tv[0].len + 1) == b'-' {
                        return true;
                    }
                    return false;
                }
                if tv[1].len > 2 && tv[1].val[0] == b'-' {
                    return false;
                }
            }
            3 => {
                if fp == b"sos" || fp == b"s&s" {
                    return tv[0].str_open == CHAR_NULL
                        && tv[2].str_close == CHAR_NULL
                        && tv[0].str_close == tv[2].str_open;
                } else if matches!(fp, b"s&n" | b"n&1" | b"1&1" | b"1&v" | b"1&s") {
                    if self.stats_tokens == 3 {
                        return false;
                    }
                } else if tv[1].token_type == TYPE_KEYWORD
                    && (tv[1].len < 5 || cstrcasecmp(b"INTO", &tv[1].val, 4) != 0)
                {
                    return false;
                }
            }
            _ => {}
        }
        true
    }

    /// `reparse_as_mysql`
    fn reparse_as_mysql(&self) -> bool {
        !self.stop.stopped() && (self.stats_comment_ddx != 0 || self.stats_comment_hash != 0)
    }

    /// Full detection: tries the input as-is and, when it contains quotes,
    /// as if it started inside a `'` or `"` string, in ANSI and MySQL modes.
    /// On `true`, [`SqliState::fingerprint_bytes`] holds the matching
    /// fingerprint (`libinjection_is_sqli`).
    pub fn is_sqli(&mut self) -> bool {
        let s = self.s;
        if s.is_empty() {
            return false;
        }

        self.fingerprint(Flags::QUOTE_NONE | Flags::SQL_ANSI);
        if self.check_fingerprint() {
            return true;
        } else if self.reparse_as_mysql() {
            self.fingerprint(Flags::QUOTE_NONE | Flags::SQL_MYSQL);
            if self.check_fingerprint() {
                return true;
            }
        }

        if !self.stop.stopped() && s.contains(&CHAR_SINGLE) {
            self.fingerprint(Flags::QUOTE_SINGLE | Flags::SQL_ANSI);
            if self.check_fingerprint() {
                return true;
            } else if self.reparse_as_mysql() {
                self.fingerprint(Flags::QUOTE_SINGLE | Flags::SQL_MYSQL);
                if self.check_fingerprint() {
                    return true;
                }
            }
        }

        if !self.stop.stopped() && s.contains(&CHAR_DOUBLE) {
            self.fingerprint(Flags::QUOTE_DOUBLE | Flags::SQL_MYSQL);
            if self.check_fingerprint() {
                return true;
            }
        }
        false
    }
}

/// `is_mysql_comment`: `/*!` starts a MySQL conditional comment.
fn is_mysql_comment(s: &[u8], len: usize, pos: usize) -> bool {
    pos + 2 < len && s[pos + 2] == b'!'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_table_supports_plain_binary_search() {
        assert!(SQL_KEYWORDS.windows(2).all(|w| w[0].0 < w[1].0));
        for (word, kind) in SQL_KEYWORDS {
            assert!(!word.is_empty() && word.len() < TOKEN_SIZE);
            assert!(
                word.iter()
                    .all(|&b| b != 0 && b.is_ascii() && !b.is_ascii_lowercase())
            );
            assert_ne!(*kind, CHAR_NULL);
        }
    }

    /// Binary search over the sorted keyword table (the lookup before the hash index).
    fn bsearch_reference(key: &[u8], len: usize) -> u8 {
        if len >= TOKEN_SIZE || len > key.len() {
            return CHAR_NULL;
        }
        let upper = key[..len].to_ascii_uppercase();
        match SQL_KEYWORDS.binary_search_by(|(word, _)| cmp_bytes(word, &upper)) {
            Ok(idx) => SQL_KEYWORDS[idx].1,
            Err(_) => CHAR_NULL,
        }
    }

    #[test]
    fn keyword_index_equals_binary_search() {
        assert!(SQL_KEYWORDS.len() < usize::from(u16::MAX));
        for (word, _) in SQL_KEYWORDS {
            for cut in 0..=word.len() {
                let key = [&word[..cut], b"X"].concat();
                for k in [&word[..cut], &key[..]] {
                    assert_eq!(
                        bsearch_keyword_type(k, k.len()),
                        bsearch_reference(k, k.len())
                    );
                }
            }
        }
        let mut seed: u32 = 1;
        for _ in 0..200_000 {
            let mut k = [0u8; 12];
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let n = (seed >> 16) as usize % 12;
            for b in k.iter_mut().take(n) {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                *b = b"ASELCTUNIOabc 01_&("[(seed >> 16) as usize % 19];
            }
            assert_eq!(bsearch_keyword_type(&k, n), bsearch_reference(&k, n));
        }
    }

    #[test]
    fn keyword_lookup_matches_upstream_comparison() {
        for (word, kind) in SQL_KEYWORDS {
            let lower = word.to_ascii_lowercase();
            assert_eq!(bsearch_keyword_type(&lower, lower.len()), *kind);
            assert_eq!(cstrcasecmp(word, &lower, lower.len()), 0);
            let short = &word[..word.len() - 1];
            let expected = SQL_KEYWORDS
                .iter()
                .find(|(w, _)| *w == short)
                .map_or(CHAR_NULL, |(_, k)| *k);
            assert_eq!(bsearch_keyword_type(word, word.len() - 1), expected);
        }
        assert_eq!(bsearch_keyword_type(b"SELECT\0", 7), CHAR_NULL);
        assert_eq!(bsearch_keyword_type(b"sel\xe9ct", 6), CHAR_NULL);
    }
}
