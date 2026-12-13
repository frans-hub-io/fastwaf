//! Transforms (contract §4.4): pure functions over bytes with bounded output.
//!
//! Every transform writes at most as many bytes as it reads, except [`Transform::Utf8ToUnicode`]
//! which writes at most twice as many. A chain may contain `utf8ToUnicode` at most once (the
//! loader and the compiler reject other chains), so a chain's output is at most `2 × input`.
//!
//! Semantics follow ModSecurity v3 (and Coraza, which ports it) where CRS depends on them. Each
//! variant documents its exact behaviour, including where FastWAF deliberately differs.
//! "Whitespace" below always means the C locale `isspace` set (`' '`, `\t`, `\n`, `\v`, `\f`,
//! `\r`) and, where stated, NBSP (`0xA0`).

/// One transform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transform {
    /// `none`: identity. As in SecLang, `none` resets the chain: transforms listed before the
    /// last `none` are dropped when the chain is compiled ([`normalize_chain`]).
    None,
    /// `lowercase`: ASCII `A`–`Z` to `a`–`z`; every other byte unchanged (ModSecurity v3
    /// `tolower` in the C locale; Coraza's Unicode-aware `strings.ToLower` is not used because it
    /// can grow invalid UTF-8).
    Lowercase,
    /// `urlDecode`: `%HH` (two hex digits, any case) becomes the byte; `+` becomes a space; a
    /// `%` not followed by two hex digits is copied unchanged and decoding continues with the
    /// next byte (ModSecurity `urldecode_nonstrict`).
    UrlDecode,
    /// `urlDecodeUni`: like `urlDecode`, plus IIS `%uHHHH` (`u` or `U`, four hex digits) decoded
    /// to one byte. The code point is first looked up in the best-fit table of code page 20127
    /// (US-ASCII) from ModSecurity's `unicode.mapping`, which ModSecurity's recommended
    /// configuration loads (`SecUnicodeMapFile unicode.mapping 20127`): for example `U+2019` →
    /// `'`, `U+00AB` → `<`, `U+FF1C` → `<`, `U+00E9` → `e`; like ModSecurity's loader, the table
    /// also maps the RFC 3490 dots `U+3002`, `U+FF0E`, `U+FF61` to `.`. A code point without an entry
    /// decodes to its low byte, plus `0x20` when the code point is full-width ASCII (high byte
    /// `ff` and a low byte in `01`–`5e`; the table already lists that range). An invalid `%u`
    /// sequence copies `%u` and continues after it. Coraza applies no table; FastWAF follows
    /// ModSecurity here.
    UrlDecodeUni,
    /// `htmlEntityDecode`: `&#xHH..;`, `&#DD..;` (any number of digits, the semicolon optional)
    /// become one byte, the value modulo 256, or `0xFF` when the value overflows a signed 64-bit
    /// integer (C `strtol` then a cast to `unsigned char`); named entities `quot`, `amp`, `lt`,
    /// `gt` (ASCII case-insensitive) and `nbsp` (byte `0xA0`) are decoded, the semicolon
    /// optional; anything else is copied unchanged (ModSecurity `htmlEntitiesDecode`).
    HtmlEntityDecode,
    /// `jsDecode`: `\uHHHH` (lowercase `u`) to the low byte with the same full-width rule as
    /// `urlDecodeUni`; `\xHH` (lowercase `x`) to the byte; `\` followed by one to three octal
    /// digits to the byte (three digits only when the first is `0`–`3`); `\a \b \f \n \r \t \v`
    /// to the control byte; `\` followed by any other byte to that byte; a trailing lone `\` is
    /// kept (ModSecurity `js_decode_nonstrict`).
    JsDecode,
    /// `cssDecode`: CSS 2 escapes. `\` followed by one to six hex digits becomes one byte: the
    /// digit's value for one digit, otherwise the last two digits; the full-width rule applies to
    /// four digits, and to five or six digits starting with `0` / `00`; one whitespace byte after
    /// a hex escape is consumed; `\` + newline is removed; `\` + other byte gives that byte; a
    /// trailing lone `\` is removed (ModSecurity `css_decode`).
    CssDecode,
    /// `utf8ToUnicode`: each valid multi-byte UTF-8 sequence is rewritten as an escape for a
    /// following `urlDecodeUni`: three- and four-byte sequences as `%u` plus the code point in
    /// lowercase hex, at least four digits (ModSecurity); two-byte sequences (U+0080–U+07FF) as
    /// `%HH`, where `HH` is the byte `urlDecodeUni` would give for `%u0HHH` (the code page 20127
    /// best-fit byte when the code point has one, e.g. `é` → `%65`, otherwise the low byte of
    /// the code point). **Deviation**: ModSecurity writes `%u00HH` / `%u0HHH` for those;
    /// `urlDecodeUni` decodes both spellings to the same byte, and `%HH` keeps the output within
    /// the contract bound of 2 × input. ASCII is copied; invalid, overlong,
    /// surrogate or out-of-range sequences are copied byte by byte unchanged (ModSecurity drops
    /// or duplicates some of those bytes).
    Utf8ToUnicode,
    /// `removeNulls`: removes every `0x00` byte.
    RemoveNulls,
    /// `removeWhitespace`: removes whitespace and NBSP (`0xA0`).
    RemoveWhitespace,
    /// `compressWhitespace`: every run of whitespace or NBSP becomes one space.
    CompressWhitespace,
    /// `replaceComments`: every C comment `/* ... */` becomes one space; an unterminated
    /// comment (from `/*` to the end) also becomes one space; a lone `*/` is kept.
    ReplaceComments,
    /// `normalizePath`: Go `path.Clean` on bytes (Coraza `normalisePath`): repeated `/` merged,
    /// `.` segments removed, `..` removes the previous segment (at the root of a rooted path it is
    /// dropped, in a relative path a leading `..` is kept); a trailing `/` of the input is kept;
    /// a result of `.` becomes empty. No decoding is done.
    NormalizePath,
    /// `normalizePathWin`: `\` becomes `/`, then `normalizePath`.
    NormalizePathWin,
    /// `cmdLine`: removes `\`, `"`, `'` and `^`; space, `,`, `;`, `\t`, `\r` and `\n` become one
    /// space per run; a space before `/` or `(` is removed; other bytes are lowercased (ASCII).
    /// Removed bytes do not end a run of spaces (ModSecurity v3 `cmdLine`).
    CmdLine,
    /// `base64Decode`: standard alphabet; `\r` and `\n` are skipped; decoding stops at the first
    /// `=`, space, byte above `0x7F` or other byte outside the alphabet; a trailing group of two
    /// or three characters gives one or two bytes, a single trailing character is dropped
    /// (Coraza `base64decode`). Output ≤ ¾ × input.
    Base64Decode,
    /// `escapeSeqDecode`: ANSI C escapes (ModSecurity v3 `ansi_c_sequences_decode_inplace`,
    /// Coraza `escapeSeqDecode`). A `\` followed by:
    ///
    /// - `a b f n r t v` → the control byte; `\ ? ' "` → that byte;
    /// - `x` or `X` and two hex digits → the byte; `x`/`X` without two hex digits → the `x`/`X`
    ///   itself (the backslash is dropped, the following bytes are copied unchanged);
    /// - one to three octal digits (`0`–`7`, greedy, no limit on the first digit) → the value
    ///   modulo 256 (`\777` → `0xFF`, `\400` → `0x00`);
    /// - any other byte → that byte (the backslash is dropped).
    ///
    /// A trailing lone `\` is kept. Every escape reads at least two bytes and writes one, so the
    /// output is never longer than the input.
    EscapeSeqDecode,
    /// `removeCommentsChar`: removes comment markers, not comment bodies (ModSecurity v3
    /// `RemoveCommentsChar`, Coraza `removeCommentsChar`). Scanning left to right, at each
    /// position the first matching marker is deleted: `/*`, `*/`, `<!--`, `-->`, `--`, `#`;
    /// otherwise the byte is kept and the scan moves on. After a deletion the scan continues at
    /// the same output position with the following input, so `/**/` → empty and `-/*-` → `--`
    /// (markers formed across an earlier kept byte are not re-examined).
    RemoveCommentsChar,
}

impl Transform {
    /// Every transform, in the contract's order.
    pub const ALL: [Transform; 18] = [
        Transform::None,
        Transform::Lowercase,
        Transform::UrlDecode,
        Transform::UrlDecodeUni,
        Transform::HtmlEntityDecode,
        Transform::JsDecode,
        Transform::CssDecode,
        Transform::Utf8ToUnicode,
        Transform::RemoveNulls,
        Transform::RemoveWhitespace,
        Transform::CompressWhitespace,
        Transform::ReplaceComments,
        Transform::NormalizePath,
        Transform::NormalizePathWin,
        Transform::CmdLine,
        Transform::Base64Decode,
        Transform::EscapeSeqDecode,
        Transform::RemoveCommentsChar,
    ];

    /// Native format spelling.
    pub fn name(self) -> &'static str {
        match self {
            Transform::None => "none",
            Transform::Lowercase => "lowercase",
            Transform::UrlDecode => "urlDecode",
            Transform::UrlDecodeUni => "urlDecodeUni",
            Transform::HtmlEntityDecode => "htmlEntityDecode",
            Transform::JsDecode => "jsDecode",
            Transform::CssDecode => "cssDecode",
            Transform::Utf8ToUnicode => "utf8ToUnicode",
            Transform::RemoveNulls => "removeNulls",
            Transform::RemoveWhitespace => "removeWhitespace",
            Transform::CompressWhitespace => "compressWhitespace",
            Transform::ReplaceComments => "replaceComments",
            Transform::NormalizePath => "normalizePath",
            Transform::NormalizePathWin => "normalizePathWin",
            Transform::CmdLine => "cmdLine",
            Transform::Base64Decode => "base64Decode",
            Transform::EscapeSeqDecode => "escapeSeqDecode",
            Transform::RemoveCommentsChar => "removeCommentsChar",
        }
    }

    /// Looks up a spelling (exact, case-sensitive).
    pub fn from_name(name: &str) -> Option<Transform> {
        Self::ALL.into_iter().find(|t| t.name() == name)
    }

    /// Upper bound of the output length for an input of `input_len` bytes.
    pub fn max_output_len(self, input_len: usize) -> usize {
        match self {
            Transform::Utf8ToUnicode => input_len.saturating_mul(2),
            _ => input_len,
        }
    }

    /// Applies the transform. Returns `false` when the output equals the input; the contents
    /// of `out` are then unspecified. Returns `true` when `out` (cleared first) holds the
    /// output, which differs from the input.
    pub fn apply(self, input: &[u8], out: &mut Vec<u8>) -> bool {
        self.apply_inner(input, out) && out.as_slice() != input
    }

    /// [`Self::apply`] without the final comparison: `false` only when the output provably
    /// equals the input; `true` when `out` holds the output (possibly equal to the input).
    fn apply_inner(self, input: &[u8], out: &mut Vec<u8>) -> bool {
        match self {
            Transform::None => false,
            Transform::Lowercase => {
                if !input.iter().any(u8::is_ascii_uppercase) {
                    return false;
                }
                out.clear();
                out.extend(input.iter().map(u8::to_ascii_lowercase));
                true
            }
            Transform::UrlDecode => {
                if memchr::memchr2(b'%', b'+', input).is_none() {
                    return false;
                }
                url_decode(input, false, out);
                true
            }
            Transform::UrlDecodeUni => {
                if memchr::memchr2(b'%', b'+', input).is_none() {
                    return false;
                }
                url_decode(input, true, out);
                true
            }
            Transform::HtmlEntityDecode => {
                if memchr::memchr(b'&', input).is_none() {
                    return false;
                }
                html_entity_decode(input, out);
                true
            }
            Transform::JsDecode => {
                if memchr::memchr(b'\\', input).is_none() {
                    return false;
                }
                js_decode(input, out);
                true
            }
            Transform::CssDecode => {
                if memchr::memchr(b'\\', input).is_none() {
                    return false;
                }
                css_decode(input, out);
                true
            }
            Transform::Utf8ToUnicode => {
                if input.is_ascii() {
                    return false;
                }
                utf8_to_unicode(input, out);
                true
            }
            Transform::RemoveNulls => {
                if memchr::memchr(0, input).is_none() {
                    return false;
                }
                out.clear();
                out.extend(input.iter().copied().filter(|b| *b != 0));
                true
            }
            Transform::RemoveWhitespace => {
                if !input.iter().any(|b| is_space_nbsp(*b)) {
                    return false;
                }
                out.clear();
                out.extend(input.iter().copied().filter(|b| !is_space_nbsp(*b)));
                true
            }
            Transform::CompressWhitespace => {
                if !needs_compress(input) {
                    return false;
                }
                compress_whitespace(input, out);
                true
            }
            Transform::ReplaceComments => {
                if memchr::memmem::find(input, b"/*").is_none() {
                    return false;
                }
                replace_comments(input, out);
                true
            }
            Transform::NormalizePath => normalize_path(input, false, out),
            Transform::NormalizePathWin => normalize_path(input, true, out),
            Transform::CmdLine => {
                if cmd_line_is_identity(input) {
                    return false;
                }
                cmd_line(input, out);
                true
            }
            Transform::Base64Decode => {
                if input.is_empty() {
                    return false;
                }
                base64_decode(input, out);
                true
            }
            Transform::EscapeSeqDecode => {
                if memchr::memchr(b'\\', input).is_none() {
                    return false;
                }
                escape_seq_decode(input, out);
                true
            }
            Transform::RemoveCommentsChar => {
                if !removes_comment_chars(input) {
                    return false;
                }
                remove_comments_char(input, out);
                true
            }
        }
    }
}

/// Resolves `none` resets: drops every transform before the last `none` and the `none`s
/// themselves.
pub fn normalize_chain(chain: &[Transform]) -> Vec<Transform> {
    let start = chain
        .iter()
        .rposition(|t| *t == Transform::None)
        .map_or(0, |p| p + 1);
    chain[start..].to_vec()
}

/// Upper bound of a chain's output length for an input of `input_len` bytes.
pub fn chain_max_output_len(chain: &[Transform], input_len: usize) -> usize {
    chain.iter().fold(input_len, |len, t| t.max_output_len(len))
}

/// Reusable buffers for [`apply_chain`].
#[derive(Debug, Default)]
pub struct TransformBuffers {
    a: Vec<u8>,
    b: Vec<u8>,
}

impl TransformBuffers {
    /// Empty buffers.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Applies a chain to `input`. Returns the output (borrowed from `input` when no transform
/// changed it, otherwise from `bufs`) and the number of bytes the transforms read, which the
/// evaluator charges to the request budget.
pub fn apply_chain<'a>(
    chain: &[Transform],
    input: &'a [u8],
    bufs: &'a mut TransformBuffers,
) -> (&'a [u8], u64) {
    run_chain(chain, input, bufs, Loc::Input, 0)
}

/// Chain outputs over one input value, shared between chains: every distinct intermediate
/// value is a *state* (state 0 is the input itself), with the transforms known to leave it
/// unchanged and the transitions already computed from it. Applying a chain walks the states:
/// a transform known to leave the current state unchanged is skipped, a known transition is
/// followed, and only an unknown step runs the transform (on the current state's value) and
/// records the result. Two chains that end in the same state have the same output, since
/// skipped transforms do not change the value and transitions are deterministic.
///
/// Use [`ChainMemo::start`] once per input value. Output and bytes read are exactly those of
/// [`apply_chain`]; skipped and replayed transforms are counted as reading their input.
/// Stored outputs are bounded by [`ChainMemo::MAX_STORED`] or eight times the input; past that
/// the stored states are dropped and recomputed when needed.
#[derive(Debug, Default)]
pub(crate) struct ChainMemo {
    /// Incremented when stored states are dropped: state ids from before are invalid.
    pub(crate) epoch: u32,
    states: Vec<State>,
    /// Transitions, [`Transform::ALL`]`.len()` entries per state: `next[state * N + t]` is the
    /// state transform `t` leads to from `state`, 0 when not computed yet (no transition leads
    /// back to state 0, the input).
    next: Vec<u32>,
    arena: Vec<u8>,
    tmp: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct State {
    start: u32,
    end: u32,
    same: u32,
    /// `same` already holds every transform whose trigger bytes the value lacks.
    classified: bool,
    /// The value equals the input up to ASCII case.
    case_of_input: bool,
}

/// A set of bytes, one bit per byte value.
type ByteMask = [u64; 4];

const fn mask_of(bytes: &[u8]) -> ByteMask {
    let mut m = [0u64; 4];
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        m[(b >> 6) as usize] |= 1 << (b & 63);
        i += 1;
    }
    m
}

const fn mask_range(mut m: ByteMask, lo: u8, hi: u8) -> ByteMask {
    let mut b = lo;
    loop {
        m[(b >> 6) as usize] |= 1 << (b & 63);
        if b == hi {
            break;
        }
        b += 1;
    }
    m
}

const SPACE_NBSP: &[u8] = b" \t\n\x0b\x0c\r\xa0";

/// Per transform (index `t as usize`), the bytes without which it leaves a value unchanged:
/// each transform's own shortcut in [`Transform::apply`] returns "unchanged" for any value
/// that contains none of them (checked by the tests for every transform).
const TRIGGERS: [ByteMask; 18] = {
    let mut t = [[0u64; 4]; 18];
    t[Transform::Lowercase as usize] = mask_range([0; 4], b'A', b'Z');
    t[Transform::UrlDecode as usize] = mask_of(b"%+");
    t[Transform::UrlDecodeUni as usize] = mask_of(b"%+");
    t[Transform::HtmlEntityDecode as usize] = mask_of(b"&");
    t[Transform::JsDecode as usize] = mask_of(b"\\");
    t[Transform::CssDecode as usize] = mask_of(b"\\");
    t[Transform::Utf8ToUnicode as usize] = mask_range([0; 4], 0x80, 0xff);
    t[Transform::RemoveNulls as usize] = mask_of(b"\0");
    t[Transform::RemoveWhitespace as usize] = mask_of(SPACE_NBSP);
    t[Transform::CompressWhitespace as usize] = mask_of(SPACE_NBSP);
    t[Transform::ReplaceComments as usize] = mask_of(b"*");
    t[Transform::NormalizePath as usize] = mask_of(b"/.");
    t[Transform::NormalizePathWin as usize] = mask_of(b"/\\.");
    t[Transform::CmdLine as usize] = mask_range(mask_of(b"\"'\\^,;\t\r\n "), b'A', b'Z');
    t[Transform::Base64Decode as usize] = [u64::MAX; 4];
    t[Transform::EscapeSeqDecode as usize] = mask_of(b"\\");
    t[Transform::RemoveCommentsChar as usize] = mask_of(b"#-*");
    t
};

/// The transforms (bit `1 << t`) that leave `v` unchanged because it lacks their trigger bytes.
fn untriggered(v: &[u8]) -> u32 {
    let mut present = [0u64; 4];
    for &b in v {
        present[usize::from(b >> 6)] |= 1 << (b & 63);
    }
    let mut same = 0u32;
    for (i, t) in TRIGGERS.iter().enumerate() {
        if (t[0] & present[0]) | (t[1] & present[1]) | (t[2] & present[2]) | (t[3] & present[3])
            == 0
        {
            same |= 1 << i;
        }
    }
    same
}

impl ChainMemo {
    /// Stored chain outputs are kept under this many bytes, or eight times the input when that
    /// is more.
    pub(crate) const MAX_STORED: usize = 64 * 1024;
    /// Values up to this length are classified by their bytes ([`untriggered`]) once, which
    /// settles most transforms without running them; longer values use each transform's own
    /// (vectorized) shortcut, which is cheaper than a byte-by-byte pass over a long value.
    const CLASSIFY_MAX_LEN: usize = 128;

    /// Forgets every state, for a new input value.
    pub(crate) fn start(&mut self) {
        self.states.clear();
        self.states.push(State {
            start: 0,
            end: 0,
            same: 0,
            classified: false,
            case_of_input: true,
        });
        self.next.clear();
        self.next.resize(Transform::ALL.len(), 0);
        self.arena.clear();
    }

    /// The value of `state` (`input` for state 0).
    pub(crate) fn value<'a>(&'a self, state: u32, input: &'a [u8]) -> &'a [u8] {
        if state == 0 {
            input
        } else {
            let s = self.states[state as usize];
            &self.arena[s.start as usize..s.end as usize]
        }
    }

    /// Applies `chain` to `input`: the final state and the bytes the transforms read.
    pub(crate) fn apply(&mut self, chain: &[Transform], input: &[u8]) -> (u32, u64) {
        if self.states.is_empty() {
            self.start();
        }
        let mut cur = 0u32;
        let mut read: u64 = 0;
        for &t in chain {
            let len = self.value(cur, input).len();
            read = read.saturating_add(len as u64);
            let bit = 1u32 << (t as u32);
            if self.states[cur as usize].same & bit != 0 {
                continue;
            }
            let to = self.next[cur as usize * Transform::ALL.len() + t as usize];
            if to != 0 {
                cur = to;
                continue;
            }
            if !self.states[cur as usize].classified && len <= Self::CLASSIFY_MAX_LEN {
                let same = untriggered(self.value(cur, input));
                let s = &mut self.states[cur as usize];
                s.same |= same;
                s.classified = true;
                if s.same & bit != 0 {
                    continue;
                }
            }
            let mut tmp = std::mem::take(&mut self.tmp);
            let changed = t.apply(self.value(cur, input), &mut tmp);
            if changed {
                debug_assert!(tmp.len() <= t.max_output_len(len));
                if self.arena.len() + tmp.len()
                    > Self::MAX_STORED.max(input.len().saturating_mul(8))
                {
                    let same = self.states[0].same;
                    let keep = (cur != 0).then(|| self.value(cur, input).to_vec());
                    self.start();
                    self.epoch = self.epoch.wrapping_add(1);
                    self.states[0].same = same;
                    if let Some(v) = keep {
                        cur = self.push(&v, input, None);
                    }
                }
                let to = self.push(&tmp, input, Some((cur, t)));
                cur = to;
            } else {
                self.states[cur as usize].same |= bit;
            }
            self.tmp = tmp;
        }
        (cur, read)
    }

    /// True when the value of `state` equals the input up to ASCII case: an ASCII
    /// case-insensitive search finds the same matches in both.
    pub(crate) fn case_of_input(&self, state: u32) -> bool {
        self.states[state as usize].case_of_input
    }

    fn push(&mut self, v: &[u8], input: &[u8], from: Option<(u32, Transform)>) -> u32 {
        let start = self.arena.len() as u32;
        self.arena.extend_from_slice(v);
        self.states.push(State {
            start,
            end: self.arena.len() as u32,
            same: 0,
            classified: false,
            case_of_input: v.eq_ignore_ascii_case(input),
        });
        let id = (self.states.len() - 1) as u32;
        self.next
            .resize(self.states.len() * Transform::ALL.len(), 0);
        if let Some((f, t)) = from {
            self.next[f as usize * Transform::ALL.len() + t as usize] = id;
        }
        id
    }
}

#[derive(Clone, Copy)]
enum Loc {
    Input,
    A,
    B,
}

/// Applies `chain` starting from the value at `loc` (`input` or buffer `a`), with `read`
/// bytes already counted.
fn run_chain<'a>(
    chain: &[Transform],
    input: &'a [u8],
    bufs: &'a mut TransformBuffers,
    mut loc: Loc,
    mut read: u64,
) -> (&'a [u8], u64) {
    let TransformBuffers { a, b } = bufs;
    for t in chain {
        let (src, dst, next): (&[u8], &mut Vec<u8>, Loc) = match loc {
            Loc::Input => (input, &mut *a, Loc::A),
            Loc::A => (a.as_slice(), &mut *b, Loc::B),
            Loc::B => (b.as_slice(), &mut *a, Loc::A),
        };
        read = read.saturating_add(src.len() as u64);
        if t.apply(src, dst) {
            debug_assert!(dst.len() <= t.max_output_len(src.len()));
            loc = next;
        }
    }
    let out = match loc {
        Loc::Input => input,
        Loc::A => a.as_slice(),
        Loc::B => b.as_slice(),
    };
    (out, read)
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn is_space_nbsp(b: u8) -> bool {
    is_space(b) || b == 0xA0
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn x2c(hi: u8, lo: u8) -> u8 {
    (hexval(hi).unwrap_or(0) << 4) | hexval(lo).unwrap_or(0)
}

fn is_f(b: u8) -> bool {
    b == b'f' || b == b'F'
}

fn full_width(low: u8, h1: u8, h2: u8) -> u8 {
    if low > 0x00 && low < 0x5f && is_f(h1) && is_f(h2) {
        low + 0x20
    } else {
        low
    }
}

/// The byte ModSecurity's `urlDecodeUni` gives for `%uHHHH` with code point `cp`: the code
/// page 20127 best-fit byte when listed, otherwise the low byte with the full-width rule.
fn uni_byte(cp: u16) -> u8 {
    match best_fit::BEST_FIT_20127.binary_search_by_key(&cp, |(c, _)| *c) {
        Ok(i) => best_fit::BEST_FIT_20127[i].1,
        Err(_) => {
            let low = (cp & 0xFF) as u8;
            if low > 0x00 && low < 0x5f && cp >> 8 == 0xFF {
                low + 0x20
            } else {
                low
            }
        }
    }
}

fn hex4(d: &[u8]) -> u16 {
    d.iter().fold(0u16, |acc, b| {
        (acc << 4) | u16::from(hexval(*b).unwrap_or(0))
    })
}

fn url_decode(input: &[u8], uni: bool, out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        let c = input[i];
        if c == b'%' {
            if uni && i + 1 < n && (input[i + 1] == b'u' || input[i + 1] == b'U') {
                if i + 5 < n && input[i + 2..i + 6].iter().all(|b| is_hex(*b)) {
                    out.push(uni_byte(hex4(&input[i + 2..i + 6])));
                    i += 6;
                } else {
                    out.push(input[i]);
                    out.push(input[i + 1]);
                    i += 2;
                }
            } else if i + 2 < n && is_hex(input[i + 1]) && is_hex(input[i + 2]) {
                out.push(x2c(input[i + 1], input[i + 2]));
                i += 3;
            } else {
                out.push(b'%');
                i += 1;
            }
        } else {
            out.push(if c == b'+' { b' ' } else { c });
            i += 1;
        }
    }
}

fn strtol_byte(digits: &[u8], radix: u32) -> u8 {
    let mut v: u64 = 0;
    for d in digits {
        let x = u64::from(hexval(*d).unwrap_or(0));
        v = match v
            .checked_mul(u64::from(radix))
            .and_then(|m| m.checked_add(x))
        {
            Some(nv) if nv <= i64::MAX as u64 => nv,
            _ => return 0xFF,
        };
    }
    (v & 0xFF) as u8
}

fn html_entity_decode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        let mut copy = 1usize;
        if input[i] == b'&' && i + 1 < n {
            let mut j = i + 1;
            if input[j] == b'#' {
                copy += 1;
                if j + 1 < n {
                    j += 1;
                    if input[j] == b'x' || input[j] == b'X' {
                        copy += 1;
                        if j + 1 < n {
                            j += 1;
                            let k = j;
                            while j < n && is_hex(input[j]) {
                                j += 1;
                            }
                            if j > k {
                                out.push(strtol_byte(&input[k..j], 16));
                                i = if j < n && input[j] == b';' { j + 1 } else { j };
                                continue;
                            }
                        }
                    } else {
                        let k = j;
                        while j < n && input[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j > k {
                            out.push(strtol_byte(&input[k..j], 10));
                            i = if j < n && input[j] == b';' { j + 1 } else { j };
                            continue;
                        }
                    }
                }
            } else {
                let k = j;
                while j < n && input[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j > k {
                    let name = &input[k..j];
                    let decoded = if name.eq_ignore_ascii_case(b"quot") {
                        Some(b'"')
                    } else if name.eq_ignore_ascii_case(b"amp") {
                        Some(b'&')
                    } else if name.eq_ignore_ascii_case(b"lt") {
                        Some(b'<')
                    } else if name.eq_ignore_ascii_case(b"gt") {
                        Some(b'>')
                    } else if name.eq_ignore_ascii_case(b"nbsp") {
                        Some(0xA0)
                    } else {
                        None
                    };
                    match decoded {
                        Some(b) => {
                            out.push(b);
                            i = if j < n && input[j] == b';' { j + 1 } else { j };
                            continue;
                        }
                        None => copy = j - k + 1,
                    }
                }
            }
        }
        let end = (i + copy).min(n);
        out.extend_from_slice(&input[i..end]);
        i = end;
    }
}

fn is_odigit(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

fn js_decode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if i + 5 < n && input[i + 1] == b'u' && input[i + 2..i + 6].iter().all(|b| is_hex(*b)) {
            let low = x2c(input[i + 4], input[i + 5]);
            out.push(full_width(low, input[i + 2], input[i + 3]));
            i += 6;
        } else if i + 3 < n && input[i + 1] == b'x' && is_hex(input[i + 2]) && is_hex(input[i + 3])
        {
            out.push(x2c(input[i + 2], input[i + 3]));
            i += 4;
        } else if i + 1 < n && is_odigit(input[i + 1]) {
            let mut j = 0usize;
            while i + 1 + j < n && j < 3 && is_odigit(input[i + 1 + j]) {
                j += 1;
            }
            if j == 3 && input[i + 1] > b'3' {
                j = 2;
            }
            let v = input[i + 1..i + 1 + j]
                .iter()
                .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            out.push((v & 0xFF) as u8);
            i += 1 + j;
        } else if i + 1 < n {
            let c = match input[i + 1] {
                b'a' => 0x07,
                b'b' => 0x08,
                b'f' => 0x0C,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 0x0B,
                other => other,
            };
            out.push(c);
            i += 2;
        } else {
            out.extend_from_slice(&input[i..]);
            i = n;
        }
    }
}

fn css_decode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if i + 1 >= n {
            i += 1;
            continue;
        }
        i += 1;
        let mut j = 0usize;
        while j < 6 && i + j < n && is_hex(input[i + j]) {
            j += 1;
        }
        if j > 0 {
            let mut fullcheck = false;
            let mut b = if j == 1 {
                hexval(input[i]).unwrap_or(0)
            } else {
                x2c(input[i + j - 2], input[i + j - 1])
            };
            match j {
                4 => fullcheck = true,
                5 => fullcheck = input[i] == b'0',
                6 => fullcheck = input[i] == b'0' && input[i + 1] == b'0',
                _ => {}
            }
            if fullcheck {
                b = full_width(b, input[i + j - 4], input[i + j - 3]);
            }
            out.push(b);
            if i + j < n && is_space(input[i + j]) {
                j += 1;
            }
            i += j;
        } else if input[i] == b'\n' {
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
}

fn push_hex(out: &mut Vec<u8>, v: u32, min_digits: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 8];
    let mut len = 0;
    let mut x = v;
    loop {
        digits[len] = HEX[(x & 0xF) as usize];
        len += 1;
        x >>= 4;
        if x == 0 || len == digits.len() {
            break;
        }
    }
    for _ in len..min_digits {
        out.push(b'0');
    }
    for k in (0..len).rev() {
        out.push(digits[k]);
    }
}

fn is_cont(b: u8) -> bool {
    b & 0xC0 == 0x80
}

fn utf8_to_unicode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        let c = input[i];
        if c < 0x80 {
            out.push(c);
            i += 1;
            continue;
        }
        let decoded = if c & 0xE0 == 0xC0 {
            if i + 1 < n && is_cont(input[i + 1]) {
                let cp = (u32::from(c & 0x1F) << 6) | u32::from(input[i + 1] & 0x3F);
                (cp >= 0x80).then_some((cp, 2))
            } else {
                None
            }
        } else if c & 0xF0 == 0xE0 {
            if i + 2 < n && is_cont(input[i + 1]) && is_cont(input[i + 2]) {
                let cp = (u32::from(c & 0x0F) << 12)
                    | (u32::from(input[i + 1] & 0x3F) << 6)
                    | u32::from(input[i + 2] & 0x3F);
                (cp >= 0x800 && !(0xD800..=0xDFFF).contains(&cp)).then_some((cp, 3))
            } else {
                None
            }
        } else if c & 0xF8 == 0xF0 {
            if i + 3 < n && input[i + 1..i + 4].iter().all(|b| is_cont(*b)) {
                let cp = (u32::from(c & 0x07) << 18)
                    | (u32::from(input[i + 1] & 0x3F) << 12)
                    | (u32::from(input[i + 2] & 0x3F) << 6)
                    | u32::from(input[i + 3] & 0x3F);
                ((0x1_0000..=0x10_FFFF).contains(&cp)).then_some((cp, 4))
            } else {
                None
            }
        } else {
            None
        };
        match decoded {
            Some((cp, 2)) => {
                out.push(b'%');
                push_hex(out, u32::from(uni_byte(cp as u16)), 2);
                i += 2;
            }
            Some((cp, len)) => {
                out.extend_from_slice(b"%u");
                push_hex(out, cp, 4);
                i += len;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
}

fn needs_compress(input: &[u8]) -> bool {
    let mut prev_space = false;
    for &b in input {
        if is_space_nbsp(b) {
            if prev_space || b != b' ' {
                return true;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    false
}

fn compress_whitespace(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut in_ws = false;
    for &b in input {
        if is_space_nbsp(b) {
            if !in_ws {
                out.push(b' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            out.push(b);
        }
    }
}

fn replace_comments(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    let mut in_comment = false;
    while i < n {
        if !in_comment {
            if input[i] == b'/' && i + 1 < n && input[i + 1] == b'*' {
                in_comment = true;
                i += 2;
            } else {
                out.push(input[i]);
                i += 1;
            }
        } else if input[i] == b'*' && i + 1 < n && input[i + 1] == b'/' {
            in_comment = false;
            i += 2;
            out.push(b' ');
        } else {
            i += 1;
        }
    }
    if in_comment {
        out.push(b' ');
    }
}

fn clean_path(path: &[u8], win: bool, out: &mut Vec<u8>) {
    let at = |i: usize| -> u8 {
        let b = path[i];
        if win && b == b'\\' { b'/' } else { b }
    };
    out.clear();
    let n = path.len();
    let rooted = n > 0 && at(0) == b'/';
    let mut r = 0usize;
    let mut dotdot = 0usize;
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if at(r) == b'/' || (at(r) == b'.' && (r + 1 == n || at(r + 1) == b'/')) {
            r += 1;
        } else if at(r) == b'.'
            && r + 1 < n
            && at(r + 1) == b'.'
            && (r + 2 == n || at(r + 2) == b'/')
        {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && at(r) != b'/' {
                out.push(at(r));
                r += 1;
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
}

fn normalize_path(input: &[u8], win: bool, out: &mut Vec<u8>) -> bool {
    // Without a separator the path is one segment, which `clean_path` copies unless it is
    // `.` (which becomes empty).
    let has_sep = if win {
        memchr::memchr2(b'/', b'\\', input).is_some()
    } else {
        memchr::memchr(b'/', input).is_some()
    };
    if input.is_empty() || (!has_sep && input != b".") {
        return false;
    }
    normalize_path_full(input, win, out)
}

/// [`normalize_path`] without the shortcut for inputs without a separator.
fn normalize_path_full(input: &[u8], win: bool, out: &mut Vec<u8>) -> bool {
    if input.is_empty() {
        return false;
    }
    clean_path(input, win, out);
    if out.as_slice() == b"." {
        out.clear();
    } else if (matches!(input.last(), Some(b'/')) || (win && input.last() == Some(&b'\\')))
        && out.as_slice() != b"/"
    {
        out.push(b'/');
    }
    true
}

/// True when [`cmd_line`] would return `input` unchanged: no byte it removes, lowercases or
/// turns into a space, no run of two spaces, and no space before `/` or `(`.
fn cmd_line_is_identity(input: &[u8]) -> bool {
    let mut space = false;
    for &a in input {
        match a {
            b'"' | b'\'' | b'\\' | b'^' | b',' | b';' | b'\t' | b'\r' | b'\n' | b'A'..=b'Z' => {
                return false;
            }
            b' ' => {
                if space {
                    return false;
                }
                space = true;
            }
            b'/' | b'(' => {
                if space {
                    return false;
                }
            }
            _ => space = false,
        }
    }
    true
}

fn cmd_line(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut space = false;
    for &a in input {
        match a {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    out.push(b' ');
                    space = true;
                }
            }
            b'/' | b'(' => {
                if space {
                    out.pop();
                }
                space = false;
                out.push(a);
            }
            _ => {
                out.push(a.to_ascii_lowercase());
                space = false;
            }
        }
    }
}

fn b64val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut n = 0u32;
    let mut x = 0u32;
    for &c in input {
        if c == b'\r' || c == b'\n' {
            continue;
        }
        let Some(v) = b64val(c) else { break };
        x = (x << 6) | v;
        n += 1;
        if n == 4 {
            out.push((x >> 16) as u8);
            out.push((x >> 8) as u8);
            out.push(x as u8);
            n = 0;
            x = 0;
        }
    }
    if n == 2 {
        x <<= 12;
        out.push((x >> 16) as u8);
    } else if n == 3 {
        x <<= 6;
        out.push((x >> 16) as u8);
        out.push((x >> 8) as u8);
    }
}

fn escape_seq_decode(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        if input[i] != b'\\' || i + 1 >= n {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let simple = match input[i + 1] {
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b'f' => Some(0x0C),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(0x0B),
            b'\\' => Some(b'\\'),
            b'?' => Some(b'?'),
            b'\'' => Some(b'\''),
            b'"' => Some(b'"'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            i += 2;
        } else if (input[i + 1] == b'x' || input[i + 1] == b'X')
            && i + 3 < n
            && is_hex(input[i + 2])
            && is_hex(input[i + 3])
        {
            out.push(x2c(input[i + 2], input[i + 3]));
            i += 4;
        } else if is_odigit(input[i + 1]) {
            let mut j = 0usize;
            while i + 1 + j < n && j < 3 && is_odigit(input[i + 1 + j]) {
                j += 1;
            }
            let v = input[i + 1..i + 1 + j]
                .iter()
                .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            out.push((v & 0xFF) as u8);
            i += 1 + j;
        } else {
            out.push(input[i + 1]);
            i += 2;
        }
    }
}

/// True when [`remove_comments_char`] removes something: a `#`, or `--`, `/*` or `*/` (`<!--`
/// and `-->` contain `--`).
fn removes_comment_chars(input: &[u8]) -> bool {
    let mut prev = 0u8;
    for &b in input {
        if b == b'#' || matches!((prev, b), (b'-', b'-') | (b'/', b'*') | (b'*', b'/')) {
            return true;
        }
        prev = b;
    }
    false
}

fn remove_comments_char(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let n = input.len();
    let mut i = 0;
    while i < n {
        let rest = &input[i..];
        let skip = if rest.starts_with(b"/*") || rest.starts_with(b"*/") {
            2
        } else if rest.starts_with(b"<!--") {
            4
        } else if rest.starts_with(b"-->") {
            3
        } else if rest.starts_with(b"--") {
            2
        } else if rest[0] == b'#' {
            1
        } else {
            0
        };
        if skip == 0 {
            out.push(rest[0]);
            i += 1;
        } else {
            i += skip;
        }
    }
}

mod best_fit;

#[cfg(test)]
mod tests;
