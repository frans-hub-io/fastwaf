//! Streaming JSON tokenizer (ADR-16, FW-R30, FW-R31).
//!
//! The tokenizer is a byte-level state machine fed with body chunks as they arrive; the result
//! does not depend on where the chunks are split. It never builds a tree: it emits [`Event`]s
//! to a [`JsonSink`]. Strings and numbers are buffered whole, up to their limits. It enforces
//! RFC 8259 syntax with strict UTF-8 (no BOM, no lone surrogates, no control characters in
//! strings), rejects duplicate keys in an object (compared after unescaping), and checks depth,
//! keys per object, array length, string bytes, number bytes and total bytes. Work is linear in
//! the input; memory is bounded by the limits (open objects keep their keys for the duplicate
//! check: at most depth × keys-per-object keys).
//!
//! With [`JsonTokenizer::with_case_variant_keys`], keys of one object that are equal under
//! simple case folding (`role`, `Role`, `ROLE`; also `ſ` and `s`, `K` (Kelvin sign) and `k`, as
//! decoders with case-insensitive field matching fold them) are recorded without failing the
//! document ([`JsonTokenizer::case_variant_key`]); the caller decides what that means.

use std::collections::HashMap;
use std::collections::hash_map::{Entry, RandomState};
use std::hash::BuildHasher;

/// `text` with JSON string escapes decoded, or `None` when it has none. Lenient: `\"`, `\\`,
/// `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX` (a surrogate pair as one character, a lone
/// surrogate as U+FFFD) are decoded wherever they appear, inside or outside JSON strings;
/// any other backslash stays as written.
pub fn unescaped(text: &[u8]) -> Option<Vec<u8>> {
    fn hex4(b: &[u8]) -> Option<u32> {
        let s = std::str::from_utf8(b.get(..4)?).ok()?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(s, 16).ok()
    }
    let first = memchr::memchr(b'\\', text)?;
    let mut out = Vec::with_capacity(text.len());
    out.extend_from_slice(&text[..first]);
    let mut i = first;
    let mut changed = false;
    while i < text.len() {
        let b = text[i];
        if b != b'\\' || i + 1 >= text.len() {
            out.push(b);
            i += 1;
            continue;
        }
        let simple = match text[i + 1] {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            i += 2;
            changed = true;
            continue;
        }
        let Some(hi) = (text[i + 1] == b'u')
            .then(|| hex4(&text[i + 2..]))
            .flatten()
        else {
            out.push(b);
            i += 1;
            continue;
        };
        i += 6;
        changed = true;
        let mut cp = hi;
        if (0xd800..0xdc00).contains(&hi)
            && text.get(i..i + 2) == Some(b"\\u")
            && let Some(lo) = hex4(&text[i + 2..])
            && (0xdc00..0xe000).contains(&lo)
        {
            cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
            i += 6;
        }
        let c = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut tmp = [0_u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
    }
    changed.then_some(out)
}

/// Tokenizer limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonLimits {
    /// Largest container nesting depth (`{}` has depth 1).
    pub max_depth: u32,
    /// Keys per object.
    pub max_keys_per_object: u32,
    /// Elements per array.
    pub max_array_length: u32,
    /// Bytes of one decoded string or key.
    pub max_string_bytes: u64,
    /// Bytes of one number.
    pub max_number_bytes: u32,
    /// Bytes of the whole document.
    pub max_total_bytes: u64,
}

impl Default for JsonLimits {
    fn default() -> Self {
        JsonLimits {
            max_depth: 32,
            max_keys_per_object: 1000,
            max_array_length: 10_000,
            max_string_bytes: 1024 * 1024,
            max_number_bytes: 256,
            max_total_bytes: 16 * 1024 * 1024,
        }
    }
}

/// One token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// `{`.
    StartObject,
    /// `}`.
    EndObject,
    /// `[`.
    StartArray,
    /// `]`.
    EndArray,
    /// An object key (unescaped, already checked for duplicates).
    Key(&'a str),
    /// A string value (unescaped).
    String(&'a str),
    /// A number, as written.
    Number(&'a str),
    /// `true` / `false`.
    Bool(bool),
    /// `null`.
    Null,
}

/// The sink asked the tokenizer to stop (for example a validator budget ran out).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkStop;

/// Receives tokens.
pub trait JsonSink {
    /// One token; `Err` stops tokenizing with [`JsonErrorKind::Stopped`].
    fn event(&mut self, ev: Event<'_>) -> Result<(), SinkStop>;
}

/// Why a document was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JsonErrorKind {
    /// Syntax error.
    Syntax,
    /// Invalid UTF-8 in a string or a byte order mark.
    InvalidUtf8,
    /// Unknown escape or bad `\u` digits.
    InvalidEscape,
    /// Unescaped control character in a string.
    ControlCharacter,
    /// `\uD800`–`\uDFFF` not forming a pair.
    LoneSurrogate,
    /// The document ended early (or was empty).
    Truncated,
    /// The same key twice in one object.
    DuplicateKey,
    /// Nesting deeper than allowed.
    Depth,
    /// A string or key over the limit.
    StringTooLong,
    /// A number over the limit.
    NumberTooLong,
    /// An object with too many keys.
    TooManyKeys,
    /// An array with too many elements.
    ArrayTooLong,
    /// The document is larger than allowed.
    TooLarge,
    /// The sink stopped tokenizing.
    Stopped,
}

impl JsonErrorKind {
    /// True for limit errors (`limit_exceeded`); the others are `parse_error`.
    pub fn is_limit(self) -> bool {
        matches!(
            self,
            JsonErrorKind::Depth
                | JsonErrorKind::StringTooLong
                | JsonErrorKind::NumberTooLong
                | JsonErrorKind::TooManyKeys
                | JsonErrorKind::ArrayTooLong
                | JsonErrorKind::TooLarge
        )
    }

    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            JsonErrorKind::Syntax => "json.syntax",
            JsonErrorKind::InvalidUtf8 => "json.invalidUtf8",
            JsonErrorKind::InvalidEscape => "json.invalidEscape",
            JsonErrorKind::ControlCharacter => "json.controlCharacter",
            JsonErrorKind::LoneSurrogate => "json.loneSurrogate",
            JsonErrorKind::Truncated => "json.truncated",
            JsonErrorKind::DuplicateKey => "json.duplicateKey",
            JsonErrorKind::Depth => "json.depth",
            JsonErrorKind::StringTooLong => "json.stringTooLong",
            JsonErrorKind::NumberTooLong => "json.numberTooLong",
            JsonErrorKind::TooManyKeys => "json.tooManyKeys",
            JsonErrorKind::ArrayTooLong => "json.arrayTooLong",
            JsonErrorKind::TooLarge => "json.tooLarge",
            JsonErrorKind::Stopped => "json.stopped",
        }
    }
}

/// A rejected document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// Why.
    pub kind: JsonErrorKind,
    /// Byte offset in the document where it was detected.
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Num {
    Minus,
    Zero,
    Int,
    Dot,
    Frac,
    E,
    ESign,
    Exp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Value,
    ArrFirst,
    ArrNext,
    ObjFirst,
    ObjKey,
    Colon,
    ObjNext,
    Done,
    Str,
    Esc,
    Uni { n: u8, acc: u32 },
    LowBackslash { high: u32 },
    LowU { high: u32 },
    LowUni { high: u32, n: u8, acc: u32 },
    Num(Num),
    Lit { word: u8, pos: u8 },
    Failed(JsonErrorKind),
}

const WORDS: [&[u8]; 3] = [b"true", b"false", b"null"];

struct Frame {
    object: bool,
    count: u32,
    keys: FrameKeys,
    folded: FrameKeys,
}

/// Where one object's keys start in a [`KeyStore`], and its hash index once it is large.
struct FrameKeys {
    span: u32,
    byte: u32,
    index: Option<HashMap<u64, u32>>,
}

/// The keys of every open object, stacked without one allocation per key: key bytes in one
/// buffer and their spans in another; a closed object truncates both. An object's first
/// [`KeyStore::LINEAR_MAX`] keys are found by comparing bytes; beyond that a per-object index
/// keyed by a randomly seeded hash finds them (spans with an equal hash are chained, so
/// collisions are compared byte for byte).
#[derive(Default)]
struct KeyStore {
    bytes: Vec<u8>,
    spans: Vec<(u32, u32)>,
    chain: Vec<u32>,
    hasher: RandomState,
}

impl KeyStore {
    const LINEAR_MAX: usize = 16;
    const NONE: u32 = u32::MAX;

    fn open(&self) -> FrameKeys {
        FrameKeys {
            span: self.spans.len() as u32,
            byte: self.bytes.len() as u32,
            index: None,
        }
    }

    fn close(&mut self, f: &FrameKeys) {
        self.spans.truncate(f.span as usize);
        self.chain.truncate(f.span as usize);
        self.bytes.truncate(f.byte as usize);
    }

    fn key(&self, i: u32) -> &[u8] {
        let (a, b) = self.spans[i as usize];
        &self.bytes[a as usize..b as usize]
    }

    /// Adds the key `bytes[at..]` (already appended to the buffer) to the object `f`; returns
    /// false, and removes it again, when the object already has it.
    fn insert_last(&mut self, f: &mut FrameKeys, at: usize) -> bool {
        let new = self.spans.len() as u32;
        let n = new - f.span;
        let found = {
            let key = &self.bytes[at..];
            match &f.index {
                None => (f.span..new).any(|i| self.key(i) == key),
                Some(index) => {
                    let mut j = index
                        .get(&self.hasher.hash_one(key))
                        .copied()
                        .unwrap_or(Self::NONE);
                    let mut hit = false;
                    while j != Self::NONE {
                        if self.key(j) == key {
                            hit = true;
                            break;
                        }
                        j = self.chain[j as usize];
                    }
                    hit
                }
            }
        };
        if found {
            self.bytes.truncate(at);
            return false;
        }
        self.spans.push((at as u32, self.bytes.len() as u32));
        self.chain.push(Self::NONE);
        if f.index.is_none() && n as usize >= Self::LINEAR_MAX {
            let mut index = HashMap::with_capacity(2 * Self::LINEAR_MAX);
            for i in f.span..=new {
                self.link(&mut index, i);
            }
            f.index = Some(index);
        } else if let Some(mut index) = f.index.take() {
            self.link(&mut index, new);
            f.index = Some(index);
        }
        true
    }

    fn link(&mut self, index: &mut HashMap<u64, u32>, i: u32) {
        let h = self.hasher.hash_one(self.key(i));
        match index.entry(h) {
            Entry::Occupied(mut e) => {
                self.chain[i as usize] = *e.get();
                *e.get_mut() = i;
            }
            Entry::Vacant(e) => {
                e.insert(i);
            }
        }
    }

    /// Adds `key` to the object `f`; false when it already has it.
    fn insert(&mut self, f: &mut FrameKeys, key: &[u8]) -> bool {
        let at = self.bytes.len();
        self.bytes.extend_from_slice(key);
        self.insert_last(f, at)
    }

    /// Adds the case folding of `key` (see [`fold_key_into`]) to the object `f`; false when
    /// it already has it.
    fn insert_folded(&mut self, f: &mut FrameKeys, key: &str) -> bool {
        let at = self.bytes.len();
        if key.is_ascii() {
            self.bytes
                .extend(key.bytes().map(|b| b.to_ascii_lowercase()));
        } else {
            fold_key_into(key, &mut self.bytes);
        }
        self.insert_last(f, at)
    }
}

/// Simple case folding of a key: each character mapped to the lowercase of its single-character
/// uppercase form (so `ſ` folds to `s` and the Kelvin sign to `k`), or to its lowercase form when
/// the uppercase form is not one character. For ASCII this is ASCII lowercase.
fn fold_key_into(key: &str, out: &mut Vec<u8>) {
    let mut buf = [0u8; 4];
    for c in key.chars() {
        let mut up = c.to_uppercase();
        let lower: &mut dyn Iterator<Item = char> = match (up.next(), up.next()) {
            (Some(u), None) => &mut u.to_lowercase(),
            _ => &mut c.to_lowercase(),
        };
        for l in lower {
            out.extend_from_slice(l.encode_utf8(&mut buf).as_bytes());
        }
    }
}

/// Incremental tokenizer for one document.
pub struct JsonTokenizer {
    limits: JsonLimits,
    state: State,
    stack: Vec<Frame>,
    keys: KeyStore,
    folded: KeyStore,
    buf: Vec<u8>,
    str_is_key: bool,
    offset: u64,
    case_fold: bool,
    case_variant: Option<u64>,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn hex(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

impl JsonTokenizer {
    /// A tokenizer with these limits.
    pub fn new(limits: JsonLimits) -> Self {
        JsonTokenizer {
            limits,
            state: State::Value,
            stack: Vec::new(),
            keys: KeyStore::default(),
            folded: KeyStore::default(),
            buf: Vec::new(),
            str_is_key: false,
            offset: 0,
            case_fold: false,
            case_variant: None,
        }
    }

    /// Also records keys of one object that are equal under case folding (see the module
    /// docs); read the result with [`JsonTokenizer::case_variant_key`].
    pub fn with_case_variant_keys(mut self, on: bool) -> Self {
        self.case_fold = on;
        self
    }

    /// Offset of the first key that equals an earlier key of the same object under case
    /// folding (only with [`JsonTokenizer::with_case_variant_keys`]).
    pub fn case_variant_key(&self) -> Option<u64> {
        self.case_variant
    }

    /// Bytes consumed so far.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The decoded part of a string value that the input ended inside (not a key), for
    /// inspecting a body the gateway cut short.
    pub fn unfinished_string(&self) -> Option<&[u8]> {
        let in_string = matches!(
            self.state,
            State::Str
                | State::Esc
                | State::Uni { .. }
                | State::LowBackslash { .. }
                | State::LowU { .. }
                | State::LowUni { .. }
        );
        (in_string && !self.str_is_key && !self.buf.is_empty()).then_some(self.buf.as_slice())
    }

    fn fail(&mut self, kind: JsonErrorKind, at: u64) -> JsonError {
        self.state = State::Failed(kind);
        JsonError { kind, offset: at }
    }

    /// Feeds the next chunk.
    pub fn feed(&mut self, chunk: &[u8], sink: &mut dyn JsonSink) -> Result<(), JsonError> {
        if let State::Failed(kind) = self.state {
            return Err(JsonError {
                kind,
                offset: self.offset,
            });
        }
        let base = self.offset;
        if base.saturating_add(chunk.len() as u64) > self.limits.max_total_bytes {
            let at = self.limits.max_total_bytes;
            return Err(self.fail(JsonErrorKind::TooLarge, at));
        }
        let r = self.run(chunk, sink, base);
        self.offset = base + chunk.len() as u64;
        r
    }

    /// Ends the document.
    pub fn finish(&mut self, sink: &mut dyn JsonSink) -> Result<(), JsonError> {
        let at = self.offset;
        match self.state {
            State::Failed(kind) => Err(JsonError { kind, offset: at }),
            State::Done => Ok(()),
            State::Num(n) if self.stack.is_empty() => {
                if matches!(n, Num::Zero | Num::Int | Num::Frac | Num::Exp) {
                    self.emit_number(sink, at)?;
                    self.state = State::Done;
                    Ok(())
                } else {
                    Err(self.fail(JsonErrorKind::Truncated, at))
                }
            }
            _ => Err(self.fail(JsonErrorKind::Truncated, at)),
        }
    }

    fn emit(&mut self, sink: &mut dyn JsonSink, ev: Event<'_>, at: u64) -> Result<(), JsonError> {
        if sink.event(ev).is_err() {
            return Err(self.fail(JsonErrorKind::Stopped, at));
        }
        Ok(())
    }

    fn emit_number(&mut self, sink: &mut dyn JsonSink, at: u64) -> Result<(), JsonError> {
        let r = match std::str::from_utf8(&self.buf) {
            Ok(s) => sink.event(Event::Number(s)),
            Err(_) => return Err(self.fail(JsonErrorKind::Syntax, at)),
        };
        if r.is_err() {
            return Err(self.fail(JsonErrorKind::Stopped, at));
        }
        Ok(())
    }

    fn after_value(&mut self) {
        self.state = match self.stack.last() {
            None => State::Done,
            Some(f) if f.object => State::ObjNext,
            Some(_) => State::ArrNext,
        };
    }

    fn begin_value(&mut self, b: u8, sink: &mut dyn JsonSink, at: u64) -> Result<(), JsonError> {
        if let Some(top) = self.stack.last_mut()
            && !top.object
        {
            top.count += 1;
            if top.count > self.limits.max_array_length {
                return Err(self.fail(JsonErrorKind::ArrayTooLong, at));
            }
        }
        match b {
            b'{' | b'[' => {
                if self.stack.len() >= self.limits.max_depth as usize {
                    return Err(self.fail(JsonErrorKind::Depth, at));
                }
                let object = b == b'{';
                let keys = self.keys.open();
                let folded = self.folded.open();
                self.stack.push(Frame {
                    object,
                    count: 0,
                    keys,
                    folded,
                });
                if object {
                    self.emit(sink, Event::StartObject, at)?;
                    self.state = State::ObjFirst;
                } else {
                    self.emit(sink, Event::StartArray, at)?;
                    self.state = State::ArrFirst;
                }
            }
            b'"' => {
                self.buf.clear();
                self.str_is_key = false;
                self.state = State::Str;
            }
            b'-' => {
                self.buf.clear();
                self.buf.push(b);
                self.state = State::Num(Num::Minus);
            }
            b'0' => {
                self.buf.clear();
                self.buf.push(b);
                self.state = State::Num(Num::Zero);
            }
            b'1'..=b'9' => {
                self.buf.clear();
                self.buf.push(b);
                self.state = State::Num(Num::Int);
            }
            b't' => self.state = State::Lit { word: 0, pos: 1 },
            b'f' => self.state = State::Lit { word: 1, pos: 1 },
            b'n' => self.state = State::Lit { word: 2, pos: 1 },
            0xEF if at == 0 => return Err(self.fail(JsonErrorKind::InvalidUtf8, at)),
            _ => return Err(self.fail(JsonErrorKind::Syntax, at)),
        }
        Ok(())
    }

    fn end_container(
        &mut self,
        object: bool,
        sink: &mut dyn JsonSink,
        at: u64,
    ) -> Result<(), JsonError> {
        if let Some(f) = self.stack.pop() {
            self.keys.close(&f.keys);
            self.folded.close(&f.folded);
        }
        let ev = if object {
            Event::EndObject
        } else {
            Event::EndArray
        };
        self.emit(sink, ev, at)?;
        self.after_value();
        Ok(())
    }

    fn end_string(&mut self, sink: &mut dyn JsonSink, at: u64) -> Result<(), JsonError> {
        let Ok(text) = std::str::from_utf8(&self.buf) else {
            return Err(self.fail(JsonErrorKind::InvalidUtf8, at));
        };
        if self.str_is_key {
            let max_keys = self.limits.max_keys_per_object as usize;
            let Some(top) = self.stack.last_mut() else {
                return Err(self.fail(JsonErrorKind::Syntax, at));
            };
            if top.count as usize >= max_keys {
                return Err(self.fail(JsonErrorKind::TooManyKeys, at));
            }
            if !self.keys.insert(&mut top.keys, text.as_bytes()) {
                return Err(self.fail(JsonErrorKind::DuplicateKey, at));
            }
            if self.case_fold
                && !self.folded.insert_folded(&mut top.folded, text)
                && self.case_variant.is_none()
            {
                self.case_variant = Some(at);
            }
            top.count += 1;
            if sink.event(Event::Key(text)).is_err() {
                return Err(self.fail(JsonErrorKind::Stopped, at));
            }
            self.state = State::Colon;
        } else {
            let r = sink.event(Event::String(text));
            if r.is_err() {
                return Err(self.fail(JsonErrorKind::Stopped, at));
            }
            self.after_value();
        }
        Ok(())
    }

    fn push_char(&mut self, cp: u32, at: u64) -> Result<(), JsonError> {
        let Some(c) = char::from_u32(cp) else {
            return Err(self.fail(JsonErrorKind::LoneSurrogate, at));
        };
        let mut tmp = [0_u8; 4];
        self.buf
            .extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
        self.check_string_len(at)
    }

    fn check_string_len(&mut self, at: u64) -> Result<(), JsonError> {
        if self.buf.len() as u64 > self.limits.max_string_bytes {
            return Err(self.fail(JsonErrorKind::StringTooLong, at));
        }
        Ok(())
    }

    fn run(&mut self, chunk: &[u8], sink: &mut dyn JsonSink, base: u64) -> Result<(), JsonError> {
        let mut i = 0;
        while i < chunk.len() {
            let b = chunk[i];
            let at = base + i as u64;
            match self.state {
                State::Failed(kind) => return Err(JsonError { kind, offset: at }),
                State::Str => {
                    let rest = &chunk[i..];
                    let run = rest
                        .iter()
                        .position(|c| *c == b'"' || *c == b'\\' || *c < 0x20)
                        .unwrap_or(rest.len());
                    self.buf.extend_from_slice(&rest[..run]);
                    self.check_string_len(at)?;
                    i += run;
                    let Some(&c) = chunk.get(i) else { break };
                    let at = base + i as u64;
                    match c {
                        b'"' => self.end_string(sink, at)?,
                        b'\\' => self.state = State::Esc,
                        _ => return Err(self.fail(JsonErrorKind::ControlCharacter, at)),
                    }
                    i += 1;
                    continue;
                }
                State::Esc => {
                    let out = match b {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'/' => b'/',
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            self.state = State::Uni { n: 0, acc: 0 };
                            i += 1;
                            continue;
                        }
                        _ => return Err(self.fail(JsonErrorKind::InvalidEscape, at)),
                    };
                    self.buf.push(out);
                    self.check_string_len(at)?;
                    self.state = State::Str;
                }
                State::Uni { n, acc } => {
                    let Some(h) = hex(b) else {
                        return Err(self.fail(JsonErrorKind::InvalidEscape, at));
                    };
                    let acc = (acc << 4) | h;
                    if n < 3 {
                        self.state = State::Uni { n: n + 1, acc };
                    } else if (0xD800..=0xDBFF).contains(&acc) {
                        self.state = State::LowBackslash { high: acc };
                    } else if (0xDC00..=0xDFFF).contains(&acc) {
                        return Err(self.fail(JsonErrorKind::LoneSurrogate, at));
                    } else {
                        self.push_char(acc, at)?;
                        self.state = State::Str;
                    }
                }
                State::LowBackslash { high } => {
                    if b != b'\\' {
                        return Err(self.fail(JsonErrorKind::LoneSurrogate, at));
                    }
                    self.state = State::LowU { high };
                }
                State::LowU { high } => {
                    if b != b'u' {
                        return Err(self.fail(JsonErrorKind::LoneSurrogate, at));
                    }
                    self.state = State::LowUni { high, n: 0, acc: 0 };
                }
                State::LowUni { high, n, acc } => {
                    let Some(h) = hex(b) else {
                        return Err(self.fail(JsonErrorKind::InvalidEscape, at));
                    };
                    let acc = (acc << 4) | h;
                    if n < 3 {
                        self.state = State::LowUni {
                            high,
                            n: n + 1,
                            acc,
                        };
                    } else {
                        if !(0xDC00..=0xDFFF).contains(&acc) {
                            return Err(self.fail(JsonErrorKind::LoneSurrogate, at));
                        }
                        let cp = 0x10000 + ((high - 0xD800) << 10) + (acc - 0xDC00);
                        self.push_char(cp, at)?;
                        self.state = State::Str;
                    }
                }
                State::Num(n) => {
                    let next = match (n, b) {
                        (Num::Minus, b'0') => Some(Num::Zero),
                        (Num::Minus, b'1'..=b'9') => Some(Num::Int),
                        (Num::Int, b'0'..=b'9') => Some(Num::Int),
                        (Num::Zero | Num::Int, b'.') => Some(Num::Dot),
                        (Num::Dot | Num::Frac, b'0'..=b'9') => Some(Num::Frac),
                        (Num::Zero | Num::Int | Num::Frac, b'e' | b'E') => Some(Num::E),
                        (Num::E, b'+' | b'-') => Some(Num::ESign),
                        (Num::E | Num::ESign | Num::Exp, b'0'..=b'9') => Some(Num::Exp),
                        _ => None,
                    };
                    match next {
                        Some(n2) => {
                            self.buf.push(b);
                            if self.buf.len() > self.limits.max_number_bytes as usize {
                                return Err(self.fail(JsonErrorKind::NumberTooLong, at));
                            }
                            self.state = State::Num(n2);
                        }
                        None => {
                            if !matches!(n, Num::Zero | Num::Int | Num::Frac | Num::Exp) {
                                return Err(self.fail(JsonErrorKind::Syntax, at));
                            }
                            self.emit_number(sink, at)?;
                            self.after_value();
                            continue;
                        }
                    }
                }
                State::Lit { word, pos } => {
                    let w = WORDS[usize::from(word)];
                    if w.get(usize::from(pos)) != Some(&b) {
                        return Err(self.fail(JsonErrorKind::Syntax, at));
                    }
                    if usize::from(pos) + 1 == w.len() {
                        let ev = match word {
                            0 => Event::Bool(true),
                            1 => Event::Bool(false),
                            _ => Event::Null,
                        };
                        self.emit(sink, ev, at)?;
                        self.after_value();
                    } else {
                        self.state = State::Lit { word, pos: pos + 1 };
                    }
                }
                _ if is_ws(b) => {}
                State::Value => self.begin_value(b, sink, at)?,
                State::ArrFirst => {
                    if b == b']' {
                        self.end_container(false, sink, at)?;
                    } else {
                        self.begin_value(b, sink, at)?;
                    }
                }
                State::ArrNext => match b {
                    b',' => self.state = State::Value,
                    b']' => self.end_container(false, sink, at)?,
                    _ => return Err(self.fail(JsonErrorKind::Syntax, at)),
                },
                State::ObjFirst | State::ObjKey => match b {
                    b'"' => {
                        self.buf.clear();
                        self.str_is_key = true;
                        self.state = State::Str;
                    }
                    b'}' if self.state == State::ObjFirst => {
                        self.end_container(true, sink, at)?;
                    }
                    _ => return Err(self.fail(JsonErrorKind::Syntax, at)),
                },
                State::Colon => {
                    if b != b':' {
                        return Err(self.fail(JsonErrorKind::Syntax, at));
                    }
                    self.state = State::Value;
                }
                State::ObjNext => match b {
                    b',' => self.state = State::ObjKey,
                    b'}' => self.end_container(true, sink, at)?,
                    _ => return Err(self.fail(JsonErrorKind::Syntax, at)),
                },
                State::Done => return Err(self.fail(JsonErrorKind::Syntax, at)),
            }
            i += 1;
        }
        Ok(())
    }
}

/// Tokenizes a whole document in one call.
pub fn tokenize(doc: &[u8], limits: JsonLimits, sink: &mut dyn JsonSink) -> Result<(), JsonError> {
    let mut t = JsonTokenizer::new(limits);
    t.feed(doc, sink)?;
    t.finish(sink)
}

#[cfg(test)]
mod key_store_tests {
    use std::collections::HashSet;

    use super::{FrameKeys, KeyStore, fold_key_into};

    fn fold_reference(key: &str) -> String {
        let mut out = String::new();
        for c in key.chars() {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => out.extend(u.to_lowercase()),
                _ => out.extend(c.to_lowercase()),
            }
        }
        out
    }

    #[test]
    fn folding_matches_the_reference() {
        for k in [
            "role", "Role", "ROLE", "ſ", "S", "\u{212a}", "k", "ß", "ẞ", "İ", "ǅ", "Ω", "é",
        ] {
            let mut out = Vec::new();
            fold_key_into(k, &mut out);
            assert_eq!(
                String::from_utf8(out).expect("utf8"),
                fold_reference(k),
                "{k}"
            );
        }
    }

    #[test]
    fn nested_objects_match_hash_sets() {
        let words = [
            "a", "A", "b", "id", "ID", "Id", "role", "Role", "ſ", "s", "S", "\u{212a}", "k", "K",
            "é", "É", "ß", "ss", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "y",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _ in 0..3000 {
            let mut keys = KeyStore::default();
            let mut folded = KeyStore::default();
            let mut frames: Vec<(FrameKeys, FrameKeys, HashSet<String>, HashSet<String>)> =
                Vec::new();
            for _ in 0..200 {
                match next(10) {
                    0 if frames.len() < 4 => {
                        frames.push((keys.open(), folded.open(), HashSet::new(), HashSet::new()))
                    }
                    1 if !frames.is_empty() => {
                        let (k, f, _, _) = frames.pop().expect("frame");
                        keys.close(&k);
                        folded.close(&f);
                    }
                    _ if !frames.is_empty() => {
                        let w = if next(4) == 0 {
                            format!("{}{}", words[next(words.len())], next(40))
                        } else {
                            words[next(words.len())].to_owned()
                        };
                        let (k, f, rk, rf) = frames.last_mut().expect("frame");
                        assert_eq!(keys.insert(k, w.as_bytes()), rk.insert(w.clone()), "{w}");
                        assert_eq!(
                            folded.insert_folded(f, &w),
                            rf.insert(fold_reference(&w)),
                            "{w}"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_escapes_are_decoded_leniently() {
        let u = |s: &str| {
            super::unescaped(s.as_bytes()).map(|v| String::from_utf8_lossy(&v).into_owned())
        };
        assert_eq!(u("plain text"), None);
        assert_eq!(u(r"C:\Users\x"), None);
        assert_eq!(u(r#"a\tb\nc\/d\"e\\f"#).as_deref(), Some("a\tb\nc/d\"e\\f"));
        assert_eq!(u(r"\u0027 OR \u00271\u0027").as_deref(), Some("' OR '1'"));
        assert_eq!(u(r"\ud83d\ude00").as_deref(), Some("\u{1f600}"));
        assert_eq!(u(r"\ud83dx").as_deref(), Some("\u{fffd}x"));
        assert_eq!(u(r"\u00zz\t").as_deref(), Some("\\u00zz\t"));
        assert_eq!(u(r"\\t").as_deref(), Some("\\t"));
        assert_eq!(u("end\\").as_deref(), None);
        assert_eq!(u(r"\u12").as_deref(), None);
    }
}
