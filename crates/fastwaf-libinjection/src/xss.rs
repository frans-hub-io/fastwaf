//! XSS detector on top of the HTML5 tokenizer.
//!
//! A port of upstream `src/libinjection_xss.c`: the input is tokenized as
//! HTML in five starting contexts and flagged when it contains a dangerous
//! tag, event-handler attribute, URL attribute with a `javascript:`-like
//! scheme, `<!DOCTYPE`, or an IE conditional / XML comment.

use crate::html5::{Html5Error, Html5Flags, Html5State, Html5TokenType};
use crate::stop::{StopFn, Stopped};
use crate::xss_data::{BLACKATTR, BLACKATTREVENT, BLACKTAG};

/// Attribute classification (upstream `enum attribute`, `attribute_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttrType {
    None,
    Black,
    Url,
    Style,
    Indirect,
}

/// Named entities decoded by `html_decode_char_at` (`stripped_entities`).
const STRIPPED_ENTITIES: &[(&[u8], i32)] = &[(b"&Tab;", 9), (b"&NewLine;", 10)];

/// `gsHexDecodeMap`: hex digit value, 256 for anything else.
fn hex_decode(ch: u8) -> i32 {
    match ch {
        b'0'..=b'9' => (ch - b'0') as i32,
        b'a'..=b'f' => (ch - b'a' + 10) as i32,
        b'A'..=b'F' => (ch - b'A' + 10) as i32,
        _ => 256,
    }
}

/// `html_decode_char_at`: decodes one byte or numeric/stripped entity at the
/// start of `src`; returns the code point (or byte) and the bytes consumed.
fn html_decode_char_at(src: &[u8]) -> (i32, usize) {
    let len = src.len();
    if len == 0 {
        return (-1, 0);
    }
    let is_hex = len > 2 && (src[2] == b'x' || src[2] == b'X');
    if src[0] != b'&' || len < 3 || (is_hex && len < 4) {
        return (src[0] as i32, 1);
    }
    if src[1] != b'#' {
        for &(name, val) in STRIPPED_ENTITIES {
            if len >= name.len() && &src[..name.len()] == name {
                return (val, name.len());
            }
        }
        return (b'&' as i32, 1);
    }

    if is_hex {
        let first = hex_decode(src[3]);
        if first == 256 {
            return (b'&' as i32, 1);
        }
        let mut val = first;
        let mut i = 4;
        while i < len {
            let ch = src[i];
            if ch == b';' {
                return (val, i + 1);
            }
            let digit = hex_decode(ch);
            if digit == 256 {
                return (val, i);
            }
            val = val * 16 + digit;
            if val > 0x1000FF {
                return (b'&' as i32, 1);
            }
            i += 1;
        }
        (val, i)
    } else {
        let ch = src[2];
        if !ch.is_ascii_digit() {
            return (b'&' as i32, 1);
        }
        let mut val = (ch - b'0') as i32;
        let mut i = 3;
        while i < len {
            let ch = src[i];
            if ch == b';' {
                return (val, i + 1);
            }
            if !ch.is_ascii_digit() {
                return (val, i);
            }
            val = val * 10 + (ch - b'0') as i32;
            if val > 0x1000FF {
                return (b'&' as i32, 1);
            }
            i += 1;
        }
        (val, i)
    }
}

/// `cstrcasecmp_with_null`: true when `n` bytes of `b`, ignoring NUL bytes
/// and ASCII case, equal the upper-case word `a` exactly.
fn cstrcasecmp_with_null(a: &[u8], b: &[u8], n: usize) -> bool {
    let mut ai = 0;
    for &raw in b.iter().take(n) {
        if raw == 0 {
            continue;
        }
        let ca = a.get(ai).copied().unwrap_or(0);
        ai += 1;
        if ca != raw.to_ascii_uppercase() {
            return false;
        }
    }
    a.get(ai).copied().unwrap_or(0) == 0
}

/// The longest blacklist entry is shorter than this.
const ENTRY_BYTES: usize = 64;

/// `s` as [`cstrcasecmp_with_null`] compares it, for a comparison with many entries: without
/// its NUL bytes, and then at most [`ENTRY_BYTES`] long, which no entry reaches.
fn without_nul<'b>(s: &'b [u8], buf: &'b mut [u8; ENTRY_BYTES]) -> &'b [u8] {
    if !s.contains(&0) {
        return s;
    }
    let mut len = 0;
    for (dst, &src) in buf.iter_mut().zip(s.iter().filter(|b| **b != 0)) {
        *dst = src;
        len += 1;
    }
    &buf[..len]
}

/// `htmlencode_startswith`: does the HTML-encoded `b` start with the
/// upper-case `a`, ignoring leading whitespace/control characters and NUL,
/// TAB, LF and CR anywhere?
fn htmlencode_startswith(a: &[u8], mut b: &[u8]) -> bool {
    let mut ai = 0;
    let mut first = true;
    while !b.is_empty() {
        if ai == a.len() {
            return true;
        }
        let (cb, consumed) = html_decode_char_at(b);
        b = b.get(consumed..).unwrap_or(&[]);

        if first && cb <= 32 {
            continue;
        }
        first = false;

        if cb == 0 || cb == 9 || cb == 10 || cb == 13 {
            continue;
        }
        if cb > 255 {
            return false;
        }
        let mut cb = cb as u8;
        cb = cb.to_ascii_uppercase();
        if a[ai] != cb {
            return false;
        }
        ai += 1;
    }
    ai == a.len()
}

/// `is_black_tag`
fn is_black_tag(s: &[u8]) -> bool {
    if s.len() < 3 {
        return false;
    }
    let mut buf = [0; ENTRY_BYTES];
    let name = without_nul(s, &mut buf);
    if BLACKTAG.iter().any(|tag| tag.eq_ignore_ascii_case(name)) {
        return true;
    }
    s[..3].eq_ignore_ascii_case(b"SVG") || s[..3].eq_ignore_ascii_case(b"XSL")
}

/// `is_black_attr`
fn is_black_attr(s: &[u8]) -> AttrType {
    let len = s.len();
    if len < 2 {
        return AttrType::None;
    }
    if len >= 5 {
        if s[..2].eq_ignore_ascii_case(b"ON") {
            let rest = &s[2..];
            for &(name, atype) in BLACKATTREVENT {
                let max_len = rest.len().min(name.len());
                if cstrcasecmp_with_null(name, rest, max_len) {
                    return atype;
                }
            }
        }
        if cstrcasecmp_with_null(b"XMLNS", s, 5) || cstrcasecmp_with_null(b"XLINK", s, 5) {
            return AttrType::Black;
        }
    }
    let mut buf = [0; ENTRY_BYTES];
    let attr = without_nul(s, &mut buf);
    for &(name, atype) in BLACKATTR {
        if name.eq_ignore_ascii_case(attr) {
            return atype;
        }
    }
    AttrType::None
}

/// `is_black_url`: `data:`, `view-source:`, `java...` and `vbscript:` URLs,
/// after skipping leading whitespace, control and non-ASCII bytes.
fn is_black_url(s: &[u8]) -> bool {
    let skip = s.iter().position(|&c| c > 32 && c < 127).unwrap_or(s.len());
    let s = &s[skip..];
    htmlencode_startswith(b"DATA", s)
        || htmlencode_startswith(b"VIEW-SOURCE", s)
        || htmlencode_startswith(b"JAVA", s)
        || htmlencode_startswith(b"VBSCRIPT", s)
}

/// XSS check of `input` tokenized from one starting context (`libinjection_is_xss`).
pub fn is_xss(input: &[u8], flags: Html5Flags) -> Result<bool, Html5Error> {
    let mut h5 = Html5State::new(input, flags);
    let mut attr = AttrType::None;
    while h5.next_token()? {
        let kind = h5.token_type();
        let token = h5.token();
        if kind != Html5TokenType::AttrValue {
            attr = AttrType::None;
        }
        match kind {
            Html5TokenType::Doctype => return Ok(true),
            Html5TokenType::TagNameOpen => {
                if is_black_tag(token) {
                    return Ok(true);
                }
            }
            Html5TokenType::AttrName => attr = is_black_attr(token),
            Html5TokenType::AttrValue => {
                match attr {
                    AttrType::None => {}
                    AttrType::Black | AttrType::Style => return Ok(true),
                    AttrType::Url => {
                        if is_black_url(token) {
                            return Ok(true);
                        }
                    }
                    AttrType::Indirect => {
                        if is_black_attr(token) != AttrType::None {
                            return Ok(true);
                        }
                    }
                }
                attr = AttrType::None;
            }
            Html5TokenType::TagComment => {
                if token.contains(&b'`') {
                    return Ok(true);
                }
                if token.len() > 3
                    && ((token[0] == b'[' && token[1..3].eq_ignore_ascii_case(b"IF"))
                        || token[..3].eq_ignore_ascii_case(b"XML"))
                {
                    return Ok(true);
                }
                if token.len() > 5
                    && (cstrcasecmp_with_null(b"IMPORT", token, 6)
                        || cstrcasecmp_with_null(b"ENTITY", token, 6))
                {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// XSS check over all five starting contexts (`libinjection_xss`). A
/// tokenizer error (unreachable in practice) counts as a detection. Inputs
/// that [`crate::precheck::xss_may_match`] proves benign (no `<` and no `=`,
/// or under three bytes) skip the tokenizer; the result is the same.
pub fn detect_xss(input: &[u8]) -> bool {
    if !crate::precheck::xss_may_match(input) {
        return false;
    }
    [
        Html5Flags::DataState,
        Html5Flags::ValueNoQuote,
        Html5Flags::ValueSingleQuote,
        Html5Flags::ValueDoubleQuote,
        Html5Flags::ValueBackQuote,
    ]
    .into_iter()
    .any(|flags| is_xss(input, flags) != Ok(false))
}

/// Where the HTML5 tokenizer started when the XSS detector fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XssContext {
    /// Ordinary HTML text.
    Data,
    /// Inside an unquoted attribute value.
    Unquoted,
    /// Inside a `'` quoted attribute value.
    SingleQuote,
    /// Inside a `"` quoted attribute value.
    DoubleQuote,
    /// Inside a `` ` `` quoted attribute value.
    BackQuote,
}

impl XssContext {
    /// `data`, `unquoted`, `single_quote`, `double_quote` or `back_quote`.
    pub fn as_str(self) -> &'static str {
        match self {
            XssContext::Data => "data",
            XssContext::Unquoted => "unquoted",
            XssContext::SingleQuote => "single_quote",
            XssContext::DoubleQuote => "double_quote",
            XssContext::BackQuote => "back_quote",
        }
    }

    fn flags(self) -> Html5Flags {
        match self {
            XssContext::Data => Html5Flags::DataState,
            XssContext::Unquoted => Html5Flags::ValueNoQuote,
            XssContext::SingleQuote => Html5Flags::ValueSingleQuote,
            XssContext::DoubleQuote => Html5Flags::ValueDoubleQuote,
            XssContext::BackQuote => Html5Flags::ValueBackQuote,
        }
    }
}

/// Which kind of token made the XSS detector fire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XssTrigger {
    /// A dangerous tag name.
    Tag,
    /// An event-handler or otherwise dangerous attribute with a value.
    Attribute,
    /// An attribute value naming a dangerous attribute (`attributeName=onclick`).
    AttributeValue,
    /// A URL attribute with a `javascript:`-like scheme.
    Url,
    /// A style attribute with a value.
    Style,
    /// An IE conditional, XML or backtick comment.
    Comment,
    /// `<!DOCTYPE`.
    Doctype,
}

impl XssTrigger {
    /// `tag`, `attribute`, `attribute_value`, `url`, `style`, `comment` or `doctype`.
    pub fn as_str(self) -> &'static str {
        match self {
            XssTrigger::Tag => "tag",
            XssTrigger::Attribute => "attribute",
            XssTrigger::AttributeValue => "attribute_value",
            XssTrigger::Url => "url",
            XssTrigger::Style => "style",
            XssTrigger::Comment => "comment",
            XssTrigger::Doctype => "doctype",
        }
    }
}

/// Why [`detect_xss`] fired: the starting context, the trigger, the entry of the detector's
/// own blacklist that matched (lowercase, at most 32 bytes; never input bytes) and the byte
/// range of the triggering token(s) in the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XssReason {
    /// Starting context of the tokenizer pass that fired.
    pub context: XssContext,
    /// Kind of the triggering token.
    pub trigger: XssTrigger,
    /// Blacklist entry: `script`, `onerror`, `javascript:`, `style`, `[if`, `!doctype`, ...
    pub entry: String,
    /// Byte offset of the triggering token (for attributes, of the attribute name).
    pub offset: usize,
    /// Bytes from `offset` to the end of the triggering token.
    pub length: usize,
}

fn lower_entry(prefix: &str, word: &[u8]) -> String {
    let mut s = String::with_capacity(prefix.len() + word.len());
    s.push_str(prefix);
    s.extend(word.iter().map(|b| char::from(b.to_ascii_lowercase())));
    s.truncate(32);
    s
}

fn black_tag_entry(s: &[u8]) -> Option<String> {
    if s.len() < 3 {
        return None;
    }
    let mut buf = [0; ENTRY_BYTES];
    let name = without_nul(s, &mut buf);
    if let Some(tag) = BLACKTAG.iter().find(|tag| tag.eq_ignore_ascii_case(name)) {
        return Some(lower_entry("", tag));
    }
    if s[..3].eq_ignore_ascii_case(b"SVG") {
        return Some("svg".into());
    }
    s[..3]
        .eq_ignore_ascii_case(b"XSL")
        .then(|| "xsl".to_owned())
}

/// [`is_black_attr`] with the entry that matched.
fn black_attr_entry(s: &[u8]) -> (AttrType, String) {
    let len = s.len();
    if len < 2 {
        return (AttrType::None, String::new());
    }
    if len >= 5 {
        if s[..2].eq_ignore_ascii_case(b"ON") {
            let rest = &s[2..];
            for &(name, atype) in BLACKATTREVENT {
                let max_len = rest.len().min(name.len());
                if cstrcasecmp_with_null(name, rest, max_len) {
                    return (atype, lower_entry("on", name));
                }
            }
        }
        if cstrcasecmp_with_null(b"XMLNS", s, 5) {
            return (AttrType::Black, "xmlns".into());
        }
        if cstrcasecmp_with_null(b"XLINK", s, 5) {
            return (AttrType::Black, "xlink".into());
        }
    }
    let mut buf = [0; ENTRY_BYTES];
    let attr = without_nul(s, &mut buf);
    for &(name, atype) in BLACKATTR {
        if name.eq_ignore_ascii_case(attr) {
            return (atype, lower_entry("", name));
        }
    }
    (AttrType::None, String::new())
}

fn black_url_entry(s: &[u8]) -> Option<&'static str> {
    let skip = s.iter().position(|&c| c > 32 && c < 127).unwrap_or(s.len());
    let s = &s[skip..];
    [
        (&b"DATA"[..], "data:"),
        (b"VIEW-SOURCE", "view-source:"),
        (b"JAVA", "javascript:"),
        (b"VBSCRIPT", "vbscript:"),
    ]
    .into_iter()
    .find(|(p, _)| htmlencode_startswith(p, s))
    .map(|(_, e)| e)
}

fn comment_entry(token: &[u8]) -> Option<&'static str> {
    if token.contains(&b'`') {
        return Some("`");
    }
    if token.len() > 3 {
        if token[0] == b'[' && token[1..3].eq_ignore_ascii_case(b"IF") {
            return Some("[if");
        }
        if token[..3].eq_ignore_ascii_case(b"XML") {
            return Some("xml");
        }
    }
    if token.len() > 5 {
        if cstrcasecmp_with_null(b"IMPORT", token, 6) {
            return Some("import");
        }
        if cstrcasecmp_with_null(b"ENTITY", token, 6) {
            return Some("entity");
        }
    }
    None
}

/// [`is_xss`] from one context, with the reason. Mirrors its token walk exactly; a tokenizer
/// error gives `Err`.
fn xss_reason_in(
    h5: &mut Html5State<'_>,
    context: XssContext,
) -> Result<Option<XssReason>, Html5Error> {
    let mut attr = AttrType::None;
    let mut attr_entry = String::new();
    let mut attr_start = 0usize;
    let reason = |trigger, entry: String, offset: usize, end: usize| XssReason {
        context,
        trigger,
        entry,
        offset,
        length: end.saturating_sub(offset),
    };
    while h5.next_token()? {
        let kind = h5.token_type();
        let token = h5.token();
        let start = h5.token_start();
        let end = start + token.len();
        if kind != Html5TokenType::AttrValue {
            attr = AttrType::None;
        }
        match kind {
            Html5TokenType::Doctype => {
                return Ok(Some(reason(
                    XssTrigger::Doctype,
                    "!doctype".into(),
                    start,
                    end,
                )));
            }
            Html5TokenType::TagNameOpen => {
                if let Some(e) = black_tag_entry(token) {
                    return Ok(Some(reason(XssTrigger::Tag, e, start, end)));
                }
            }
            Html5TokenType::AttrName => {
                (attr, attr_entry) = black_attr_entry(token);
                attr_start = start;
            }
            Html5TokenType::AttrValue => {
                let from = attr_start.min(start);
                match attr {
                    AttrType::None => {}
                    AttrType::Black => {
                        return Ok(Some(reason(
                            XssTrigger::Attribute,
                            std::mem::take(&mut attr_entry),
                            from,
                            end,
                        )));
                    }
                    AttrType::Style => {
                        return Ok(Some(reason(
                            XssTrigger::Style,
                            std::mem::take(&mut attr_entry),
                            from,
                            end,
                        )));
                    }
                    AttrType::Url => {
                        if let Some(e) = black_url_entry(token) {
                            return Ok(Some(reason(XssTrigger::Url, e.into(), from, end)));
                        }
                    }
                    AttrType::Indirect => {
                        let (t, e) = black_attr_entry(token);
                        if t != AttrType::None {
                            return Ok(Some(reason(XssTrigger::AttributeValue, e, from, end)));
                        }
                    }
                }
                attr = AttrType::None;
            }
            Html5TokenType::TagComment => {
                if let Some(e) = comment_entry(token) {
                    return Ok(Some(reason(XssTrigger::Comment, e.into(), start, end)));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// [`detect_xss`] with the reason it fired: `Some` exactly when [`detect_xss`] returns true.
/// The reason holds the detector's own blacklist entry and positions, never input bytes. A
/// tokenizer error (unreachable in practice) counts as a detection with trigger `tag`, entry
/// `error` and the whole input as the range.
pub fn detect_xss_reason(input: &[u8]) -> Option<XssReason> {
    reason_of(input, None).unwrap_or(None)
}

/// [`detect_xss_reason`] that asks `stop` every [`STOP_CHECK_BYTES`](crate::STOP_CHECK_BYTES)
/// of tokenizer progress and gives [`Stopped`] once it returns true. An answer other than
/// [`Stopped`] is the one of [`detect_xss_reason`].
pub fn detect_xss_reason_until(
    input: &[u8],
    stop: StopFn<'_>,
) -> Result<Option<XssReason>, Stopped> {
    reason_of(input, Some(stop))
}

fn reason_of(input: &[u8], stop: Option<StopFn<'_>>) -> Result<Option<XssReason>, Stopped> {
    if !crate::precheck::xss_may_match(input) {
        return Ok(None);
    }
    for context in [
        XssContext::Data,
        XssContext::Unquoted,
        XssContext::SingleQuote,
        XssContext::DoubleQuote,
        XssContext::BackQuote,
    ] {
        let mut h5 = Html5State::new(input, context.flags());
        if let Some(stop) = stop {
            h5 = h5.with_stop(stop);
        }
        match xss_reason_in(&mut h5, context) {
            Ok(Some(r)) => return Ok(Some(r)),
            Ok(None) => {}
            Err(_) => {
                return Ok(Some(XssReason {
                    context,
                    trigger: XssTrigger::Tag,
                    entry: "error".into(),
                    offset: 0,
                    length: input.len(),
                }));
            }
        }
        if h5.stopped() {
            return Err(Stopped);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn a_name_compares_like_upstream() {
        let entries = || {
            BLACKTAG
                .iter()
                .copied()
                .chain(BLACKATTR.iter().map(|(n, _)| *n))
        };
        assert!(entries().all(|e| e.len() < ENTRY_BYTES));
        let mut words: Vec<Vec<u8>> = vec![b"".to_vec(), vec![0; 100], vec![b'A'; 100]];
        for e in entries() {
            words.push(e.to_vec());
            words.push(e.to_ascii_lowercase());
            words.push(e.iter().flat_map(|b| [0, *b, 0]).collect());
            words.push([e, &[0; 200][..], b"x"].concat());
            words.push(e[..e.len() - 1].to_vec());
        }
        for w in &words {
            let mut buf = [0; ENTRY_BYTES];
            let name = without_nul(w, &mut buf);
            for e in entries() {
                assert_eq!(
                    e.eq_ignore_ascii_case(name),
                    cstrcasecmp_with_null(e, w, w.len()),
                    "{w:?} {e:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[test]
    fn reasons_name_the_blacklist_entry_and_range() {
        let r = detect_xss_reason(b"<script>alert(1)</script>").unwrap();
        assert_eq!(
            (r.context, r.trigger, r.entry.as_str()),
            (XssContext::Data, XssTrigger::Tag, "script")
        );
        assert_eq!((r.offset, r.length), (1, 6));
        let input = b"x<img src=x onerror=alert(1)>";
        let r = detect_xss_reason(input).unwrap();
        assert_eq!(
            (r.trigger, r.entry.as_str()),
            (XssTrigger::Attribute, "onerror")
        );
        assert_eq!(&input[r.offset..r.offset + r.length], b"onerror=alert(1)");
        let r = detect_xss_reason(b"<a href=\"javascript:alert(1)\">x</a>").unwrap();
        assert_eq!(
            (r.trigger, r.entry.as_str()),
            (XssTrigger::Url, "javascript:")
        );
        let r = detect_xss_reason(b"<!DOCTYPE html>").unwrap();
        assert_eq!(r.trigger, XssTrigger::Doctype);
        let r = detect_xss_reason(b"\" onmouseover=alert(1) x=\"").unwrap();
        assert_eq!(r.context, XssContext::Unquoted);
        assert_eq!(r.entry, "onmouseover");
        assert!(detect_xss_reason(b"see https://example.com for details").is_none());
        assert!(detect_xss_reason(b"a = b").is_none());
    }
}
