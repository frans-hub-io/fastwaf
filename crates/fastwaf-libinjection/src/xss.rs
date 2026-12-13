//! XSS detector on top of the HTML5 tokenizer.
//!
//! A port of upstream `src/libinjection_xss.c`: the input is tokenized as
//! HTML in five starting contexts and flagged when it contains a dangerous
//! tag, event-handler attribute, URL attribute with a `javascript:`-like
//! scheme, `<!DOCTYPE`, or an IE conditional / XML comment.

use crate::html5::{Html5Error, Html5Flags, Html5State, Html5TokenType};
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
    if BLACKTAG
        .iter()
        .any(|tag| cstrcasecmp_with_null(tag, s, s.len()))
    {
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
    for &(name, atype) in BLACKATTR {
        if cstrcasecmp_with_null(name, s, len) {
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
