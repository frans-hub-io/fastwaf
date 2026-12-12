//! Query strings, form bodies and cookies (contract §4.6).
//!
//! Query and `application/x-www-form-urlencoded`: `&` is the only separator (`;` is data),
//! `+` becomes a space in names and values, names and values are percent-decoded exactly once
//! (invalid escapes stay literal and mark the argument malformed), duplicates are kept in
//! order, and the argument count is bounded before anything is allocated for the excess.

use fastwaf_core::HeaderList;

/// One query or form argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arg {
    /// Decoded name.
    pub name: Vec<u8>,
    /// Decoded value (empty when there was no `=`).
    pub value: Vec<u8>,
    /// `=` was present.
    pub has_value: bool,
    /// The raw name or value had an invalid escape.
    pub malformed: bool,
}

impl Arg {
    /// Name as UTF-8, if valid.
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.name).ok()
    }

    /// Value as UTF-8, if valid.
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }
}

/// More arguments than allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyArgs;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes one form component: `+` → space, `%XX` once. Returns the bytes and whether an
/// invalid escape was seen (kept literally).
pub fn form_decode(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut malformed = false;
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => out.push(b' '),
            b'%' => {
                if let (Some(h), Some(l)) = (
                    raw.get(i + 1).copied().and_then(hex_val),
                    raw.get(i + 2).copied().and_then(hex_val),
                ) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
                malformed = true;
                out.push(b'%');
            }
            b => out.push(b),
        }
        i += 1;
    }
    (out, malformed)
}

/// Parses a query string or form body. Empty pieces (`a=1&&b=2`) are skipped and not counted.
pub fn parse_args(raw: &[u8], max_args: u32) -> Result<Vec<Arg>, TooManyArgs> {
    let mut out = Vec::new();
    for piece in raw.split(|b| *b == b'&') {
        if piece.is_empty() {
            continue;
        }
        if out.len() >= max_args as usize {
            return Err(TooManyArgs);
        }
        let (name_raw, value_raw, has_value) = match memchr::memchr(b'=', piece) {
            Some(i) => (&piece[..i], &piece[i + 1..], true),
            None => (piece, &piece[..0], false),
        };
        let (name, m1) = form_decode(name_raw);
        let (value, m2) = form_decode(value_raw);
        out.push(Arg {
            name,
            value,
            has_value,
            malformed: m1 || m2,
        });
    }
    Ok(out)
}

/// One cookie (RFC 6265 syntax; values are not percent-decoded, one pair of surrounding
/// double quotes is removed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    /// Name.
    pub name: Vec<u8>,
    /// Value.
    pub value: Vec<u8>,
}

/// Parses every `cookie` header, in order, keeping duplicates.
pub fn parse_cookies(headers: &HeaderList) -> Vec<Cookie> {
    let mut out = Vec::new();
    for value in headers.get_all(b"cookie") {
        for piece in value.split(|b| *b == b';') {
            let piece = piece.trim_ascii();
            if piece.is_empty() {
                continue;
            }
            let (name, val) = match memchr::memchr(b'=', piece) {
                Some(i) => (piece[..i].trim_ascii(), piece[i + 1..].trim_ascii()),
                None => (piece, &piece[..0]),
            };
            let val = if val.len() >= 2 && val[0] == b'"' && val[val.len() - 1] == b'"' {
                &val[1..val.len() - 1]
            } else {
                val
            };
            out.push(Cookie {
                name: name.to_vec(),
                value: val.to_vec(),
            });
        }
    }
    out
}
