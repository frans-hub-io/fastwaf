//! `Content-Type` parsing (FW-R22, contract §4.6).
//!
//! The media type is compared case-insensitively after parsing, and the body parser is the one
//! the declared type selects; bodies are never sniffed. JSON and form bodies must be UTF-8: a
//! `charset` other than `utf-8`/`us-ascii` is refused (`parse_error`), which closes the UTF-7
//! and UTF-16 re-interpretation bypasses.

use fastwaf_core::MediaRange;

/// The parser a media type selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyKind {
    /// `application/json` and every `*/*+json`.
    Json,
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `multipart/form-data` (streaming parser in [`crate::multipart`]).
    Multipart,
    /// Anything else: no structural parser.
    Other,
}

/// A parsed `Content-Type`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaType {
    /// Lowercase type.
    pub main: String,
    /// Lowercase subtype.
    pub sub: String,
    /// `charset` parameter, lowercase.
    pub charset: Option<String>,
    /// `boundary` parameter (case kept).
    pub boundary: Option<String>,
}

/// A `Content-Type` that does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidContentType;

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl MediaType {
    /// Parses `type/subtype *( OWS ";" OWS name=value )` (RFC 9110 §8.3.1), values as tokens or
    /// quoted strings.
    pub fn parse(raw: &[u8]) -> Result<Self, InvalidContentType> {
        let s = raw.trim_ascii();
        let mut i = 0;
        let token = |i: &mut usize| -> &[u8] {
            let start = *i;
            while *i < s.len() && is_tchar(s[*i]) {
                *i += 1;
            }
            &s[start..*i]
        };
        let main = token(&mut i);
        if main.is_empty() || s.get(i) != Some(&b'/') {
            return Err(InvalidContentType);
        }
        i += 1;
        let sub = token(&mut i);
        if sub.is_empty() || main.len() > 127 || sub.len() > 127 {
            return Err(InvalidContentType);
        }
        let mut charset = None;
        let mut boundary = None;
        loop {
            while i < s.len() && matches!(s[i], b' ' | b'\t') {
                i += 1;
            }
            if i == s.len() {
                break;
            }
            if s[i] != b';' {
                return Err(InvalidContentType);
            }
            i += 1;
            while i < s.len() && matches!(s[i], b' ' | b'\t') {
                i += 1;
            }
            if i == s.len() {
                break;
            }
            let name = token(&mut i);
            if name.is_empty() || s.get(i) != Some(&b'=') {
                return Err(InvalidContentType);
            }
            i += 1;
            let value: Vec<u8> = if s.get(i) == Some(&b'"') {
                i += 1;
                let mut v = Vec::new();
                loop {
                    match s.get(i) {
                        None => return Err(InvalidContentType),
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(b'\\') => {
                            let c = *s.get(i + 1).ok_or(InvalidContentType)?;
                            v.push(c);
                            i += 2;
                        }
                        Some(c) if *c == b'\t' || (0x20..0x7f).contains(c) => {
                            v.push(*c);
                            i += 1;
                        }
                        Some(_) => return Err(InvalidContentType),
                    }
                }
                v
            } else {
                let v = token(&mut i);
                if v.is_empty() {
                    return Err(InvalidContentType);
                }
                v.to_vec()
            };
            let value = String::from_utf8(value).map_err(|_| InvalidContentType)?;
            if name.eq_ignore_ascii_case(b"charset") {
                if charset.is_some() {
                    return Err(InvalidContentType);
                }
                charset = Some(value.to_ascii_lowercase());
            } else if name.eq_ignore_ascii_case(b"boundary") {
                if boundary.is_some() {
                    return Err(InvalidContentType);
                }
                boundary = Some(value);
            }
        }
        let lower = |b: &[u8]| String::from_utf8_lossy(b).to_ascii_lowercase();
        Ok(MediaType {
            main: lower(main),
            sub: lower(sub),
            charset,
            boundary,
        })
    }

    /// The parser this type selects.
    pub fn kind(&self) -> BodyKind {
        if self.sub == "json" || self.sub.ends_with("+json") {
            BodyKind::Json
        } else if self.main == "application" && self.sub == "x-www-form-urlencoded" {
            BodyKind::Form
        } else if self.main == "multipart" && self.sub == "form-data" {
            BodyKind::Multipart
        } else {
            BodyKind::Other
        }
    }

    /// True when the charset is absent or UTF-8 compatible (`utf-8`, `utf8`, `us-ascii`).
    pub fn charset_is_utf8(&self) -> bool {
        match self.charset.as_deref() {
            None => true,
            Some(c) => matches!(c, "utf-8" | "utf8" | "us-ascii"),
        }
    }

    /// The concrete media type as a [`MediaRange`] (for matching declared ranges).
    pub fn as_range(&self) -> Option<MediaRange> {
        MediaRange::parse(&format!("{}/{}", self.main, self.sub)).ok()
    }
}

/// Specificity of a declared range when it matches: exact > `type/*+suffix` > `type/*` > `*/*`.
pub fn range_specificity(range: &MediaRange) -> u8 {
    if range.main_type() == "*" {
        0
    } else if range.subtype() == "*" {
        1
    } else if range.subtype().starts_with('*') {
        2
    } else {
        3
    }
}
