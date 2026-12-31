//! `Content-Type` parsing (FW-R22, contract §4.6).
//!
//! The media type is compared case-insensitively after parsing, and the body parser is the one
//! the declared type selects. A body without a parser of its own is inspected as JSON when it is
//! JSON, otherwise as text. JSON and form bodies must be UTF-8: a
//! `charset` other than `utf-8`/`us-ascii` is refused (`parse_error`), which closes the UTF-7
//! and UTF-16 re-interpretation differences.

use fastwaf_core::MediaRange;

/// The parser a media type selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyKind {
    /// `application/json`, every `*/*+json` and `application/x-amz-json-*`.
    Json,
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `multipart/form-data` (streaming parser in [`crate::multipart`]).
    Multipart,
    /// `application/x-ndjson`, `application/ndjson` and `application/jsonl`: one JSON value per
    /// line.
    Ndjson,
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

    /// Reads a `Content-Type` that [`MediaType::parse`] refuses the way lenient frameworks do:
    /// the type is the `type/subtype` token pair at the start (up to white space, `;` or `,`),
    /// and `charset` and `boundary` are the first well-formed occurrence of each among the
    /// `;`- or `,`-separated pieces that follow (quotes removed). `None` when there is no
    /// `type/subtype` at the start. The pipeline uses this only to keep inspecting a body whose
    /// `Content-Type` is invalid; the invalid header is a finding of its own.
    pub fn parse_lenient(raw: &[u8]) -> Option<Self> {
        let s = raw.trim_ascii();
        let end = s
            .iter()
            .position(|b| matches!(b, b';' | b',' | b' ' | b'\t'))
            .unwrap_or(s.len());
        let (head, rest) = s.split_at(end);
        let slash = head.iter().position(|b| *b == b'/')?;
        let (main, sub) = (&head[..slash], &head[slash + 1..]);
        let ok = |t: &[u8]| !t.is_empty() && t.len() <= 127 && t.iter().all(|b| is_tchar(*b));
        if !ok(main) || !ok(sub) {
            return None;
        }
        let mut charset = None;
        let mut boundary = None;
        for piece in rest.split(|b| matches!(b, b';' | b',')) {
            let piece = piece.trim_ascii();
            let Some(eq) = piece.iter().position(|b| *b == b'=') else {
                continue;
            };
            let name = piece[..eq].trim_ascii();
            let mut value = piece[eq + 1..].trim_ascii();
            if value.len() >= 2 && value[0] == b'"' && value[value.len() - 1] == b'"' {
                value = &value[1..value.len() - 1];
            }
            let Ok(value) = std::str::from_utf8(value) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case(b"charset") && charset.is_none() {
                charset = Some(value.to_ascii_lowercase());
            } else if name.eq_ignore_ascii_case(b"boundary") && boundary.is_none() {
                boundary = Some(value.to_owned());
            }
        }
        let lower = |b: &[u8]| String::from_utf8_lossy(b).to_ascii_lowercase();
        Some(MediaType {
            main: lower(main),
            sub: lower(sub),
            charset,
            boundary,
        })
    }

    /// The parser this type selects.
    pub fn kind(&self) -> BodyKind {
        let json = self.sub == "json"
            || self.sub.ends_with("+json")
            || self.main == "application" && self.sub.starts_with("x-amz-json-");
        if json {
            BodyKind::Json
        } else if self.main == "application" && self.sub == "x-www-form-urlencoded" {
            BodyKind::Form
        } else if self.main == "multipart" && self.sub == "form-data" {
            BodyKind::Multipart
        } else if self.main == "application"
            && matches!(self.sub.as_str(), "x-ndjson" | "ndjson" | "jsonl")
        {
            BodyKind::Ndjson
        } else {
            BodyKind::Other
        }
    }

    /// True for the gRPC types without a parser (`application/grpc`, `application/grpc+proto`,
    /// `application/grpc-web`).
    pub fn is_grpc(&self) -> bool {
        self.main == "application" && self.sub.starts_with("grpc") && self.kind() == BodyKind::Other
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

/// The `Content-Type` ranges accepted with a body when a policy lists none
/// (`body.allowedContentTypes`): the types the body parsers handle, as in the CRS default
/// `allowed_request_content_type` plus every `+json` and `+xml` subtype, `x-amz-json`, gRPC, the NDJSON types
/// and `text/plain` (browser beacons such as `navigator.sendBeacon` and CORS-simple requests send
/// text bodies; a `text/plain` body is still inspected, as JSON when it is one clean JSON
/// document and as free text otherwise, it only adds no content-type score; an NDJSON body is
/// inspected line by line as JSON).
pub const DEFAULT_ALLOWED_CONTENT_TYPES: [&str; 17] = [
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "application/json",
    "application/*+json",
    "application/x-amz-json-1.0",
    "application/x-amz-json-1.1",
    "application/xml",
    "text/xml",
    "application/*+xml",
    "application/soap+xml",
    "application/grpc",
    "application/grpc+proto",
    "application/grpc-web",
    "application/x-ndjson",
    "application/ndjson",
    "application/jsonl",
    "text/plain",
];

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
