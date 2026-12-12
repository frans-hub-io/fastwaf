//! Rule targets (contract §4.4).

use fastwaf_core::Location;

/// What a target selects, without the optional header-name selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetKind {
    /// `method`.
    Method,
    /// `path.raw`: the raw `:path` without the query.
    PathRaw,
    /// `path.normalized`: the path after FastWAF normalization (§4.6).
    PathNormalized,
    /// `path.segments`: each normalized path segment.
    PathSegments,
    /// `query.names`.
    QueryNames,
    /// `query.values`.
    QueryValues,
    /// `headers.names`.
    HeadersNames,
    /// `headers.values` (optionally `headers.values:<name>`).
    HeadersValues,
    /// `cookies.names`.
    CookiesNames,
    /// `cookies.values`.
    CookiesValues,
    /// `body.raw` (only fed when no schema matched and the type is text).
    BodyRaw,
    /// `body.names`: member names of structured bodies.
    BodyNames,
    /// `body.freeText`: free-text string fields of structured bodies.
    BodyFreeText,
    /// `multipart.filenames`.
    MultipartFilenames,
    /// `multipart.partHeaders`.
    MultipartPartHeaders,
}

impl TargetKind {
    /// Every kind, in evaluation order.
    pub const ALL: [TargetKind; 15] = [
        TargetKind::Method,
        TargetKind::PathRaw,
        TargetKind::PathNormalized,
        TargetKind::PathSegments,
        TargetKind::QueryNames,
        TargetKind::QueryValues,
        TargetKind::HeadersNames,
        TargetKind::HeadersValues,
        TargetKind::CookiesNames,
        TargetKind::CookiesValues,
        TargetKind::BodyRaw,
        TargetKind::BodyNames,
        TargetKind::BodyFreeText,
        TargetKind::MultipartFilenames,
        TargetKind::MultipartPartHeaders,
    ];

    /// Native format spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Method => "method",
            TargetKind::PathRaw => "path.raw",
            TargetKind::PathNormalized => "path.normalized",
            TargetKind::PathSegments => "path.segments",
            TargetKind::QueryNames => "query.names",
            TargetKind::QueryValues => "query.values",
            TargetKind::HeadersNames => "headers.names",
            TargetKind::HeadersValues => "headers.values",
            TargetKind::CookiesNames => "cookies.names",
            TargetKind::CookiesValues => "cookies.values",
            TargetKind::BodyRaw => "body.raw",
            TargetKind::BodyNames => "body.names",
            TargetKind::BodyFreeText => "body.freeText",
            TargetKind::MultipartFilenames => "multipart.filenames",
            TargetKind::MultipartPartHeaders => "multipart.partHeaders",
        }
    }

    /// Position in [`TargetKind::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }

    /// Location reported in findings.
    pub fn location(self) -> Location {
        match self {
            TargetKind::Method => Location::Method,
            TargetKind::PathRaw | TargetKind::PathNormalized | TargetKind::PathSegments => {
                Location::Path
            }
            TargetKind::QueryNames | TargetKind::QueryValues => Location::Query,
            TargetKind::HeadersNames | TargetKind::HeadersValues => Location::Header,
            TargetKind::CookiesNames | TargetKind::CookiesValues => Location::Cookie,
            TargetKind::BodyRaw
            | TargetKind::BodyNames
            | TargetKind::BodyFreeText
            | TargetKind::MultipartFilenames
            | TargetKind::MultipartPartHeaders => Location::Body,
        }
    }
}

/// A parsed target: a kind plus, for `headers.values:<name>`, a lowercase header name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    /// Kind.
    pub kind: TargetKind,
    /// Header name selector (lowercase ASCII), only for `headers.values`.
    pub selector: Option<String>,
}

impl Target {
    /// Parses a target spelling. Returns `None` for unknown targets, for a selector on any
    /// target other than `headers.values`, and for selectors that are not RFC 9110 tokens.
    pub fn parse(s: &str) -> Option<Target> {
        let (base, selector) = match s.split_once(':') {
            Some((base, sel)) => (base, Some(sel)),
            None => (s, None),
        };
        let kind = TargetKind::ALL.into_iter().find(|k| k.as_str() == base)?;
        let selector = match selector {
            None => None,
            Some(sel) => {
                if kind != TargetKind::HeadersValues || sel.is_empty() || sel.len() > 256 {
                    return None;
                }
                if !sel.bytes().all(is_tchar) {
                    return None;
                }
                Some(sel.to_ascii_lowercase())
            }
        };
        Some(Target { kind, selector })
    }

    /// Native format spelling.
    pub fn spelling(&self) -> String {
        match &self.selector {
            Some(sel) => format!("{}:{sel}", self.kind.as_str()),
            None => self.kind.as_str().to_owned(),
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        for k in TargetKind::ALL {
            assert_eq!(Target::parse(k.as_str()).unwrap().kind, k);
            assert_eq!(TargetKind::ALL[k.index()], k);
        }
        let t = Target::parse("headers.values:Referer").unwrap();
        assert_eq!(t.selector.as_deref(), Some("referer"));
        assert_eq!(t.spelling(), "headers.values:referer");
        for bad in [
            "",
            "args",
            "query.values:x",
            "headers.values:",
            "headers.values:a b",
            "headers.names:x",
            "Query.values",
        ] {
            assert!(Target::parse(bad).is_none(), "{bad}");
        }
    }
}
