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
    /// `body.raw` (only fed for text bodies without a structured parser).
    BodyRaw,
    /// `body.names`: member names of structured bodies.
    BodyNames,
    /// `body.freeText`: free-text string fields of structured bodies.
    BodyFreeText,
    /// `multipart.filenames`.
    MultipartFilenames,
    /// `multipart.partHeaders`.
    MultipartPartHeaders,
    /// `client.ip`: the client address as text (`RequestFields::client_ip`).
    ClientIp,
    /// `query.raw`: the raw query string after the first `?`, undecoded (CRS `QUERY_STRING`).
    QueryRaw,
    /// `uri.raw`: the raw request target as received (`:path` with the query; CRS
    /// `REQUEST_URI` / `REQUEST_URI_RAW`).
    UriRaw,
}

impl TargetKind {
    /// Every kind, in evaluation order.
    pub const ALL: [TargetKind; 18] = [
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
        TargetKind::ClientIp,
        TargetKind::QueryRaw,
        TargetKind::UriRaw,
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
            TargetKind::ClientIp => "client.ip",
            TargetKind::QueryRaw => "query.raw",
            TargetKind::UriRaw => "uri.raw",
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
            TargetKind::PathRaw
            | TargetKind::PathNormalized
            | TargetKind::PathSegments
            | TargetKind::UriRaw => Location::Path,
            TargetKind::QueryNames | TargetKind::QueryValues | TargetKind::QueryRaw => {
                Location::Query
            }
            TargetKind::HeadersNames | TargetKind::HeadersValues => Location::Header,
            TargetKind::ClientIp => Location::ClientIp,
            TargetKind::CookiesNames | TargetKind::CookiesValues => Location::Cookie,
            TargetKind::BodyRaw
            | TargetKind::BodyNames
            | TargetKind::BodyFreeText
            | TargetKind::MultipartFilenames
            | TargetKind::MultipartPartHeaders => Location::Body,
        }
    }
}

impl TargetKind {
    /// True when the target accepts a `:<name>` or `:/regex/` selector.
    pub fn accepts_selector(self) -> bool {
        matches!(
            self,
            TargetKind::HeadersValues
                | TargetKind::QueryNames
                | TargetKind::QueryValues
                | TargetKind::CookiesValues
                | TargetKind::BodyNames
                | TargetKind::BodyFreeText
        )
    }

    /// True when exact selectors compare names ASCII case-insensitively (headers, query
    /// parameters and cookies, as in ModSecurity collections); body selectors are JSON pointers
    /// and compare exactly.
    pub fn selector_case_insensitive(self) -> bool {
        !matches!(self, TargetKind::BodyNames | TargetKind::BodyFreeText)
    }
}

/// Maximum length of a selector (name, JSON pointer or regex source).
pub const MAX_SELECTOR_BYTES: usize = 256;

/// A parsed target: a kind, an optional selector on the field name, and a negation flag.
///
/// Spellings:
///
/// - `kind`: every field of the target;
/// - `kind:<name>`: only fields whose name is `<name>` (`headers.values` takes RFC 9110 tokens,
///   stored lowercase; `query.*` and `cookies.values` take any name without control
///   characters; `body.names` / `body.freeText` take a JSON pointer, compared exactly);
/// - `kind:/regex/`: only fields whose name matches the regex (always ASCII case-insensitive,
///   like ModSecurity collection selectors). A selector that starts and ends with `/` is always
///   a regex, so a JSON pointer ending in `/` cannot be selected exactly;
/// - `!kind:<name>` / `!kind:/regex/`: an exclusion. The rule does not match on fields of
///   `kind` selected this way (CRS `!REQUEST_COOKIES:/__utm/`, `SecRuleUpdateTargetById`). A
///   negated target needs a selector and does not add a target; a rule needs at least one
///   positive target.
///
/// Selectors are accepted on the kinds listed by [`TargetKind::accepts_selector`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    /// Kind.
    pub kind: TargetKind,
    /// Selector: an exact name (lowercase ASCII for `headers.values`), or the regex source
    /// without the slashes when [`Target::selector_is_regex`] is set.
    pub selector: Option<String>,
    /// The selector is a regex over the field name.
    pub selector_is_regex: bool,
    /// The target is an exclusion (`!kind:selector`).
    pub negated: bool,
}

impl Target {
    /// Parses a target spelling. Returns `None` for unknown targets, for a selector on a kind
    /// that takes none, for invalid selectors and for a negated target without a selector.
    /// Regex selectors are checked for syntax only when the rule is compiled.
    pub fn parse(s: &str) -> Option<Target> {
        let (negated, s) = match s.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let (base, selector) = match s.split_once(':') {
            Some((base, sel)) => (base, Some(sel)),
            None => (s, None),
        };
        let kind = TargetKind::ALL.into_iter().find(|k| k.as_str() == base)?;
        let mut selector_is_regex = false;
        let selector = match selector {
            None => None,
            Some(sel) => {
                if !kind.accepts_selector() || sel.is_empty() || sel.len() > MAX_SELECTOR_BYTES {
                    return None;
                }
                if sel.len() >= 3 && sel.starts_with('/') && sel.ends_with('/') {
                    selector_is_regex = true;
                    let inner = &sel[1..sel.len() - 1];
                    if inner.chars().any(char::is_control) {
                        return None;
                    }
                    Some(inner.to_owned())
                } else if kind == TargetKind::HeadersValues {
                    if !sel.bytes().all(is_tchar) {
                        return None;
                    }
                    Some(sel.to_ascii_lowercase())
                } else {
                    if sel.chars().any(char::is_control) {
                        return None;
                    }
                    Some(sel.to_owned())
                }
            }
        };
        if negated && selector.is_none() {
            return None;
        }
        Some(Target {
            kind,
            selector,
            selector_is_regex,
            negated,
        })
    }

    /// Native format spelling.
    pub fn spelling(&self) -> String {
        let neg = if self.negated { "!" } else { "" };
        match &self.selector {
            Some(sel) if self.selector_is_regex => format!("{neg}{}:/{sel}/", self.kind.as_str()),
            Some(sel) => format!("{neg}{}:{sel}", self.kind.as_str()),
            None => format!("{neg}{}", self.kind.as_str()),
        }
    }

    /// True when an exact selector names `name` (ASCII case-insensitively unless the kind is a
    /// body target). Always false for regex selectors and targets without a selector.
    pub fn exact_selects(&self, name: &[u8]) -> bool {
        match &self.selector {
            Some(sel) if !self.selector_is_regex => {
                if self.kind.selector_case_insensitive() {
                    name.eq_ignore_ascii_case(sel.as_bytes())
                } else {
                    name == sel.as_bytes()
                }
            }
            _ => false,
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
            "headers.values:",
            "headers.values:a b",
            "headers.names:x",
            "Query.values",
        ] {
            assert!(Target::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn parses_selectors_and_exclusions() {
        let t = Target::parse("query.values:Id").unwrap();
        assert_eq!(
            (t.kind, t.selector.as_deref()),
            (TargetKind::QueryValues, Some("Id"))
        );
        assert!(!t.negated && !t.selector_is_regex);
        assert!(t.exact_selects(b"id") && t.exact_selects(b"ID") && !t.exact_selects(b"idx"));
        let t = Target::parse("body.freeText:/user/name").unwrap();
        assert_eq!(t.selector.as_deref(), Some("/user/name"));
        assert!(t.exact_selects(b"/user/name") && !t.exact_selects(b"/USER/name"));
        let t = Target::parse("!cookies.values:/^_ga(?:_\\w+)?$/").unwrap();
        assert!(t.negated && t.selector_is_regex);
        assert_eq!(t.selector.as_deref(), Some("^_ga(?:_\\w+)?$"));
        assert_eq!(t.spelling(), "!cookies.values:/^_ga(?:_\\w+)?$/");
        assert!(!t.exact_selects(b"_ga"));
        let t = Target::parse("client.ip").unwrap();
        assert_eq!(t.kind, TargetKind::ClientIp);
        assert_eq!(t.kind.location(), Location::ClientIp);
        assert_eq!(
            Target::parse("query.raw").unwrap().kind.location(),
            Location::Query
        );
        assert_eq!(
            Target::parse("uri.raw").unwrap().kind.location(),
            Location::Path
        );
        for good in [
            "query.names:a:b",
            "cookies.values:__utm",
            "body.names:/a",
            "!headers.values:referer",
            "!query.names:/^json\\./",
        ] {
            let t = Target::parse(good).unwrap();
            assert_eq!(Target::parse(&t.spelling()).unwrap(), t, "{good}");
        }
        for bad in [
            "!query.values",
            "!",
            "cookies.names:x",
            "path.raw:/x/",
            "client.ip:x",
            "query.raw:x",
            "uri.raw:/x/",
            "query.values:a\u{1}",
            "headers.values:/a\nb/",
        ] {
            assert!(Target::parse(bad).is_none(), "{bad}");
        }
        assert!(Target::parse(&format!("query.values:{}", "x".repeat(300))).is_none());
    }
}
