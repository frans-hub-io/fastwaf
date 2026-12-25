//! The `Cache-Control` header.

use http::header::{CACHE_CONTROL, HeaderMap};

/// The directives the proxy acts on. An unreadable value counts as `no-store` and
/// `no-transform`, an unreadable age as 0, and of two ages the smaller one holds.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CacheControl {
    pub(crate) no_store: bool,
    /// With or without header names.
    pub(crate) no_cache: bool,
    /// With or without header names.
    pub(crate) private: bool,
    pub(crate) public: bool,
    pub(crate) no_transform: bool,
    pub(crate) max_age: Option<u64>,
    pub(crate) s_maxage: Option<u64>,
}

impl CacheControl {
    pub(crate) fn read(headers: &HeaderMap) -> Self {
        let mut out = CacheControl::default();
        for value in headers.get_all(CACHE_CONTROL) {
            let Ok(text) = value.to_str() else {
                out.no_store = true;
                out.no_transform = true;
                continue;
            };
            for directive in split(text) {
                let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
                let age = || {
                    let digits = value.trim().trim_matches('"');
                    let valid = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
                    // Digits that do not fit are a very long time.
                    if valid {
                        digits.parse().unwrap_or(u64::MAX)
                    } else {
                        0
                    }
                };
                let least = |a: Option<u64>| Some(a.map_or_else(age, |a| a.min(age())));
                match name.trim().to_ascii_lowercase().as_str() {
                    "no-store" => out.no_store = true,
                    "no-cache" => out.no_cache = true,
                    "private" => out.private = true,
                    "public" => out.public = true,
                    "no-transform" => out.no_transform = true,
                    "max-age" => out.max_age = least(out.max_age),
                    "s-maxage" => out.s_maxage = least(out.s_maxage),
                    _ => {}
                }
            }
        }
        out
    }
}

/// Splits at commas outside of quotes.
fn split(text: &str) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    text.split(move |c| {
        let ends = c == ',' && !quoted;
        if c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && c == '\\' && !escaped;
        ends
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn directives() {
        let read = |values: &[&'static str]| {
            let values = values.iter().map(|v| HeaderValue::from_static(v));
            CacheControl::read(&values.map(|v| (CACHE_CONTROL, v)).collect())
        };
        let got = read(&[
            "Public, x=\"a, private, \\\", no-store\", max-age=60",
            "s-maxage=\"5\"",
        ]);
        let want = CacheControl {
            public: true,
            max_age: Some(60),
            s_maxage: Some(5),
            ..CacheControl::default()
        };
        assert_eq!(got, want);
        let got = read(&["max-age=60, max-age=5, private=\"set-cookie, x\", NO-CACHE"]);
        assert!(got.private && got.no_cache && got.max_age == Some(5));
        assert_eq!(read(&["max-age=-1"]).max_age, Some(0));
        assert_eq!(read(&["max-age"]).max_age, Some(0));
        assert_eq!(
            read(&["max-age=99999999999999999999999"]).max_age,
            Some(u64::MAX)
        );
    }
}
