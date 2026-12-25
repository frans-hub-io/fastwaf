//! Path normalisation: done once, and routing, inspection and the backend use the result.
//!
//! | In the request | Result |
//! |---|---|
//! | `%` not followed by two hex digits | refused |
//! | an encoded control character (`%00`, `%0A`, `%7F`) | refused |
//! | an encoded letter, digit, `-`, `.`, `_` or `~` | decoded |
//! | any other encoded byte | stays encoded, hex in upper case |
//! | `%2F` and `%5C` | refused, or kept encoded with [`PathOptions::keep_encoded_slash`] |
//! | a raw `\` | refused |
//! | a raw `"`, `<`, `>`, `^`, `` ` ``, `{`, `\|` or `}` | encoded |
//! | `//` | one `/` |
//! | a `.` segment, `%2e` included | removed |
//! | a `..` segment, `%2e%2e` included | removed with the segment before it; refused above the root |
//! | `;` | an ordinary character; `.` or `..` followed by `;` is refused |
//!
//! With encoded slashes kept, a dot segment next to one (`..%2F`) is refused, because a
//! backend that decodes the slash would leave the checked path. Normalising a result again
//! gives the same result. The query is not normalised: it only has `"`, `<` and `>` encoded.

use std::fmt::Write as _;

use crate::framing::Reject;

/// How a listener treats the parts of a path that servers read differently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathOptions {
    /// Keeps `%2F` and `%5C` encoded instead of refusing the request.
    pub keep_encoded_slash: bool,
}

fn hex(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

fn is_dots(segment: &str) -> bool {
    segment == "." || segment == ".."
}

/// Normalises an absolute path (see the module documentation).
pub fn normalize_path(raw: &str, options: PathOptions) -> Result<String, Reject> {
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(Reject::Path);
    }
    let mut decoded = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        match b {
            b'%' => {
                let (Some(hi), Some(lo)) = (
                    bytes.get(i).copied().and_then(hex),
                    bytes.get(i + 1).copied().and_then(hex),
                ) else {
                    return Err(Reject::Path);
                };
                i += 2;
                let v = hi << 4 | lo;
                match v {
                    0..=0x1f | 0x7f => return Err(Reject::Path),
                    b'/' | b'\\' if !options.keep_encoded_slash => return Err(Reject::Path),
                    b'-' | b'.' | b'_' | b'~' => decoded.push(char::from(v)),
                    _ if v.is_ascii_alphanumeric() => decoded.push(char::from(v)),
                    _ => push_encoded(&mut decoded, v),
                }
            }
            b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}' => {
                push_encoded(&mut decoded, b);
            }
            b'\\' | b'#' | b'?' => return Err(Reject::Path),
            _ if b.is_ascii_graphic() => decoded.push(char::from(b)),
            _ => return Err(Reject::Path),
        }
    }

    let mut segments: Vec<&str> = Vec::new();
    let mut directory = false;
    for segment in decoded.split('/').skip(1) {
        directory = segment.is_empty() || is_dots(segment);
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop().ok_or(Reject::Path)?;
            }
            _ => {
                let hidden = segment
                    .split("%2F")
                    .flat_map(|s| s.split("%5C"))
                    .any(|s| is_dots(s.split([';']).next().unwrap_or(s)) || s.starts_with("..%3B"));
                if hidden {
                    return Err(Reject::Path);
                }
                segments.push(segment);
            }
        }
    }
    let mut out = String::with_capacity(decoded.len());
    for s in &segments {
        out.push('/');
        out.push_str(s);
    }
    if directory || out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// The query as every reader gets it: visible ASCII, with `"`, `<` and `>` encoded.
pub(crate) fn clean_query(raw: &str) -> Result<String, Reject> {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'"' | b'<' | b'>' => push_encoded(&mut out, b),
            b'#' => return Err(Reject::Target),
            _ if b.is_ascii_graphic() => out.push(char::from(b)),
            _ => return Err(Reject::Target),
        }
    }
    Ok(out)
}

fn push_encoded(out: &mut String, b: u8) {
    let _ = write!(out, "%{b:02X}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn norm(p: &str) -> Option<String> {
        normalize_path(p, PathOptions::default()).ok()
    }

    #[test]
    fn documented_cases() {
        for (input, want) in [
            ("/", Some("/")),
            ("/a/b", Some("/a/b")),
            ("//a///b//", Some("/a/b/")),
            ("/a/./b/../c", Some("/a/c")),
            ("/a/b/..", Some("/a/")),
            ("/a/%2e%2E/b", Some("/b")),
            ("/%61%7e%2d", Some("/a~-")),
            ("/a%3ab%c3%a9", Some("/a%3Ab%C3%A9")),
            ("/a%252e", Some("/a%252e")),
            ("/a;v=1/b", Some("/a;v=1/b")),
            ("/a|b", Some("/a%7Cb")),
            ("/..", None),
            ("/a/../../b", None),
            ("/a/..;/b", None),
            ("/a/..;x=1/b", None),
            ("/a/.;/b", None),
            ("/a/..%3Bx/b", None),
            ("/a%2Fb", None),
            ("/a%5cb", None),
            ("/a\\b", None),
            ("/a%", None),
            ("/a%2", None),
            ("/a%zz", None),
            ("/a%00", None),
            ("/a%0d%0a", None),
            ("a", None),
            ("", None),
        ] {
            assert_eq!(norm(input).as_deref(), want, "{input}");
        }
    }

    #[test]
    fn kept_slashes_cannot_hide_dot_segments() {
        let keep = PathOptions {
            keep_encoded_slash: true,
        };
        assert_eq!(normalize_path("/a%2fb", keep).unwrap(), "/a%2Fb");
        for p in [
            "/a/..%2Fb",
            "/a%2F..",
            "/a%5C..%5Cb",
            "/a%2F.%2Fb",
            "/x%2F..;/y",
        ] {
            assert!(normalize_path(p, keep).is_err(), "{p}");
        }
    }

    proptest! {
        #[test]
        fn normalising_twice_changes_nothing(p in "/([a-c./;%|]|%2[eEfF5]|%3[bB]|%4[01]){0,24}", keep: bool) {
            let o = PathOptions { keep_encoded_slash: keep };
            if let Ok(once) = normalize_path(&p, o) {
                prop_assert_eq!(normalize_path(&once, o).unwrap(), once.clone());
                prop_assert!(!once.contains("//"));
                prop_assert!(once.split('/').all(|s| s != "." && s != ".."));
                prop_assert!(once.parse::<http::uri::PathAndQuery>().is_ok());
            }
        }
    }
}
