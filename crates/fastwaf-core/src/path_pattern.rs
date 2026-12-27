//! The paths that a policy names, written the same way in every field.
//!
//! `/orders` is that path. `{name}` stands for one segment, as in `/orders/{id}/notes`. `/*` at
//! the end stands for the path in front of it and everything below: `/admin/*` covers `/admin`
//! and `/admin/users`, not `/administrator`.

enum Segment {
    Literal(String),
    Param(String),
}

/// A path pattern.
pub struct PathPattern {
    segments: Vec<Segment>,
    /// Also everything below.
    below: bool,
}

impl PathPattern {
    /// Reads a pattern; the error says what is wrong with it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "{text}: not a path; it starts with /, {{name}} stands for a whole segment, and * \
                 is only allowed as /* at the end"
            )
        };
        let (path, below) = match text.strip_suffix("/*") {
            Some(p) => (p, true),
            None => (text, false),
        };
        let mut segments: Vec<Segment> = Vec::new();
        if !path.is_empty() || !below {
            for s in path.strip_prefix('/').ok_or_else(bad)?.split('/') {
                let param = s.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
                let name = param.unwrap_or(s);
                if name.contains(['{', '}', '*', '?', '#']) || param == Some("") {
                    return Err(bad());
                }
                let known = |o: &Segment| matches!(o, Segment::Param(p) if p == name);
                if param.is_some() && segments.iter().any(known) {
                    return Err(format!("{text}: {{{name}}} is there twice"));
                }
                segments.push(match param {
                    Some(p) => Segment::Param(p.to_owned()),
                    None => Segment::Literal(s.to_owned()),
                });
            }
        }
        Ok(PathPattern { segments, below })
    }

    /// The names of the segments that stand for any value, in order.
    pub fn params(&self) -> impl Iterator<Item = &str> {
        self.segments.iter().filter_map(|s| match s {
            Segment::Param(p) => Some(p.as_str()),
            Segment::Literal(_) => None,
        })
    }

    fn run<'a>(
        &self,
        segments: &[Segment],
        path: &'a [u8],
        same: impl Fn(&[u8], &[u8]) -> bool,
        mut param: impl FnMut(&'a [u8]),
    ) -> bool {
        let mut parts = path.split(|b| *b == b'/');
        for s in segments {
            let Some(part) = parts.next() else {
                return false;
            };
            match s {
                Segment::Literal(l) if same(l.as_bytes(), part) => {}
                Segment::Param(_) if !part.is_empty() => param(part),
                _ => return false,
            }
        }
        self.below || parts.next().is_none()
    }

    /// Whether the pattern covers exactly this path. For what relaxes a protection.
    pub fn covers(&self, path: &[u8]) -> bool {
        path.strip_prefix(b"/")
            .is_some_and(|p| self.run(&self.segments, p, |a, b| a == b, |_| {}))
    }

    /// The segments that stand for parameters when the pattern covers the path in any letter
    /// case, with or without a slash at the end. For what restricts.
    pub fn captures<'a>(&self, path: &'a [u8]) -> Option<Vec<&'a [u8]>> {
        let path = path.strip_prefix(b"/")?;
        let path = path.strip_suffix(b"/").unwrap_or(path);
        let segments = match self.segments.as_slice() {
            [rest @ .., Segment::Literal(l)] if l.is_empty() && !rest.is_empty() => rest,
            all => all,
        };
        let mut params = Vec::new();
        self.run(segments, path, <[u8]>::eq_ignore_ascii_case, |p| {
            params.push(p);
        })
        .then_some(params)
    }

    /// Whether [`PathPattern::captures`] finds the path or another reading of it.
    pub fn restricts(&self, tx: &crate::TxView<'_>) -> bool {
        self.captures(tx.path).is_some()
            || tx
                .other_paths
                .iter()
                .any(|p| self.captures(p.as_bytes()).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_covers_whole_segments() {
        let is = |t: &str, p: &str| PathPattern::parse(t).unwrap().covers(p.as_bytes());
        for (pattern, path, yes) in [
            ("/", "/", true),
            ("/", "/a", false),
            ("/a", "/a", true),
            ("/a", "/A", false),
            ("/a", "/a/", false),
            ("/a/", "/a/", true),
            ("/a/", "/a", false),
            ("/a/*", "/a", true),
            ("/a/*", "/a/", true),
            ("/a/*", "/a/b/c", true),
            ("/a/*", "/ab", false),
            ("/*", "/", true),
            ("/*", "/a/b", true),
            ("/a/{id}", "/a/7", true),
            ("/a/{id}", "/a/", false),
            ("/a/{id}/*", "/a/7/b", true),
            ("/a/{id}/b", "/a/7/c", false),
            ("/a", "a", false),
        ] {
            assert_eq!(is(pattern, path), yes, "{pattern} {path}");
        }
    }

    #[test]
    fn a_restriction_has_the_parameters_and_ignores_case() {
        let is = |t: &str, p: &str| {
            PathPattern::parse(t)
                .unwrap()
                .captures(p.as_bytes())
                .map(|v| {
                    v.iter()
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .collect::<Vec<_>>()
                        .join(",")
                })
        };
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(is("/users/{id}", "/users/7"), some("7"));
        assert_eq!(is("/users/{id}", "/Users/7/"), some("7"));
        assert_eq!(is("/users/{id}/", "/users/7"), some("7"));
        assert_eq!(is("/users/{id}", "/users/7/x"), None);
        assert_eq!(is("/users/{id}", "/users/"), None);
        assert_eq!(is("/users/{id}/*", "/users/7"), some("7"));
        assert_eq!(is("/{a}/x/{b}/*", "/1/x/2/3/4"), some("1,2"));
        assert_eq!(is("/*", "/a/b"), some(""));
        assert_eq!(is("/", "/"), some(""));
        assert_eq!(is("/", "/a"), None);
    }

    #[test]
    fn other_texts_are_refused() {
        for bad in [
            "", "users", "*", "/a{b}", "/{}", "/{a}/{a}", "/a*", "/*/a", "/a/*/*", "/a?b", "/a#b",
        ] {
            assert!(PathPattern::parse(bad).is_err(), "{bad}");
        }
    }
}
