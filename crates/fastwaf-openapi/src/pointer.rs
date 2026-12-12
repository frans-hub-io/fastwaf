//! JSON pointers (RFC 6901) and `$ref` parsing.

use serde_json::Value;

/// Escapes one reference token: `~` → `~0`, `/` → `~1`.
pub fn escape_token(token: &str) -> String {
    if !token.contains(['~', '/']) {
        return token.to_owned();
    }
    token.replace('~', "~0").replace('/', "~1")
}

/// Appends one token to a pointer.
pub(crate) fn push(pointer: &str, token: &str) -> String {
    let mut out = String::with_capacity(pointer.len() + token.len() + 1);
    out.push_str(pointer);
    out.push('/');
    out.push_str(&escape_token(token));
    out
}

/// A parsed `$ref` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    /// A JSON pointer into the same document, as decoded reference tokens.
    Local(Vec<String>),
    /// Another file or a URL (resolved by the controller, Enterprise).
    Remote,
    /// A fragment that is not a JSON pointer (`#name` anchors) or is malformed.
    Invalid(&'static str),
}

/// Parses a `$ref` string. Local references start with `#`; the fragment is percent-decoded
/// and then split into tokens with `~1` → `/` and `~0` → `~`.
pub fn parse_ref(reference: &str) -> RefTarget {
    let Some(fragment) = reference.strip_prefix('#') else {
        return RefTarget::Remote;
    };
    let Ok(decoded) = percent_encoding::percent_decode_str(fragment).decode_utf8() else {
        return RefTarget::Invalid("fragment is not UTF-8 after percent-decoding");
    };
    if decoded.is_empty() {
        return RefTarget::Local(Vec::new());
    }
    let Some(rest) = decoded.strip_prefix('/') else {
        return RefTarget::Invalid("anchor references are not supported");
    };
    let mut tokens = Vec::new();
    for raw in rest.split('/') {
        match unescape(raw) {
            Some(t) => tokens.push(t),
            None => return RefTarget::Invalid("invalid ~ escape in JSON pointer"),
        }
    }
    RefTarget::Local(tokens)
}

fn unescape(raw: &str) -> Option<String> {
    if !raw.contains('~') {
        return Some(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// The canonical pointer string of decoded tokens (`""` for the root).
pub(crate) fn canonical(tokens: &[String]) -> String {
    let mut out = String::new();
    for t in tokens {
        out.push('/');
        out.push_str(&escape_token(t));
    }
    out
}

/// Resolves decoded tokens against `root`.
pub(crate) fn resolve<'v>(root: &'v Value, tokens: &[String]) -> Option<&'v Value> {
    let mut cur = root;
    for t in tokens {
        cur = match cur {
            Value::Object(map) => map.get(t)?,
            Value::Array(items) => {
                let ok = !t.is_empty()
                    && t.bytes().all(|b| b.is_ascii_digit())
                    && (t == "0" || !t.starts_with('0'));
                if !ok {
                    return None;
                }
                items.get(t.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// Resolves a canonical pointer string produced by [`canonical`].
pub(crate) fn resolve_canonical<'v>(root: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(root);
    }
    let rest = pointer.strip_prefix('/')?;
    let tokens: Option<Vec<String>> = rest.split('/').map(unescape).collect();
    resolve(root, &tokens?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_parses() {
        assert_eq!(escape_token("a/b~c"), "a~1b~0c");
        assert_eq!(push("/paths", "/pets/{id}"), "/paths/~1pets~1{id}");
        assert_eq!(
            parse_ref("#/components/schemas/a~1b~0c"),
            RefTarget::Local(vec!["components".into(), "schemas".into(), "a/b~c".into()])
        );
        assert_eq!(
            parse_ref("#/paths/~1pets%7Bid%7D"),
            RefTarget::Local(vec!["paths".into(), "/pets{id}".into()])
        );
        assert_eq!(parse_ref("#/a%25b"), RefTarget::Local(vec!["a%b".into()]));
        assert_eq!(parse_ref("other.yaml#/x"), RefTarget::Remote);
        assert_eq!(parse_ref("https://example.com/s.json"), RefTarget::Remote);
        assert!(matches!(parse_ref("#anchor"), RefTarget::Invalid(_)));
        assert!(matches!(parse_ref("#/a~2"), RefTarget::Invalid(_)));
        assert!(matches!(parse_ref("#/a%FF"), RefTarget::Invalid(_)));
        assert_eq!(parse_ref("#"), RefTarget::Local(vec![]));
    }

    #[test]
    fn resolves() {
        let v = serde_json::json!({"a": [{"b/c": 1}, 2], "": {"x": true}});
        let t = |s: &str| match parse_ref(s) {
            RefTarget::Local(t) => t,
            _ => panic!(),
        };
        assert_eq!(resolve(&v, &t("#/a/0/b~1c")), Some(&serde_json::json!(1)));
        assert_eq!(resolve(&v, &t("#/a/01")), None);
        assert_eq!(resolve(&v, &t("#/a/5")), None);
        assert_eq!(resolve(&v, &t("#//x")), Some(&serde_json::json!(true)));
        let tokens = t("#/a/0/b~1c");
        assert_eq!(canonical(&tokens), "/a/0/b~1c");
        assert_eq!(
            resolve_canonical(&v, "/a/0/b~1c"),
            Some(&serde_json::json!(1))
        );
    }
}
