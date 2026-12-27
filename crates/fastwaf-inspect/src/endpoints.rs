//! The paths a plugin is configured for.
//!
//! Servers differ in how they read a path: many ignore the case, drop `;` parameters or decode
//! `%2F`. A plugin therefore compares all readings in the most lenient form.

use fastwaf_core::path_pattern::PathPattern;
use fastwaf_engine::normalize::path::decode_canonical;

/// Endpoint paths.
pub(crate) struct Endpoints(Vec<PathPattern>);

/// Lower case, no parameters, no empty or dot segments, no `/` at the end.
fn lenient(path: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(path);
    let decoded = decode_canonical(&text);
    let mut out: Vec<&[u8]> = Vec::new();
    for segment in decoded.split(|b| matches!(b, b'/' | b'\\')) {
        let end = segment.iter().position(|b| *b == b';');
        match &segment[..end.unwrap_or(segment.len())] {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut path = Vec::with_capacity(decoded.len());
    for s in out {
        path.push(b'/');
        path.extend(s.iter().map(u8::to_ascii_lowercase));
    }
    if path.is_empty() {
        path.push(b'/');
    }
    path
}

impl Endpoints {
    pub(crate) fn new(paths: &[String]) -> Result<Self, String> {
        paths
            .iter()
            .map(|p| {
                PathPattern::parse(p)?;
                // Written like a request path, so it is read like one.
                let (path, below) = match p.strip_suffix("/*") {
                    Some(path) => (path, true),
                    None => (p.as_str(), false),
                };
                let path = String::from_utf8(lenient(path.as_bytes()))
                    .map_err(|_| format!("{p}: the decoded path is not UTF-8"))?;
                let path = path.trim_end_matches(|c| below && c == '/');
                PathPattern::parse(&format!("{path}{}", if below { "/*" } else { "" }))
            })
            .collect::<Result<_, _>>()
            .map(Endpoints)
    }

    /// Whether one of the readings of the path is an endpoint.
    pub(crate) fn covers(&self, tx: &fastwaf_core::TxView<'_>) -> bool {
        self.contains(tx.path) || tx.other_paths.iter().any(|p| self.contains(p.as_bytes()))
    }

    pub(crate) fn contains(&self, path: &[u8]) -> bool {
        let path = lenient(path);
        self.0.iter().any(|e| e.captures(&path).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_compared_as_a_lenient_server_reads_them() {
        let e = Endpoints::new(&["/graphql".into(), "/v1/mcp/*".into()]).unwrap();
        for (path, yes) in [
            ("/graphql", true),
            ("/GraphQL/", true),
            ("/graphql;a=1", true),
            ("/x/..;/graphql", true),
            ("/graphql%2F", true),
            ("/graphql2", false),
            ("/graphql/x", false),
            ("/v1/mcp", true),
            ("/v1/MCP/session/1", true),
            ("/v1/mcps", false),
            ("/", false),
        ] {
            assert_eq!(e.contains(path.as_bytes()), yes, "{path}");
        }
        for path in [
            "/my%20api/graphql",
            "/caf%C3%A9",
            "/a;v=1/b",
            "/a//b",
            "/A/{x}/c",
            "/",
        ] {
            let e = Endpoints::new(&[path.into()]).unwrap();
            assert!(e.contains(path.as_bytes()), "{path}");
            assert!(!e.contains(b"/other/x"), "{path}");
        }
        assert!(Endpoints::new(&["/a%2Ab".into()]).is_err());
        assert!(Endpoints::new(&["/*".into()]).unwrap().contains(b"/a"));
        assert!(Endpoints::new(&["/a*".into()]).is_err());
    }
}
