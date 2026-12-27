//! The paths a plugin is configured for.
//!
//! Servers differ in how they read a path: many ignore the case, drop `;` parameters or decode
//! `%2F`. A plugin therefore compares all readings in the most lenient form.

use fastwaf_engine::normalize::path::decode_canonical;

struct Entry {
    path: Vec<u8>,
    /// Also every path below it.
    below: bool,
}

/// Endpoint paths. An entry that ends with `/*` covers the path in front of it and all below.
pub(crate) struct Endpoints(Vec<Entry>);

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
    path
}

impl Endpoints {
    pub(crate) fn new(paths: &[String]) -> Self {
        let entry = |p: &String| {
            let above = p.strip_suffix("/*");
            Entry {
                path: lenient(above.unwrap_or(p).as_bytes()),
                below: above.is_some(),
            }
        };
        Endpoints(paths.iter().map(entry).collect())
    }

    /// Whether one of the readings of the path is an endpoint.
    pub(crate) fn covers(&self, tx: &fastwaf_core::TxView<'_>) -> bool {
        self.contains(tx.path) || tx.other_paths.iter().any(|p| self.contains(p.as_bytes()))
    }

    pub(crate) fn contains(&self, path: &[u8]) -> bool {
        let path = lenient(path);
        self.0.iter().any(|e| {
            path.strip_prefix(e.path.as_slice())
                .is_some_and(|rest| rest.is_empty() || (e.below && rest[0] == b'/'))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_compared_as_a_lenient_server_reads_them() {
        let e = Endpoints::new(&["/graphql".into(), "/v1/mcp/*".into()]);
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
        assert!(Endpoints::new(&["/*".into()]).contains(b"/a"));
    }
}
