//! Request scope of a virtual patch (`scope` of a CVE pack rule, [`PatchScopeIr`]).
//!
//! A scope is a cheap pre-filter on the request head, checked at pipeline step 2 before any
//! operator runs: a patch whose scope the request does not match is switched off for that
//! request (head and body fields alike). It only narrows where a rule runs, never what it
//! matches, and it touches nothing else in the policy.
//!
//! Matching errs towards running the rule:
//! - methods compare ASCII case-insensitively, `GET` also covers `HEAD`, and the values of the
//!   method-override headers (`x-http-method-override`, `x-http-method`, `x-method-override`)
//!   count as request methods too;
//! - paths match the normalized path and, for a path that resolves differently on some servers,
//!   its alternate form; comparison ignores ASCII case, `Exact` ignores one trailing `/`,
//!   `PathPrefix` matches whole segments, and `RegularExpression` must match the whole path.
//!
//! Regular expressions use the same linear engine (`regex-automata` meta regex) and compile
//! limits as rule patterns; there is no backtracking engine here.

use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_ir::{PatchScopeIr, PathMatchType};

use crate::bounded::{BoundedRegex, StopFn};
use crate::compile::{meta_config, regex_diag, syntax_config};
use crate::limits::CompileLimits;

/// Headers whose values count as request methods for scope matching.
pub const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

#[derive(Clone, Debug)]
enum ScopePath {
    Exact(String),
    Prefix(String),
    Regex(Arc<BoundedRegex>),
}

/// A compiled [`PatchScopeIr`].
#[derive(Clone, Debug)]
pub struct CompiledScope {
    methods: Vec<String>,
    paths: Vec<ScopePath>,
}

/// A scope compile error: diagnostic code, pointer suffix below the scope, message.
pub type ScopeError = (&'static str, String, String);

fn trim_slash(p: &str) -> &str {
    if p.len() > 1 {
        p.strip_suffix('/').unwrap_or(p)
    } else {
        p
    }
}

fn prefix_ci(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let (p, x) = (path.as_bytes(), prefix.as_bytes());
    p.len() >= x.len()
        && p[..x.len()].eq_ignore_ascii_case(x)
        && (p.len() == x.len() || p[x.len()] == b'/')
}

impl CompiledScope {
    /// Checks and compiles a scope ([`PatchScopeIr::check`], then the regular expressions
    /// within `limits`). Every problem is returned; any error rejects the rule.
    pub fn compile(scope: &PatchScopeIr, limits: &CompileLimits) -> Result<Self, Vec<ScopeError>> {
        let mut errs: Vec<ScopeError> = scope
            .check()
            .into_iter()
            .map(|(p, m)| (codes::RULE_INVALID, p, format!("{m}; rule rejected")))
            .collect();
        let mut paths = Vec::with_capacity(scope.paths.len());
        for (i, p) in scope.paths.iter().enumerate() {
            match p.r#type {
                PathMatchType::Exact => paths.push(ScopePath::Exact(trim_slash(&p.value).into())),
                PathMatchType::PathPrefix => {
                    paths.push(ScopePath::Prefix(p.value.trim_end_matches('/').to_owned()))
                }
                PathMatchType::RegularExpression => {
                    if p.value.len() > limits.max_pattern_bytes {
                        continue;
                    }
                    let built = BoundedRegex::new(
                        &[format!("^(?:{})$", p.value)],
                        syntax_config(limits).case_insensitive(true),
                        meta_config(limits, 1, false),
                    );
                    match built {
                        Ok(re) => paths.push(ScopePath::Regex(Arc::new(re))),
                        Err(e) => {
                            let (code, msg) = regex_diag(&e);
                            errs.push((code, format!("/paths/{i}/value"), msg));
                        }
                    }
                }
            }
        }
        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(CompiledScope {
            methods: scope.methods.clone(),
            paths,
        })
    }

    /// True when the request matches: one of `methods` (the request method, then any
    /// method-override header values) matches a listed method, when methods are listed, and
    /// one of `paths` (the normalized path, then its alternate form) matches a listed path,
    /// when paths are listed.
    pub fn matches(&self, methods: &[&[u8]], paths: &[&str]) -> bool {
        self.matches_until(methods, paths, &|| false)
    }

    /// [`CompiledScope::matches`] that ends once `stop` returns true. It then answers that the
    /// request matches: the rule runs, and the budget of the request decides.
    pub fn matches_until(&self, methods: &[&[u8]], paths: &[&str], stop: StopFn<'_>) -> bool {
        let method_ok = self.methods.is_empty()
            || methods.iter().any(|m| {
                let m = m.trim_ascii();
                self.methods.iter().any(|s| {
                    m.eq_ignore_ascii_case(s.as_bytes())
                        || (s == "GET" && m.eq_ignore_ascii_case(b"HEAD"))
                })
            });
        if !method_ok {
            return false;
        }
        self.paths.is_empty()
            || paths.iter().any(|path| {
                self.paths.iter().any(|s| match s {
                    ScopePath::Exact(v) => trim_slash(path).eq_ignore_ascii_case(v),
                    ScopePath::Prefix(v) => prefix_ci(path, v),
                    ScopePath::Regex(re) => re.is_match(path.as_bytes(), stop).unwrap_or(true),
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use fastwaf_ir::PathMatchIr;

    use super::*;

    fn path(t: PathMatchType, v: &str) -> PathMatchIr {
        PathMatchIr {
            r#type: t,
            value: v.into(),
        }
    }

    fn scope(methods: &[&str], paths: Vec<PathMatchIr>) -> CompiledScope {
        CompiledScope::compile(
            &PatchScopeIr {
                methods: methods.iter().map(|m| (*m).to_owned()).collect(),
                paths,
            },
            &CompileLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn methods() {
        let s = scope(&["POST", "GET"], vec![]);
        assert!(s.matches(&[b"POST"], &["/"]));
        assert!(s.matches(&[b"post"], &["/"]));
        assert!(s.matches(&[b"HEAD"], &["/"]));
        assert!(!s.matches(&[b"PUT"], &["/"]));
        assert!(s.matches(&[b"PUT", b" post "], &["/"]), "override header");
    }

    #[test]
    fn paths() {
        let s = scope(
            &[],
            vec![
                path(PathMatchType::PathPrefix, "/admin/"),
                path(PathMatchType::Exact, "/upload"),
                path(PathMatchType::RegularExpression, "/api/[^/]+/export"),
            ],
        );
        for yes in [
            "/admin",
            "/admin/users",
            "/ADMIN/x",
            "/upload",
            "/upload/",
            "/Upload",
            "/api/orders/export",
        ] {
            assert!(s.matches(&[b"GET"], &[yes]), "{yes}");
        }
        for no in [
            "/administrator",
            "/upload/x",
            "/api/orders/export/x",
            "/x/api/a/export",
            "/",
        ] {
            assert!(!s.matches(&[b"GET"], &[no]), "{no}");
        }
        assert!(s.matches(&[b"GET"], &["/public", "/admin/x"]), "alternate");
    }

    #[test]
    fn both_dimensions_must_match() {
        let s = scope(&["POST"], vec![path(PathMatchType::PathPrefix, "/admin")]);
        assert!(s.matches(&[b"POST"], &["/admin/x"]));
        assert!(!s.matches(&[b"GET"], &["/admin/x"]));
        assert!(!s.matches(&[b"POST"], &["/public"]));
    }

    #[test]
    fn errors() {
        let bad = PatchScopeIr {
            methods: vec!["get".into(), "G T".into()],
            paths: vec![
                path(PathMatchType::PathPrefix, "admin"),
                path(PathMatchType::RegularExpression, "(unclosed"),
                path(PathMatchType::RegularExpression, "(?=look)"),
                path(PathMatchType::Exact, ""),
            ],
        };
        let errs = CompiledScope::compile(&bad, &CompileLimits::default()).unwrap_err();
        let ptrs: Vec<&str> = errs.iter().map(|e| e.1.as_str()).collect();
        assert_eq!(
            ptrs,
            [
                "/methods/0",
                "/methods/1",
                "/paths/0/value",
                "/paths/3/value",
                "/paths/1/value",
                "/paths/2/value"
            ]
        );
        assert_eq!(errs[4].0, codes::RULE_REGEX_INVALID);
        let empty = CompiledScope::compile(&PatchScopeIr::default(), &CompileLimits::default());
        assert_eq!(empty.unwrap_err()[0].1, "");
    }
}
