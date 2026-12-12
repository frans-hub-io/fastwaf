//! Selector targets (`query.values:<name>`, `cookies.values:/regex/`, `body.freeText:<pointer>`),
//! exclusions (`!kind:selector`), the `client.ip` target and the explicit prefilter policy.

mod common;

use common::{compile_yaml, compile_yaml_with, eval, ids, rule};
use fastwaf_core::Location;
use fastwaf_core::diag::codes;
use fastwaf_rules::{CompileLimits, Pair, RequestFields};

#[test]
fn query_selectors_pick_named_parameters() {
    let set = compile_yaml(&format!(
        "{}{}{}",
        rule("v", "[\"query.values:id\"]", "[]", "{contains: x}"),
        rule("r", "[\"query.values:/^user_/\"]", "[]", "{contains: x}"),
        rule(
            "n",
            "[\"query.names:/^debug$/\"]",
            "[]",
            "{contains: debug}"
        ),
    ));
    let q = [Pair::new(b"ID", b"x"), Pair::new(b"other", b"x")];
    assert_eq!(
        ids(&eval(
            &set,
            &RequestFields {
                query: &q,
                ..RequestFields::default()
            }
        )),
        vec!["v"]
    );
    let q = [Pair::new(b"User_Name", b"x"), Pair::new(b"debug", b"1")];
    assert_eq!(
        ids(&eval(
            &set,
            &RequestFields {
                query: &q,
                ..RequestFields::default()
            }
        )),
        vec!["n", "r"]
    );
}

#[test]
fn body_pointer_selectors_are_exact() {
    let set = compile_yaml(&rule(
        "b",
        "[\"body.freeText:/user/name\"]",
        "[]",
        "{contains: x}",
    ));
    let body = [Pair::new(b"/user/name", b"x")];
    let other = [Pair::new(b"/USER/name", b"x")];
    let f = eval(
        &set,
        &RequestFields {
            body_free_text: &body,
            ..RequestFields::default()
        },
    );
    assert_eq!(ids(&f), vec!["b"]);
    assert_eq!(f[0].location, Location::Body);
    assert!(
        eval(
            &set,
            &RequestFields {
                body_free_text: &other,
                ..RequestFields::default()
            }
        )
        .is_empty()
    );
}

#[test]
fn exclusions_skip_selected_fields_only() {
    let set = compile_yaml(&rule(
        "e",
        "[cookies.values, query.values, \"!cookies.values:/^_ga(?:_\\\\w+)?$/\", \"!cookies.values:__gads\", \"!query.values:token\"]",
        "[]",
        "{contains: \"<x\"}",
    ));
    let run = |cookies: &[Pair<'_>], query: &[Pair<'_>]| {
        ids(&eval(
            &set,
            &RequestFields {
                cookies,
                query,
                ..RequestFields::default()
            },
        ))
    };
    assert!(run(&[Pair::new(b"_ga", b"<x")], &[]).is_empty());
    assert!(run(&[Pair::new(b"_GA_ABC", b"<x")], &[]).is_empty());
    assert!(run(&[Pair::new(b"__GADS", b"<x")], &[]).is_empty());
    assert!(run(&[], &[Pair::new(b"token", b"<x")]).is_empty());
    assert_eq!(run(&[Pair::new(b"_gat", b"<x")], &[]), vec!["e"]);
    assert_eq!(run(&[], &[Pair::new(b"_ga", b"<x")]), vec!["e"]);
    let f = eval(
        &set,
        &RequestFields {
            cookies: &[Pair::new(b"_ga", b"<x"), Pair::new(b"sid", b"<x")],
            ..RequestFields::default()
        },
    );
    assert_eq!(ids(&f), vec!["e"]);
    assert_eq!(f[0].field.as_deref(), Some("sid"));
}

#[test]
fn bad_selectors_and_exclusion_only_rules_are_rejected() {
    let (set, diags) = compile_yaml_with(
        &format!(
            "{}{}",
            rule(
                "bad",
                "[\"query.values:/(unclosed/\"]",
                "[]",
                "{contains: x}"
            ),
            rule("ok", "[\"query.values:/a/\"]", "[]", "{contains: x}"),
        ),
        &CompileLimits::default(),
    );
    assert_eq!(set.len(), 1);
    assert!(
        diags.iter().any(|d| d.code == codes::RULE_REGEX_INVALID
            && d.pointer.as_deref() == Some("/rules/0/targets/0")),
        "{diags:?}"
    );
    let (set, diags) = compile_yaml_with(
        &rule("neg", "[\"!query.values:a\"]", "[]", "{contains: x}"),
        &CompileLimits::default(),
    );
    assert!(set.is_empty());
    assert!(
        diags
            .iter()
            .any(|d| d.pointer.as_deref() == Some("/rules/0/targets")),
        "{diags:?}"
    );
}

#[test]
fn client_ip_target() {
    let set = compile_yaml(&rule(
        "ip",
        "[client.ip]",
        "[]",
        "{ipMatch: [\"198.51.100.0/24\", \"2001:db8::/32\"]}",
    ));
    let hit = |ip: &[u8]| {
        !eval(
            &set,
            &RequestFields {
                client_ip: Some(ip),
                ..RequestFields::default()
            },
        )
        .is_empty()
    };
    assert!(hit(b"198.51.100.7"));
    assert!(hit(b"2001:db8::1"));
    assert!(hit(b"::ffff:198.51.100.9"));
    assert!(!hit(b"203.0.113.5"));
    assert!(eval(&set, &RequestFields::default()).is_empty());
    let f = eval(
        &set,
        &RequestFields {
            client_ip: Some(b"198.51.100.7"),
            ..RequestFields::default()
        },
    );
    assert_eq!(f[0].location, Location::ClientIp);
    assert_eq!(f[0].field, None);
}

#[test]
fn raw_query_and_uri_targets() {
    let set = compile_yaml(&format!(
        "{}{}",
        rule("q", "[query.raw]", "[]", "{rx: \"(?i)%3cscript\"}"),
        rule("u", "[uri.raw]", "[]", "{rx: \"^/a/%2e%2e/\"}"),
    ));
    let decoded = [Pair::new(b"x", b"<script>")];
    let f = eval(
        &set,
        &RequestFields {
            query: &decoded,
            query_raw: Some(b"x=%3Cscript%3E"),
            uri_raw: Some(b"/a/%2e%2e/b?x=%3Cscript%3E"),
            ..RequestFields::default()
        },
    );
    assert_eq!(ids(&f), vec!["q", "u"]);
    assert_eq!(f[0].location, Location::Query);
    assert_eq!(f[1].location, Location::Path);
    assert!(f.iter().all(|x| x.field.is_none()));
    let f = eval(
        &set,
        &RequestFields {
            query: &decoded,
            ..RequestFields::default()
        },
    );
    assert!(
        f.is_empty(),
        "raw targets are not derived from decoded fields"
    );
}

#[test]
fn explicit_prefilter_is_verified() {
    let good = rule(
        "g",
        "[query.values]",
        "[]",
        "{rx: \"(?:union|intersect)\\\\s+select\", prefilter: [select]}",
    );
    let (_, diags) = compile_yaml_with(&good, &CompileLimits::default());
    assert!(diags.is_empty(), "{diags:?}");

    let bad = rule(
        "b",
        "[query.values]",
        "[]",
        "{rx: \"(?:union|drop)\\\\s+\\\\w+\", prefilter: [union]}",
    );
    let (set, diags) = compile_yaml_with(&bad, &CompileLimits::default());
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(
        diags[0].pointer.as_deref(),
        Some("/rules/0/match/prefilter")
    );
    assert_eq!(diags[0].severity, fastwaf_core::Severity::Warning);
    let q = [Pair::new(b"p", b"drop table")];
    assert_eq!(
        ids(&eval(
            &set,
            &RequestFields {
                query: &q,
                ..RequestFields::default()
            }
        )),
        vec!["b"],
        "the unsound explicit list must not hide a match"
    );
}
