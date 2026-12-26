//! GraphQL limits through the engine.

use std::sync::Arc;

use fastwaf_core::{Action, PluginRegistry, Reason};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{CheckAction, GraphQlIr, ids};
use fastwaf_testkit::{object, policy, post_json, request, rules, try_policy};
use serde_json::json;

const SCHEMA: &str = r"
schema { query: Root }
type Root { user(id: ID): User users(first: Int): [User!]! feed(first: Int): Feed }
type User { id: ID name: String friends(first: Int): [User] }
type Feed { nodes: [User] }
extend type User { posts: [Post] }
type Post { title: String }
";

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::graphql::register(&mut r);
    r
}

fn waf(tune: impl FnOnce(&mut GraphQlIr)) -> Arc<CompiledPolicy> {
    let mut ir = GraphQlIr::new(vec!["/graphql".into()]);
    tune(&mut ir);
    policy(&registry(), vec![object(ids::GRAPHQL, &ir)], |_| {})
}

fn ask(p: &Arc<CompiledPolicy>, query: &str) -> (Reason, Option<&'static str>) {
    let (tx, v) = post_json(p, "/graphql", &json!({ "query": query }).to_string());
    (v.reason, tx.detail())
}

#[test]
fn limits_hold_with_fragments_expanded() {
    let p = waf(|ir| {
        ir.max_depth = 4;
        ir.max_aliases = 3;
    });
    assert_eq!(ask(&p, "{ user { friends { name } } }").0, Reason::Allowed);
    let deep = "{ ...A } fragment A on Q { a { ...B } } fragment B on Q { b { c { d { e } } } }";
    assert_eq!(
        ask(&p, deep),
        (Reason::LimitExceeded, Some("graphql.depth"))
    );
    let aliases = "{ ...A ...A } fragment A on Q { a: x b: x }";
    assert_eq!(
        ask(&p, aliases),
        (Reason::LimitExceeded, Some("graphql.aliases"))
    );
    let cycle = "{ ...A } fragment A on Q { a { ...B } } fragment B on Q { b { ...A } }";
    assert_eq!(
        ask(&p, cycle),
        (Reason::ParseError, Some("graphql.fragmentCycle"))
    );
    assert_eq!(ask(&p, "{ a"), (Reason::ParseError, Some("graphql.syntax")));
    let open = "{a".repeat(5000);
    assert_eq!(ask(&p, &open).0, Reason::LimitExceeded);
}

#[test]
fn a_chain_of_fragments_neither_explodes_nor_overflows() {
    let mut q = "{ ...F0 }".to_owned();
    for i in 0..400 {
        q.push_str(&format!(
            " fragment F{i} on Q {{ ...F{} ...F{} }}",
            i + 1,
            i + 1
        ));
    }
    let p = waf(|_| {});
    assert_eq!(ask(&p, &q), (Reason::LimitExceeded, Some("graphql.depth")));
    let mut q = "{ ...F0 }".to_owned();
    for i in 0..100 {
        q.push_str(&format!(
            " fragment F{i} on Q {{ ...F{} ...F{} }}",
            i + 1,
            i + 1
        ));
    }
    q.push_str(" fragment F100 on Q { x }");
    assert_eq!(ask(&p, &q), (Reason::LimitExceeded, Some("graphql.cost")));
}

#[test]
fn many_operations_over_one_fragment_are_bounded() {
    let mut q = format!("fragment F on Q {{ {} }}", "x ".repeat(3000));
    for i in 0..800 {
        q.push_str(&format!(" query Q{i} {{ ...F }}"));
    }
    assert_eq!(ask(&waf(|_| {}), &q).1, Some("graphql.tokens"));
}

#[test]
fn costs_follow_the_schema_and_the_arguments() {
    let p = waf(|ir| {
        ir.schema = Some(SCHEMA.into());
        ir.max_cost = 1000;
        ir.field_costs.insert("Post.title".into(), 50);
    });
    assert_eq!(ask(&p, "{ users { friends { name } } }").0, Reason::Allowed);
    assert_eq!(
        ask(&p, "{ users { friends { friends { name } } } }").1,
        Some("graphql.cost")
    );
    assert_eq!(
        ask(&p, "{ users(first: 2000) { id } }").1,
        Some("graphql.cost")
    );
    assert_eq!(
        ask(&p, "{ feed(first: 400) { nodes { id } } }").0,
        Reason::Allowed
    );
    assert_eq!(ask(&p, "{ user { posts { title } } }").0, Reason::Allowed);
    assert_eq!(
        ask(&p, "{ users { posts { title } } }").1,
        Some("graphql.cost")
    );
    let body = json!({
        "query": "query($n: Int = 1) { users(first: $n) { id } }",
        "variables": {"n": 5000},
    });
    let (tx, _) = post_json(&p, "/graphql", &body.to_string());
    assert_eq!(tx.detail(), Some("graphql.cost"));
}

#[test]
fn a_batch_counts_as_one_request() {
    let p = waf(|ir| {
        ir.max_batch = 3;
        ir.max_aliases = 4;
    });
    let batch = |n: usize, q: &str| {
        let body = serde_json::to_string(&vec![json!({ "query": q }); n]).expect("json");
        let (tx, v) = post_json(&p, "/graphql", &body);
        (v.reason, tx.detail())
    };
    assert_eq!(batch(3, "{ a }").0, Reason::Allowed);
    assert_eq!(batch(4, "{ a }").1, Some("graphql.batch"));
    assert_eq!(batch(3, "{ a: x b: x }").1, Some("graphql.aliases"));
}

#[test]
fn introspection_and_stored_queries_need_a_permission() {
    let p = waf(|_| {});
    assert_eq!(
        ask(
            &p,
            "{ ...A } fragment A on Q { __schema { types { name } } }"
        ),
        (Reason::ContentPolicy, Some("graphql.introspection"))
    );
    assert_eq!(ask(&p, "{ user { __typename } }").0, Reason::Allowed);
    let stored = r#"{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}"#;
    let (tx, v) = post_json(&p, "/graphql", stored);
    assert_eq!(
        (v.status, tx.detail()),
        (403, Some("graphql.persistedQuery"))
    );
    let p = waf(|ir| {
        ir.introspection = true;
        ir.persisted_queries = true;
    });
    assert_eq!(
        ask(&p, "{ __schema { types { name } } }").0,
        Reason::Allowed
    );
    assert_eq!(post_json(&p, "/graphql", stored).1.reason, Reason::Allowed);
}

#[test]
fn every_way_to_send_a_document_is_read() {
    let p = waf(|_| {});
    let get = |path: &str| request(&p, "GET", path, &[], None);
    assert_eq!(get("/graphql?query=%7Ba%7D").1.reason, Reason::Allowed);
    assert_eq!(get("/graphql").1.reason, Reason::Allowed);
    for path in [
        "/graphql?query=%7B__schema%7Ba%7D%7D",
        "/graphql/?query=%7B__schema%7Ba%7D%7D",
        "/graphql?query=%7Ba%7D&query=%7B__schema%7Ba%7D%7D",
        "/graphql?query=%7Ba%7D&Query=%7B__schema%7Ba%7D%7D",
    ] {
        assert_eq!(get(path).1.action, Action::Block, "{path}");
    }
    let post = |path: &str, kind: &str, body: &str| {
        let r = request(
            &p,
            "POST",
            path,
            &[("content-type", kind)],
            Some(body.as_bytes()),
        );
        (r.1.reason, r.0.detail())
    };
    assert_eq!(
        post("/other", "application/graphql", "{ __schema { a } }").1,
        Some("graphql.introspection")
    );
    assert_eq!(
        post("/graphql", "text/plain", r#"{"query":"{a}"}"#),
        (Reason::ContentPolicy, Some("graphql.contentType"))
    );
    assert_eq!(
        post(
            "/graphql",
            "application/json",
            r#"{"query":"{a}","Query":"{ __schema { a } }"}"#
        )
        .0,
        Reason::ParseError
    );
    assert_eq!(
        post(
            "/other",
            "application/json",
            r#"{"query":"{ __schema { a } }"}"#
        )
        .0,
        Reason::Allowed
    );
}

#[test]
fn literals_and_variables_are_scanned() {
    let p = waf(|_| {});
    let doc = r#"{ user(id: "1' UNION SELECT password FROM users--") { id } }"#;
    let (tx, v) = request(
        &p,
        "POST",
        "/graphql",
        &[("content-type", "application/graphql")],
        Some(doc.as_bytes()),
    );
    assert_eq!(v.reason, Reason::SignatureScore, "{:?}", rules(&tx));
    let url = "/graphql?query=%7Ba%7D&variables=%7B%22id%22%3A%221%5Cu0027%20UNION%20SELECT%20password%20FROM%20users--%22%7D";
    assert_eq!(
        request(&p, "GET", url, &[], None).1.reason,
        Reason::SignatureScore
    );
}

#[test]
fn unknown_fields_are_logged_or_refused() {
    let with = |action| {
        waf(|ir| {
            ir.schema = Some(SCHEMA.into());
            ir.unknown_field = action;
        })
    };
    let (tx, v) = post_json(
        &with(CheckAction::Log),
        "/graphql",
        r#"{"query":"{ user { secret } }"}"#,
    );
    assert_eq!(v.action, Action::Log);
    assert_eq!(rules(&tx), ["graphql.unknownField"]);
    assert_eq!(
        ask(&with(CheckAction::Block), "{ user { secret } }"),
        (Reason::ContentPolicy, Some("graphql.unknownField"))
    );
}

#[test]
fn a_broken_schema_is_a_compile_error() {
    let mut ir = GraphQlIr::new(vec!["/graphql".into()]);
    ir.schema = Some("type Query {".into());
    assert!(try_policy(&registry(), vec![object(ids::GRAPHQL, &ir)], |_| {}).is_err());
}

#[test]
fn other_spellings_of_the_endpoint_are_covered() {
    let p = waf(|_| {});
    let body = json!({"query": "{ __schema { types { name } } }"}).to_string();
    for path in ["/GraphQL", "/graphql/", "/graphql;a=1", "/graphql%2F"] {
        let v = post_json(&p, path, &body).1;
        assert_ne!(v.reason, Reason::Allowed, "{path}");
    }
    assert_eq!(post_json(&p, "/graphs", &body).1.reason, Reason::Allowed);
}

#[test]
fn a_stored_query_in_the_url_needs_the_permission() {
    let p = waf(|_| {});
    for path in ["/graphql?documentId=ab", "/graphql?id=ab"] {
        let (tx, _) = request(&p, "GET", path, &[], None);
        assert_eq!(tx.detail(), Some("graphql.persistedQuery"), "{path}");
    }
}
