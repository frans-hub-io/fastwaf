//! Access rules on the claims of a caller, through the engine.

use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use fastwaf_core::{Action, PluginRegistry, Reason, Verdict};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::ids;
use fastwaf_testkit::{object, policy, request, rules, try_policy};
use serde_json::{Value, json};

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("key")
}

fn token(claims: &Value) -> String {
    let mut all = json!({"iss": "https://id.example.com", "aud": "shop", "exp": 4_000_000_000_u64});
    for (k, v) in claims.as_object().expect("claims") {
        all[k] = v.clone();
    }
    let message = format!(
        "{}.{}",
        B64.encode(br#"{"alg":"EdDSA"}"#),
        B64.encode(all.to_string())
    );
    let sig = B64.encode(key().sign(message.as_bytes()));
    format!("Bearer {message}.{sig}")
}

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::register(&mut r);
    r
}

fn caller() -> Value {
    json!({
        "header": "authorization", "issuers": [{
            "issuer": "https://id.example.com", "audiences": ["shop"],
            "keys": [{"kty": "OKP", "crv": "Ed25519", "x": B64.encode(key().public_key().as_ref())}]
        }]
    })
}

fn guarded(access: &Value) -> Arc<CompiledPolicy> {
    policy(
        &registry(),
        vec![
            object(ids::CALLER, &caller()),
            object(ids::ACCESS_CONTROL, access),
        ],
        |_| {},
    )
}

fn rule(path: &str, methods: &[&str], require: &Value) -> Value {
    json!({"name": "own", "path": path, "methods": methods, "require": require, "block": true,
        "unless": [{"claim": "/realm_access/roles", "is": {"anyOf": ["admin"]}}]})
}

fn ask(p: &Arc<CompiledPolicy>, method: &str, path: &str, head: &[(&str, &str)]) -> Verdict {
    request(p, method, path, head, None).1
}

#[test]
fn a_caller_reaches_only_its_own_objects() {
    let own = json!([{"claim": "sub", "is": {"path": "id"}}]);
    let p = guarded(&json!({"rules": [rule("/api/users/{id}/*", &[], &own)]}));
    let auth = token(&json!({"sub": "u1"}));
    let get = |path: &str| ask(&p, "GET", path, &[("authorization", &auth)]);
    for ok in [
        "/api/users/u1",
        "/api/users/u1/orders/5",
        "/API/users/u1/",
        "/api/other",
        "/api/users/%751",
    ] {
        assert_eq!(get(ok).action, Action::Allow, "{ok}");
    }
    for no in [
        "/api/users/u2",
        "/api/Users/u2/orders",
        "/api//users/u2",
        "/api/users/U1",
        "/api/users/u1/../u2",
        "/api;x/users/u2",
        "/api/users/u1;a/..;/u2",
        "/api/users/u1%2F..%2Fu2",
        "/api/users;%2Fu1/u2",
        "/api/users;%5Cu1/u2",
    ] {
        let v = get(no);
        assert_eq!(v.action, Action::Block, "{no}");
    }
    let v = get("/api/users/u2");
    assert_eq!((v.reason, v.status), (Reason::AccessDenied, 403));
    let v = ask(&p, "OPTIONS", "/api/users/u2", &[]);
    assert_eq!(v.action, Action::Allow, "a preflight has no token");

    let admin = token(&json!({"sub": "a", "realm_access": {"roles": ["staff", "admin"]}}));
    let v = ask(&p, "GET", "/api/users/u2", &[("authorization", &admin)]);
    assert_eq!(v.action, Action::Allow);
    let (tx, _) = request(
        &p,
        "GET",
        "/api/users/u2",
        &[("authorization", &auth)],
        None,
    );
    assert_eq!(rules(&tx), ["access-control.own"]);
}

#[test]
fn a_request_needs_a_valid_token() {
    let own = json!([{"claim": "sub", "is": {"path": "id"}}]);
    let p = guarded(&json!({"rules": [rule("/api/users/{id}", &[], &own)]}));
    let good = token(&json!({"sub": "u1"}));
    let forged = format!("{}A{}", &good[..good.len() - 2], &good[good.len() - 1..]);
    let cases: Vec<Vec<(&str, String)>> = vec![
        vec![],
        vec![("authorization", "Bearer x".into())],
        vec![("authorization", forged)],
        vec![(
            "authorization",
            token(&json!({"sub": "u1", "exp": 1_000_000})),
        )],
        vec![(
            "authorization",
            token(&json!({"sub": "u1", "aud": "other"})),
        )],
        vec![(
            "authorization",
            token(&json!({"sub": "u1", "iss": "https://x.example"})),
        )],
        vec![
            ("authorization", good.clone()),
            ("authorization", good.clone()),
        ],
    ];
    for c in cases {
        let head: Vec<(&str, &str)> = c.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let v = ask(&p, "GET", "/api/users/u1", &head);
        assert_eq!((v.reason, v.status), (Reason::Unauthenticated, 401));
        let headers = &v.block.expect("a response").headers;
        assert!(
            headers
                .iter()
                .any(|h| h.name.as_ref() == b"www-authenticate")
        );
    }
    let v = ask(&p, "GET", "/api/users/u1", &[("authorization", &good)]);
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn a_method_needs_its_permission() {
    let write = json!([{"claim": "scope", "is": {"anyOf": ["orders:write"]}}]);
    let p = guarded(&json!({"rules": [rule("/orders/*", &["POST", "DELETE"], &write)]}));
    let read = token(&json!({"sub": "u1", "scope": "openid orders:read"}));
    let full = token(&json!({"sub": "u1", "scope": "openid orders:read orders:write"}));
    let go = |t: &str, m: &str, more: &[(&str, &str)]| {
        let mut head = vec![("authorization", t)];
        head.extend(more);
        ask(&p, m, "/orders/5", &head).action
    };
    assert_eq!(go(&read, "GET", &[]), Action::Allow);
    assert_eq!(go(&read, "DELETE", &[]), Action::Block);
    assert_eq!(go(&full, "DELETE", &[]), Action::Allow);
    let other = [("x-http-method-override", "delete")];
    assert_eq!(go(&read, "GET", &other), Action::Block);
}

#[test]
fn every_value_of_a_field_must_be_the_callers() {
    let own = json!([{"claim": "tenants", "is": {"field": {"name": "/order/tenant", "optional": false}}}]);
    let mut r = rule("/orders", &["POST"], &own);
    let strict = guarded(&json!({"rules": [r.clone()]}));
    r["require"][0]["is"]["field"]["optional"] = json!(true);
    let lax = guarded(&json!({"rules": [r]}));
    let auth = token(&json!({"sub": "u1", "tenants": ["t1", 2]}));
    let post = |p: &Arc<CompiledPolicy>, path: &str, kind: &str, body: Option<&str>| {
        let head = [("authorization", auth.as_str()), ("content-type", kind)];
        request(p, "POST", path, &head, body.map(str::as_bytes))
            .1
            .action
    };
    let json = "application/json";
    let form = "application/x-www-form-urlencoded";
    for p in [&strict, &lax] {
        for ok in [
            r#"{"order": {"tenant": "t1"}}"#,
            r#"{"order": [{"tenant": 2}, {"tenant": "t1"}]}"#,
        ] {
            assert_eq!(post(p, "/orders", json, Some(ok)), Action::Allow, "{ok}");
        }
        assert_eq!(
            post(p, "/orders", form, Some("order[tenant]=t1")),
            Action::Allow
        );
        for no in [
            r#"{"order": {"tenant": "t9"}}"#,
            r#"{"order": {"tenant": "T1"}}"#,
            r#"{"order": [{"tenant": "t1"}, {"Tenant": "t9"}]}"#,
        ] {
            assert_eq!(post(p, "/orders", json, Some(no)), Action::Block, "{no}");
        }
        assert_eq!(
            post(
                p,
                "/orders",
                "text/plain",
                Some(r#"{"order": {"tenant": "t9"}}"#)
            ),
            Action::Block
        );
        assert_eq!(
            post(
                p,
                "/orders?order[tenant]=t9",
                json,
                Some(r#"{"order": {"tenant": "t1"}}"#)
            ),
            Action::Block
        );
        assert_eq!(
            post(
                p,
                "/orders",
                form,
                Some("order[tenant]=t1&order[tenant]=t9")
            ),
            Action::Block
        );
        let many: Vec<String> = (0..40).map(|_| r#"{"tenant": "t1"}"#.to_owned()).collect();
        let many = format!(r#"{{"order": [{}]}}"#, many.join(","));
        assert_eq!(post(p, "/orders", json, Some(&many)), Action::Allow);
    }
    for (body, kind) in [
        (None, json),
        (Some(r#"{"x": 1}"#), json),
        (Some("x=1"), form),
    ] {
        assert_eq!(post(&strict, "/orders", kind, body), Action::Block);
        assert_eq!(post(&lax, "/orders", kind, body), Action::Allow);
    }
}

#[test]
fn a_header_and_a_log_rule() {
    let own =
        json!([{"claim": "tenant", "is": {"header": {"name": "X-Tenant", "optional": true}}}]);
    let mut r = rule("/*", &[], &own);
    r["block"] = json!(false);
    let p = guarded(&json!({"rules": [r]}));
    let auth = token(&json!({"tenant": "t1"}));
    let go = |more: &[(&str, &str)]| {
        let mut head = vec![("authorization", auth.as_str())];
        head.extend(more);
        ask(&p, "GET", "/x", &head).action
    };
    assert_eq!(go(&[]), Action::Allow);
    assert_eq!(go(&[("x-tenant", "t1")]), Action::Allow);
    assert_eq!(go(&[("x-tenant", "t2")]), Action::Log);
    assert_eq!(go(&[("x-tenant", "t1"), ("x-tenant", "t1")]), Action::Log);
}

#[test]
fn a_static_allow_does_not_open_objects() {
    let own = json!([{"claim": "sub", "is": {"field": {"name": "/owner", "optional": false}}}]);
    let p = policy(
        &registry(),
        vec![
            object(ids::CALLER, &caller()),
            object(
                ids::ACCESS_CONTROL,
                &json!({"rules": [rule("/orders", &[], &own)]}),
            ),
        ],
        |ir| {
            ir.static_rules = serde_json::from_value(json!([{"name": "office", "action": "allow", "comment": "office", "match": {"sourceCIDRs": ["0.0.0.0/0", "::/0"], "methods": [], "paths": [], "headers": []}}])).expect("rules");
        },
    );
    let auth = token(&json!({"sub": "u1"}));
    let head = [
        ("authorization", auth.as_str()),
        ("content-type", "application/json"),
    ];
    let go = |b: &str| {
        request(&p, "POST", "/orders", &head, Some(b.as_bytes()))
            .1
            .action
    };
    assert_eq!(go(r#"{"owner": "u2"}"#), Action::Block);
    assert_eq!(go(r#"{"owner": "u1"}"#), Action::Allow);
}

#[test]
fn one_caller_may_ask_for_so_many_objects() {
    let p = guarded(&json!({"rules": [], "enumeration": {
        "paths": ["/invoices/{id}"], "objects": 3, "periodMs": 60_000, "action": "block"}}));
    let (a, b) = (
        token(&json!({"sub": "enum-a"})),
        token(&json!({"sub": "enum-b"})),
    );
    let get = |t: &str, id: u32| {
        ask(
            &p,
            "GET",
            &format!("/invoices/{id}"),
            &[("authorization", t)],
        )
    };
    for id in [1, 2, 3, 1, 2] {
        assert_eq!(get(&a, id).action, Action::Allow);
    }
    let v = get(&a, 4);
    assert_eq!((v.reason, v.status), (Reason::AccessDenied, 429));
    assert_eq!(get(&a, 3).action, Action::Allow);
    assert_eq!(get(&b, 4).action, Action::Allow);
    for id in 10..13 {
        assert_eq!(get("", id).action, Action::Allow);
    }
    assert_eq!(get("Bearer forged", 14).status, 429);
}

#[test]
fn mistakes_in_a_rule_are_refused() {
    let own = |p: &str| json!([{"claim": "sub", "is": {"path": p}}]);
    let bad = |access: Value, with_caller: bool| {
        let mut all = vec![object(ids::ACCESS_CONTROL, &access)];
        if with_caller {
            all.push(object(ids::CALLER, &caller()));
        }
        try_policy(&registry(), all, |_| {}).is_err()
    };
    let r = |path: &str, param: &str| json!({"rules": [rule(path, &[], &own(param))]});
    assert!(!bad(r("/u/{id}", "id"), true));
    assert!(bad(r("/u/{id}", "id"), false));
    assert!(bad(r("/u/{id}", "user"), true));
    assert!(bad(r("u/{id}", "id"), true));
    assert!(bad(
        json!({"rules": [], "enumeration": {"paths": ["/a"], "objects": 1, "periodMs": 1, "action": "log"}}),
        true
    ));
}

const MODERN: &str = "2026-07-28";

fn modern(method: &str, params: &Value) -> Value {
    let mut params = params.clone();
    params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {}});
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

fn mcp(settings: &Value) -> Arc<CompiledPolicy> {
    let mut ir = json!({"paths": ["/mcp"], "maxBodyBytes": 100_000, "maxBatch": 5,
        "maxArgumentBytes": 1000});
    for (k, v) in settings.as_object().expect("settings") {
        ir[k] = v.clone();
    }
    policy(
        &registry(),
        vec![
            object(ids::CALLER, &caller()),
            object(ids::AI_TRAFFIC, &json!({"mcp": ir})),
        ],
        |_| {},
    )
}

fn post(
    p: &Arc<CompiledPolicy>,
    head: &[(&str, &str)],
    body: &Value,
) -> (Reason, Option<&'static str>, Verdict) {
    let head: Vec<_> = [("content-type", "application/json")]
        .into_iter()
        .chain(head.iter().copied())
        .collect();
    let (tx, v) = request(p, "POST", "/mcp", &head, Some(body.to_string().as_bytes()));
    (v.reason, tx.detail(), v)
}

#[test]
fn mcp_headers_say_what_the_body_says() {
    let p = mcp(&json!({}));
    let call = modern("tools/call", &json!({"name": "search", "arguments": {}}));
    let version = ("mcp-protocol-version", MODERN);
    let method = ("mcp-method", "tools/call");
    let name = ("mcp-name", "search");
    let ok = post(&p, &[version, method, name], &call);
    assert_eq!(ok.0, Reason::Allowed, "{:?}", ok.1);
    let encoded = ("mcp-name", "=?base64?c2VhcmNo?=");
    assert_eq!(
        post(&p, &[version, method, encoded], &call).0,
        Reason::Allowed
    );

    for bad in [
        vec![],
        vec![method, name],
        vec![version, name],
        vec![version, method],
        vec![version, method, name, name],
        vec![version, method, ("mcp-name", "Search")],
        vec![version, method, ("mcp-name", "=?base64?%%?=")],
        vec![version, ("mcp-method", "tools/list"), name],
        vec![("mcp-protocol-version", "2025-11-25"), method, name],
        vec![
            version,
            ("mcp-protocol-version", "2025-11-25"),
            method,
            name,
        ],
    ] {
        let (reason, code, v) = post(&p, &bad, &call);
        assert_eq!(
            (reason, code, v.status),
            (Reason::ProtocolViolation, Some("mcp.headers"), 400),
            "{bad:?}"
        );
    }
    let read = modern("resources/read", &json!({"uri": "file:///a"}));
    let head = [
        version,
        ("mcp-method", "resources/read"),
        ("mcp-name", "file:///a"),
    ];
    assert_eq!(post(&p, &head, &read).0, Reason::Allowed);
    let list = modern("tools/list", &json!({}));
    let head = [version, ("mcp-method", "tools/list")];
    assert_eq!(post(&p, &head, &list).0, Reason::Allowed);
    let bare = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    assert_eq!(post(&p, &head, &bare).1, Some("mcp.headers"));
    let note = json!({"jsonrpc": "2.0", "method": "notifications/cancelled"});
    assert_eq!(post(&p, &[version], &note).0, Reason::Allowed);
    assert_eq!(post(&p, &[version], &json!([note])).1, Some("mcp.batch"));
}

#[test]
fn older_mcp_versions_pass_unless_the_policy_wants_a_newer_one() {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "search", "arguments": {}}});
    let old = ("mcp-protocol-version", "2025-11-25");
    let p = mcp(&json!({}));
    for head in [vec![], vec![old]] {
        assert_eq!(post(&p, &head, &call).0, Reason::Allowed);
    }
    let wrong = [old, ("mcp-name", "other")];
    assert_eq!(post(&p, &wrong, &call).1, Some("mcp.headers"));
    let p = mcp(&json!({"minVersion": MODERN}));
    for head in [vec![], vec![old]] {
        let (_, code, v) = post(&p, &head, &call);
        assert_eq!((code, v.status), (Some("mcp.version"), 400));
    }
}

#[test]
fn a_tool_needs_the_rights_of_the_caller() {
    let p = mcp(&json!({"toolRules": [
        {"name": "refunds", "tools": ["refund*"],
         "require": [{"claim": "scope", "is": {"anyOf": ["orders:refund"]}}]}
    ]}));
    let call = |tool: &str, scope: Option<&str>| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {}}});
        let auth = scope.map(|s| token(&json!({"sub": "u1", "scope": s})));
        let head: Vec<_> = auth.iter().map(|a| ("authorization", a.as_str())).collect();
        let (_, code, v) = post(&p, &head, &body);
        (code, v.status)
    };
    assert_eq!(call("refund_order", Some("a orders:refund")).0, None);
    assert_eq!(call("search", None).0, None);
    assert_eq!(call("refund_order", Some("a")), (Some("mcp.toolRule"), 403));
    assert_eq!(
        call(" Refund_order", Some("a")),
        (Some("mcp.toolRule"), 403)
    );
    assert_eq!(call("refund_order", None), (Some("mcp.token"), 401));
}

#[test]
fn each_object_a_path_may_name_counts() {
    let p = guarded(&json!({"rules": [], "enumeration": {
        "paths": ["/invoices/{id}"], "objects": 3, "periodMs": 60_000, "action": "block"}}));
    let auth = token(&json!({"sub": "enum-readings"}));
    let get = |path: &str| ask(&p, "GET", path, &[("authorization", &auth)]).status;
    let all: Vec<u16> = (1..6)
        .map(|n| get(&format!("/invoices/9;%2F..%2F{n}")))
        .collect();
    assert_eq!(all.last(), Some(&429), "{all:?}");
}

#[test]
fn a_body_that_did_not_come_is_no_proof_although_an_allow_rule_matched() {
    let own = json!([{"claim": "sub", "is": {"field": {"name": "/owner", "optional": true}}}]);
    let p = policy(
        &registry(),
        vec![
            object(ids::CALLER, &caller()),
            object(
                ids::ACCESS_CONTROL,
                &json!({"rules": [rule("/orders", &[], &own)]}),
            ),
        ],
        |ir| {
            ir.static_rules = serde_json::from_value(json!([{"name": "office", "action": "allow", "comment": "office", "match": {"sourceCIDRs": ["0.0.0.0/0", "::/0"], "methods": [], "paths": [], "headers": []}}])).expect("rules");
        },
    );
    let auth = token(&json!({"sub": "u1"}));
    let head = |length| [("authorization", auth.as_str()), ("content-length", length)];
    let v = ask(&p, "POST", "/orders", &head("20"));
    assert_eq!(v.action, Action::Block);
    let v = ask(&p, "POST", "/orders", &head("0"));
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn tools_need_a_body_that_was_read() {
    let mut ir = json!({"paths": ["/mcp"], "maxBodyBytes": 100_000, "maxBatch": 5,
        "maxArgumentBytes": 2000, "tools": ["search"]});
    ir["methods"] = json!(["tools/call"]);
    let p = policy(
        &registry(),
        vec![object(ids::AI_TRAFFIC, &json!({"mcp": ir}))],
        |ir| {
            ir.body.max_body_bytes = 1024;
            ir.body.oversize_action = fastwaf_ir::OversizeAction::AllowUninspected;
            ir.body.decompression.mode = fastwaf_ir::DecompressionMode::PassThrough;
        },
    );
    let call = |pad: usize| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "drop", "arguments": {"a": "x".repeat(pad)}}})
        .to_string()
    };
    let json = ("content-type", "application/json");
    let long = call(1500);
    let length = long.len().to_string();
    for (path, head, body, action) in [
        ("/mcp", vec![json], &long, Action::Block),
        (
            "/mcp",
            vec![json, ("content-length", &length)],
            &long,
            Action::Block,
        ),
        (
            "/mcp",
            vec![json, ("content-encoding", "gzip")],
            &call(1),
            Action::Block,
        ),
        (
            "/mcp",
            vec![json, ("content-encoding", "x")],
            &call(1),
            Action::Block,
        ),
        ("/api", vec![json], &long, Action::Log),
        (
            "/api",
            vec![json, ("content-encoding", "gzip")],
            &call(1),
            Action::Log,
        ),
    ] {
        let v = request(&p, "POST", path, &head, Some(body.as_bytes())).1;
        assert_eq!(v.action, action, "{path} {head:?} {v:?}");
    }
}
