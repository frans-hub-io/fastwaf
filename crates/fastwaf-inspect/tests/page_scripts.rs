//! The scripts of pages through the response phase of the engine.

use std::sync::Arc;

use fastwaf_core::{PluginRegistry, Reason};
use fastwaf_engine::{CompiledPolicy, Transaction};
use fastwaf_ir::plugins::ids;
use fastwaf_ir::{ResponseBodyMode, ResponseIr};
use fastwaf_testkit::{Answer, object, policy, request, respond, try_policy};
use serde_json::{Value, json};

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::response::register(&mut r);
    r
}

/// The hash is that of `start()`.
fn waf(more: &Value) -> Arc<CompiledPolicy> {
    let mut ir = json!({
        "pages": ["/checkout/*"], "requireIntegrity": false, "block": false,
        "scripts": [
            {"name": "card", "url": "https://js.example.com/v3/*"},
            {"name": "exact", "url": "https://cdn.example.com/a.js?v=1"},
            {"name": "own", "url": "/assets/*"},
            {"name": "start", "sha256": ["DIm7WJS6ZKDYe5qFLPy+h4JFI9Bol5QmYC57mt3Fb00="]}
        ]
    });
    for (k, v) in more.as_object().expect("fields") {
        ir[k] = v.clone();
    }
    policy(&registry(), vec![object(ids::PAGE_SCRIPTS, &ir)], |p| {
        p.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
    })
}

fn page(p: &Arc<CompiledPolicy>, path: &str, media: &str, body: &str) -> (Transaction, Answer) {
    let (mut tx, v) = request(p, "GET", path, &[], None);
    assert_eq!(v.reason, Reason::Allowed);
    let (a, b) = body.as_bytes().split_at(body.len() / 2);
    let answer = respond(&mut tx, 200, &[("content-type", media)], &[a, b]);
    (tx, answer)
}

fn found(tx: &Transaction) -> Vec<(String, String)> {
    let text = |s: &Option<String>| s.clone().unwrap_or_default();
    tx.findings()
        .iter()
        .map(|f| (text(&f.rule), text(&f.field)))
        .collect()
}

fn unlisted(body: &str) -> Vec<String> {
    let (tx, a) = page(
        &waf(&json!({})),
        "/checkout/pay",
        "text/html; charset=utf-8",
        body,
    );
    assert_eq!(a.text(), body, "the page is not changed");
    found(&tx)
        .into_iter()
        .map(|(rule, source)| {
            assert_eq!(rule, "page-scripts.unlisted");
            source
        })
        .collect()
}

#[test]
fn scripts_on_the_list_pass() {
    let body = "<base href='/assets/'><script src=https://js.example.com/v3/card.js?key=1></script>\
        <script src='//cdn.example.com/a.js?v=1#x'></script><script src=/assets/app.js></script>\
        <script src=menu.js></script><script>start()</script>";
    // A relative address must be listed with the base and without it.
    assert_eq!(unlisted(body), ["https://www.example.com/checkout/menu.js"]);
    assert_eq!(
        unlisted(&body.replace("menu.js", "/assets/menu.js")),
        [""; 0]
    );
}

#[test]
fn other_scripts_are_named_without_their_query() {
    for (tag, source) in [
        (
            "src=https://evil.example/x.js?card=1",
            "https://evil.example/x.js",
        ),
        (
            "src=//js.example.com.evil.example/v3/",
            "https://js.example.com.evil.example/v3/",
        ),
        (
            "src=https://js.example.com/v3/../v2/a.js",
            "https://js.example.com/v2/a.js",
        ),
        (
            "src=https://js.example.com@evil.example/v3/",
            "https://evil.example/v3/",
        ),
        (
            "src='https:\\\\evil.example\\v3\\'",
            "https://evil.example/v3/",
        ),
        ("src='ht\ntps://evil.example/'", "https://evil.example/"),
        (
            "src=http://js.example.com/v3/a.js",
            "http://js.example.com/v3/a.js",
        ),
        (
            "src=https://cdn.example.com/a.js?v=2",
            "https://cdn.example.com/a.js",
        ),
        ("src=data:text/javascript,alert(1)", "data:"),
        ("src=https&colon;//evil.example/", "unreadable"),
        ("src=https&#58//evil.example/", "unreadable"),
    ] {
        assert_eq!(
            unlisted(&format!("<p><script {tag}></script>")),
            [source],
            "{tag}"
        );
    }
    let l = unlisted("<script>start() </script>");
    assert!(l.len() == 1 && l[0].starts_with("sha256-"), "{l:?}");
    let same = "<script src=//evil.example/x.js></script>".repeat(3);
    assert_eq!(unlisted(&same).len(), 1);
}

#[test]
fn only_the_pages_of_the_policy_are_read() {
    let body = "<script src=//evil.example/x.js></script>";
    let p = waf(&json!({}));
    for (path, media, n) in [
        ("/checkout/pay", "text/html", 1),
        ("/CHECKOUT", "application/xhtml+xml", 1),
        ("/checkout", "", 1),
        ("/checkout", "application/json", 0),
        ("/news", "text/html", 0),
    ] {
        let (tx, _) = page(&p, path, media, body);
        assert_eq!(found(&tx).len(), n, "{path} {media}");
    }
    let (tx, _) = page(&p, "/checkout", "text/html; charset=UTF-16LE", "<p>");
    assert_eq!(found(&tx)[0].1, "unreadable");
}

#[test]
fn content_types_for_other_checks_do_not_turn_it_off() {
    let ir = json!({"pages": ["/"], "requireIntegrity": false, "block": false, "scripts": []});
    let p = policy(&registry(), vec![object(ids::PAGE_SCRIPTS, &ir)], |p| {
        let mut r = ResponseIr::new(ResponseBodyMode::Buffered);
        r.content_types = vec!["application/json".into()];
        p.response = Some(r);
    });
    let (tx, _) = page(&p, "/", "text/html", "<script src=/x.js></script>");
    assert_eq!(found(&tx).len(), 1);
}

#[test]
fn a_page_can_be_refused_before_the_script_is_complete() {
    let p = waf(&json!({"block": true}));
    let (_, a) = page(
        &p,
        "/checkout",
        "text/html",
        "<p>1</p><script src=//evil.example/x.js></script>",
    );
    let v = a.refused.expect("refused");
    assert_eq!(v.reason, Reason::ResponseViolation);
    let (_, a) = page(&p, "/checkout", "text/html", "<script>start()</script>");
    assert!(a.refused.is_none());
}

#[test]
fn scripts_of_other_hosts_can_need_a_hash() {
    let p = waf(&json!({"requireIntegrity": true}));
    let body = "<script src=/assets/a.js></script><script src=https://js.example.com/v3/a.js></script>\
        <script src=https://js.example.com/v3/b.js integrity=sha384-x crossorigin></script>";
    let (tx, _) = page(&p, "/checkout", "text/html", body);
    let want = ("page-scripts.integrity", "https://js.example.com/v3/a.js");
    assert_eq!(found(&tx), [(want.0.to_owned(), want.1.to_owned())]);
}

#[test]
fn seen_scripts_are_listed_once_per_page_of_the_policy() {
    let p = waf(&json!({"pages": ["/listed/*"]}));
    let body = "<script src=/assets/listed.js></script><script src=/assets/listed.js></script>";
    for path in ["/listed/1", "/listed/2"] {
        page(&p, path, "text/html", body);
    }
    let all = fastwaf_core::scripts::listing().scripts;
    let mine: Vec<_> = all.iter().filter(|s| s.page == "/listed/*").collect();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].pages, mine[0].name.as_deref()), (2, Some("own")));
}

#[test]
fn entries_that_say_nothing_clear_are_refused() {
    for s in [
        json!({"name": "a"}),
        json!({"name": "a", "url": "http://a.example/"}),
        json!({"name": "a", "url": "//a.example/"}),
        json!({"name": "a", "url": "https://user@a.example/"}),
        json!({"name": "a", "sha256": ["short"]}),
        json!({"name": "a", "url": "/a.js", "sha256": ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]}),
    ] {
        let ir = json!({"pages": ["/"], "requireIntegrity": false, "block": false, "scripts": [s]});
        assert!(try_policy(&registry(), vec![object(ids::PAGE_SCRIPTS, &ir)], |_| {}).is_err());
    }
}

#[test]
fn each_base_of_the_page_counts() {
    let app = "<script src=/assets/app.js></script>";
    let evil = "https://evil.example/assets/app.js";
    assert_eq!(
        unlisted(&format!(
            "<!--<base href='/'>--><base href='https://evil.example/'>{app}"
        )),
        [evil]
    );
    assert_eq!(
        unlisted("<base href='https://evil.example/'><script src='https:/assets/app.js'></script>"),
        [evil]
    );
    assert_eq!(
        unlisted(&format!("<base href='&#47;&#47;evil.example/'>{app}")),
        ["unreadable"]
    );
    let many: String = (0..9).map(|n| format!("<base href='/{n}/'>")).collect();
    assert_eq!(unlisted(&format!("{many}{app}")), ["unreadable"]);
}

#[test]
fn a_page_is_read_as_a_browser_reads_it() {
    let p = waf(&json!({}));
    let reported = |head: &[(&str, &str)], body: &[u8]| {
        let (mut tx, _) = request(&p, "GET", "/checkout/pay", &[], None);
        let (a, b) = body.split_at(1);
        respond(&mut tx, 200, head, &[a, b]);
        found(&tx)
            .into_iter()
            .map(|(_, source)| source)
            .collect::<Vec<_>>()
    };
    let evil = b"<script src=//evil.example/x.js></script>";
    let source = ["https://evil.example/x.js"];
    let html = "text/html";
    let xhtml = "application/xhtml+xml";
    for (kind, body) in [
        ("text/html; charset=unicode", &b"<p>"[..]),
        ("text/html; charset=UTF-16", b"<p>"),
        (html, b"\xff\xfe<\0p\0>\0"),
        (
            html,
            b"<meta charset=iso-2022-jp><scr\x1b(Bipt src=//evil.example/x.js>",
        ),
        (xhtml, b"<html><h:script src='//evil.example/x.js'/></html>"),
        (
            xhtml,
            b"<!DOCTYPE html [<!ENTITY e '&#60;script/>'>]><p>&e;</p>",
        ),
        (xhtml, b"<\0h\0t\0m\0l\0>\0"),
    ] {
        assert_eq!(
            reported(&[("content-type", kind)], body),
            ["unreadable"],
            "{kind}"
        );
    }
    for ok in [
        "text/html; charset=windows-1251",
        "text/html; charset=\"utf-8\"",
    ] {
        assert!(
            reported(&[("content-type", ok)], b"<p>\x1b</p>").is_empty(),
            "{ok}"
        );
    }
    let two = [("content-type", "text/plain"), ("content-type", html)];
    assert_eq!(reported(&two, evil), source);
    assert_eq!(reported(&[("content-type", "*/*")], evil), source);
}
