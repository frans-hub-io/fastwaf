//! Signed webhooks through the engine.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::{
    BodyChunk, Phases, PluginRegistry, Reason, ResponseHead, SecretValues, Step, Verdict,
};
use fastwaf_engine::{CompiledPolicy, Transaction};
use fastwaf_ir::plugins::ids;
use fastwaf_testkit::{begin, headers, object, policy, request, try_policy};
use serde_json::{Value, json};

const BODY: &[u8] = br#"{"type":"paid"}"#;

struct Mounted;

impl SecretValues for Mounted {
    fn get(&self, secret: &str, key: &str) -> Option<Arc<[u8]>> {
        assert_eq!(secret, "shop");
        match key {
            "new" => Some(b"new-secret\n"[..].into()),
            "old" => Some(b"old-secret"[..].into()),
            "github" => Some(b"It's a Secret to Everybody"[..].into()),
            "standard" => Some(b"whsec_c2VjcmV0"[..].into()),
            _ => None,
        }
    }
}

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::register(&mut r);
    r.secrets = Some(Arc::new(Mounted));
    r
}

fn endpoint(name: &str, signature: &Value, more: &Value) -> Value {
    let mut e = json!({"name": name, "paths": ["/hook"], "signature": signature, "secret": "shop",
        "keys": ["new", "old"], "toleranceMs": 300_000, "block": true});
    for (k, v) in more.as_object().expect("fields") {
        e[k] = v.clone();
    }
    json!({"endpoints": [e]})
}

fn waf(name: &str, signature: &Value, more: &Value) -> Arc<CompiledPolicy> {
    let ir = endpoint(name, signature, more);
    policy(&registry(), vec![object(ids::WEBHOOKS, &ir)], |_| {})
}

fn plain() -> Value {
    json!({"type": "header", "header": "x-signature", "prefix": "sha256=", "encoding": "hex",
        "hash": "sha256", "before": ""})
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, &parts.concat()).as_ref().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs()
}

fn send(p: &Arc<CompiledPolicy>, head: &[(&str, &str)], body: &[u8]) -> (Transaction, Verdict) {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(head);
    request(p, "POST", "/hook", &all, Some(body))
}

fn answer(tx: &mut Transaction, status: u16) {
    let h = headers(&[]);
    tx.on_response_headers(&ResponseHead {
        status,
        headers: &h,
    });
}

#[test]
fn only_what_the_sender_signed_passes() {
    let p = waf("plain", &plain(), &json!({}));
    let good = format!("sha256={}", hex(&mac(b"old-secret", &[BODY])));
    assert_eq!(
        send(&p, &[("x-signature", &good)], BODY).1.reason,
        Reason::Allowed
    );
    let wrong = format!("sha256={}", hex(&mac(b"guess", &[BODY])));
    for (head, body) in [
        (vec![], BODY),
        (vec![("x-signature", good.as_str())], &b"{}"[..]),
        (vec![("x-signature", wrong.as_str())], BODY),
        (vec![("x-signature", &good[7..])], BODY),
        (vec![("x-signature", "sha256=")], BODY),
        (
            vec![
                ("x-signature", good.as_str()),
                ("x-signature", good.as_str()),
            ],
            BODY,
        ),
    ] {
        let v = send(&p, &head, body).1;
        assert_eq!(
            (v.reason, v.status),
            (Reason::Unauthenticated, 401),
            "{head:?}"
        );
    }
    // Other readings of the path and other methods are no way around it.
    for (method, path) in [("PUT", "/hook"), ("POST", "/HOOK/"), ("GET", "/hook")] {
        let v = request(&p, method, path, &[], None).1;
        assert_eq!(v.reason, Reason::Unauthenticated, "{method} {path}");
    }
    let v = request(&p, "POST", "/other", &[], Some(BODY)).1;
    assert_eq!(v.reason, Reason::Allowed);
}

#[test]
fn without_secrets_only_an_offline_tool_lets_requests_pass() {
    let ir = endpoint("bare", &plain(), &json!({}));
    let good = format!("sha256={}", hex(&mac(b"new-secret", &[BODY])));
    for (offline, reason) in [(false, Reason::Unauthenticated), (true, Reason::Allowed)] {
        let mut r = registry();
        r.secrets = offline.then(|| Arc::new(fastwaf_core::OfflineSecrets) as _);
        let p = policy(&r, vec![object(ids::WEBHOOKS, &ir)], |_| {});
        assert_eq!(send(&p, &[("x-signature", &good)], BODY).1.reason, reason);
        assert_eq!(send(&p, &[], BODY).1.reason, reason);
    }
}

#[test]
fn a_delivery_passes_once_unless_the_backend_failed() {
    let p = waf("once", &plain(), &json!({}));
    let good = format!("sha256={}", hex(&mac(b"new-secret", &[BODY])));
    let head = [("x-signature", good.as_str())];
    let (mut tx, v) = send(&p, &head, BODY);
    assert_eq!(v.reason, Reason::Allowed);
    let v = send(&p, &head, BODY).1;
    assert_eq!(
        (v.reason, v.status),
        (Reason::AccessDenied, 403),
        "on its way"
    );
    answer(&mut tx, 503);
    drop(tx);
    let (mut tx, v) = send(&p, &head, BODY);
    assert_eq!(v.reason, Reason::Allowed, "the sender tries again");
    answer(&mut tx, 204);
    drop(tx);
    assert_eq!(send(&p, &head, BODY).1.reason, Reason::AccessDenied);
    let other = waf("other", &plain(), &json!({}));
    assert_eq!(send(&other, &head, BODY).1.reason, Reason::Allowed);
}

#[test]
fn stripe_signs_the_time() {
    let p = waf("stripe", &json!({"type": "stripe"}), &json!({}));
    let sign = |t: u64| {
        let v1 = hex(&mac(b"new-secret", &[format!("{t}.").as_bytes(), BODY]));
        format!("t={t},v0=00,v1={},v1={v1}", "00".repeat(32))
    };
    let ask = |value: &str| send(&p, &[("stripe-signature", value)], BODY).1.reason;
    let good = sign(now());
    assert_eq!(ask(&good), Reason::Allowed);
    assert_eq!(ask(&sign(now() - 400)), Reason::Unauthenticated);
    assert_eq!(ask(&sign(now() + 400)), Reason::Unauthenticated);
    let moved =
        sign(now() - 400).replacen(&format!("t={}", now() - 400), &format!("t={}", now()), 1);
    assert_eq!(ask(&moved), Reason::Unauthenticated);
    assert_eq!(ask(&format!("t=1,{good}")), Reason::Unauthenticated);
}

#[test]
fn standard_webhooks_and_slack() {
    let more = json!({"keys": ["standard"]});
    let p = waf("standard", &json!({"type": "standard"}), &more);
    let t = now().to_string();
    let tag = mac(b"secret", &[b"msg_1.", t.as_bytes(), b".", BODY]);
    let list = format!("v1a,xx v1,{}", STANDARD.encode(tag));
    for prefix in ["webhook", "svix"] {
        let names = ["id", "timestamp", "signature"].map(|n| format!("{prefix}-{n}"));
        let head = [
            (names[0].as_str(), "msg_1"),
            (names[1].as_str(), t.as_str()),
            (names[2].as_str(), list.as_str()),
        ];
        assert_eq!(send(&p, &head, BODY).1.reason, Reason::Allowed);
        let mut other = head;
        other[0].1 = "msg_2";
        assert_eq!(send(&p, &other, BODY).1.reason, Reason::Unauthenticated);
    }

    let slack = json!({"type": "header", "header": "x-slack-signature", "prefix": "v0=",
        "encoding": "hex", "hash": "sha256", "timestampHeader": "x-slack-request-timestamp",
        "before": "v0:{timestamp}:"});
    let p = waf("slack", &slack, &json!({}));
    let tag = mac(b"new-secret", &[b"v0:", t.as_bytes(), b":", BODY]);
    let v0 = format!("v0={}", hex(&tag));
    let head = [
        ("x-slack-signature", v0.as_str()),
        ("x-slack-request-timestamp", t.as_str()),
    ];
    assert_eq!(send(&p, &head, BODY).1.reason, Reason::Allowed);
    assert_eq!(send(&p, &head[..1], BODY).1.reason, Reason::Unauthenticated);
}

#[test]
fn bodies_that_were_not_seen_whole_and_missing_secrets_are_refused() {
    let p = waf("none", &plain(), &json!({"keys": ["missing"]}));
    let good = format!("sha256={}", hex(&mac(b"", &[BODY])));
    let v = send(&p, &[("x-signature", &good)], BODY).1;
    assert_eq!(v.reason, Reason::Unauthenticated);

    let ir = endpoint("large", &plain(), &json!({}));
    let p = policy(&registry(), vec![object(ids::WEBHOOKS, &ir)], |p| {
        p.body.max_body_bytes = 1024;
        p.body.oversize_action = fastwaf_ir::OversizeAction::AllowUninspected;
    });
    let body = vec![b'a'; 4096];
    let good = format!("sha256={}", hex(&mac(b"new-secret", &[&body])));
    let head = [
        ("content-type", "text/plain"),
        ("x-signature", good.as_str()),
    ];
    let v = request(&p, "POST", "/hook", &head, Some(&body)).1;
    assert_eq!(v.reason, Reason::Unauthenticated);
}

#[test]
fn chunks_and_content_codings_are_signed_as_sent() {
    use std::io::Write as _;
    let p = waf("coded", &plain(), &json!({}));
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(BODY).expect("gzip");
    let wire = z.finish().expect("gzip");
    let good = format!("sha256={}", hex(&mac(b"new-secret", &[&wire])));
    let head = [
        ("content-type", "application/json"),
        ("content-encoding", "gzip"),
        ("x-signature", good.as_str()),
    ];
    let (mut tx, mut step) = begin(&p, "POST", "/hook", &head, false);
    for (i, c) in wire.iter().enumerate() {
        assert!(matches!(step, Step::NeedBody));
        let end = i + 1 == wire.len();
        step = tx.on_request_body(BodyChunk {
            data: std::slice::from_ref(c),
            end_of_stream: end,
            last_delivery: end,
        });
    }
    let Step::Done(v) = step else {
        panic!("no decision")
    };
    assert_eq!(v.reason, Reason::Allowed);
}

#[test]
fn log_records_and_offline_tools_have_no_secrets() {
    let p = waf("log", &plain(), &json!({"block": false}));
    let (tx, v) = send(&p, &[], BODY);
    assert!(v.action != fastwaf_core::Action::Block, "{v:?}");
    let rule = tx.findings().iter().next().and_then(|f| f.rule.as_ref());
    let rule = rule.map(ToString::to_string);
    assert_eq!(rule.as_deref(), Some("webhooks.log"));
    let mut r = registry();
    r.secrets = Some(Arc::new(fastwaf_core::OfflineSecrets));
    let ir = endpoint("offline", &plain(), &json!({}));
    let p = policy(&r, vec![object(ids::WEBHOOKS, &ir)], |_| {});
    assert_eq!(send(&p, &[], BODY).1.reason, Reason::Allowed);
}

/// The example of GitHub's documentation.
#[test]
fn the_published_example_of_github_verifies() {
    let mut s = plain();
    s["header"] = json!("x-hub-signature-256");
    let p = waf("github", &s, &json!({"keys": ["github"]}));
    let good = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
    let head = [
        ("content-type", "text/plain"),
        ("x-hub-signature-256", good),
    ];
    let v = request(&p, "POST", "/hook", &head, Some(b"Hello, World!")).1;
    assert_eq!(v.reason, Reason::Allowed);
}

#[test]
fn a_time_must_be_signed() {
    let mut s = plain();
    s["timestampHeader"] = json!("x-time");
    let ir = endpoint("bad", &s, &json!({}));
    let e = try_policy(&registry(), vec![object(ids::WEBHOOKS, &ir)], |_| {}).unwrap_err();
    assert!(e[0].contains("not signed"), "{e:?}");
}

#[test]
fn signatures_with_two_secrets_are_one_delivery() {
    let p = waf("rotated", &json!({"type": "stripe"}), &json!({}));
    let t = now();
    let sign = |key: &[u8]| hex(&mac(key, &[format!("{t}.").as_bytes(), BODY]));
    let (new, old) = (sign(b"new-secret"), sign(b"old-secret"));
    let ask = |value: String| {
        let (mut tx, v) = send(&p, &[("stripe-signature", &value)], BODY);
        answer(&mut tx, 200);
        v.reason
    };
    assert_eq!(ask(format!("t={t},v1={new},v1={old}")), Reason::Allowed);
    for again in [format!("t={t},v1={old}"), format!("t={t},v1={new}")] {
        assert_eq!(ask(again), Reason::AccessDenied);
    }
}

#[test]
fn a_path_parameter_does_not_hide_an_endpoint() {
    let p = waf("parameter", &plain(), &json!({}));
    for path in ["/hook;%2Fx", "/hook;x", "/hook;%5Cx", "/x/..;/hook"] {
        let v = request(&p, "POST", path, &[], Some(BODY)).1;
        assert_eq!(v.reason, Reason::Unauthenticated, "{path}");
    }
}
