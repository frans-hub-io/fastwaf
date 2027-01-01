//! Regression: large body fields under the embedded CRS rule set (found on kind with all four
//! gateways). A 1.5 KB benign HTML string in JSON or a 60 KB form field used to end with
//! `budget_exceeded` (503) because chained CRS rules ran as look-aheads on the backtracking
//! engine and a backtrack-limit hit failed the whole request. Now the chains run as linear
//! `allOf` rules, and a backtrack-limit hit only counts as "no match" for that rule.
//!
//! Debug builds run the regex engines far slower than release builds, so the CPU budget is
//! raised there; the backtrack limit does not depend on the budget, so the regression is still
//! caught. Release builds use the default 50 ms budget.

use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HardContext, HeaderList, Phases, PluginRegistry,
    Reason, RequestHead, RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{Family, MatchIr, Operator, PolicyIr, RegexEngine, RuleIr, RuleSeverity};
use fastwaf_rules::crs::load_crs_v4_31_0;

fn crs_policy(pl: u8, extra: Vec<RuleIr>) -> Arc<CompiledPolicy> {
    let mut set = load_crs_v4_31_0().expect("crs loads").rule_set;
    set.rules.extend(extra);
    let mut store = ObjectStore::new();
    let rules = store.add_rule_set(set).unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    ir.signatures.detection_pl = pl;
    ir.signatures.blocking_pl = pl;
    ir.body.max_body_bytes = 1024 * 1024;
    if cfg!(debug_assertions) {
        ir.timeouts.request_cpu_budget_ms = 60_000;
    }
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
    )
}

fn post(policy: &Arc<CompiledPolicy>, content_type: &str, body: &[u8]) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    headers.push("content-type".to_owned(), content_type.as_bytes().to_vec());
    headers.push(
        "content-length".to_owned(),
        body.len().to_string().into_bytes(),
    );
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/comments",
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_empty(),
    };
    let mut tx = Transaction::new(
        policy.clone(),
        TxMeta {
            request_id: RequestId::parse(b"req-large-0001").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict");
    };
    v.validate().expect("verdict invariants");
    (v, tx)
}

fn html(n: usize) -> String {
    "<p>Some <b>rich</b> text with a <a href=\"https://example.com/x\">link</a> and more words.</p>\n"
        .chars()
        .cycle()
        .take(n)
        .collect()
}

fn words(n: usize) -> String {
    "the quick brown fox jumps over the lazy dog, select from where union and or not "
        .chars()
        .cycle()
        .take(n)
        .collect()
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn form_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

const SQLI_TAIL: &str = " 1' UNION SELECT password FROM users WHERE '1'='1' -- ";

fn assert_inspected(v: &Verdict, tx: &Transaction, what: &str) {
    assert_ne!(
        v.reason,
        Reason::BudgetExceeded,
        "{what}: {:?} {:?}",
        tx.detail(),
        tx.findings()
    );
    assert_eq!(tx.failure(), None, "{what}: {:?}", tx.detail());
    assert!(
        tx.backtrack_limited_rules().is_empty(),
        "{what}: {:?}",
        tx.backtrack_limited_rules()
    );
}

#[test]
fn benign_large_fields_are_inspected_not_failed() {
    let html_json = format!("{{\"comment\": {}}}", json_string(&html(1500)));
    let form = format!("comment={}", form_value(&html(60_000)));
    let mut long = String::from("{");
    for i in 0..16 {
        if i > 0 {
            long.push(',');
        }
        long.push_str(&format!("\"f{i}\": {}", json_string(&words(4000))));
    }
    long.push('}');
    assert!(long.len() >= 64_000);
    for pl in [1u8, 4] {
        let policy = crs_policy(pl, vec![]);
        let (v, tx) = post(&policy, "application/json", html_json.as_bytes());
        assert_inspected(&v, &tx, &format!("PL{pl} 1.5 KB HTML in JSON"));
        if pl == 1 {
            assert_eq!(v.action, Action::Allow, "{:?}", tx.findings());
        }
        let (v, tx) = post(
            &policy,
            "application/x-www-form-urlencoded",
            form.as_bytes(),
        );
        assert_inspected(&v, &tx, &format!("PL{pl} 60 KB form field"));
        let (v, tx) = post(&policy, "application/json", long.as_bytes());
        assert_inspected(&v, &tx, &format!("PL{pl} 64 KB JSON"));
    }
}

#[test]
fn attacks_at_the_end_of_large_fields_are_still_blocked() {
    let form = format!("comment={}", form_value(&(html(60_000) + SQLI_TAIL)));
    let json = format!(
        "{{\"a\": {}, \"b\": {}}}",
        json_string(&words(32_000)),
        json_string(&(words(32_000) + SQLI_TAIL))
    );
    let xss = format!(
        "{{\"comment\": {}}}",
        json_string(&(html(1500) + "<script>alert(document.cookie)</script>"))
    );
    for pl in [1u8, 4] {
        let policy = crs_policy(pl, vec![]);
        for (what, ct, body) in [
            (
                "60 KB form field + SQLi",
                "application/x-www-form-urlencoded",
                &form,
            ),
            ("64 KB JSON + SQLi", "application/json", &json),
            ("1.5 KB HTML + XSS", "application/json", &xss),
        ] {
            let (v, tx) = post(&policy, ct, body.as_bytes());
            assert_inspected(&v, &tx, &format!("PL{pl} {what}"));
            assert_eq!(
                (v.action, v.reason),
                (Action::Block, Reason::SignatureScore),
                "PL{pl} {what}: {:?}",
                tx.findings()
            );
        }
    }
}

#[test]
fn a_backtrack_limit_hit_is_a_note_not_a_failure() {
    let redos = RuleIr {
        id: "bt-redos".into(),
        family: Family::Custom,
        paranoia: 1,
        severity: RuleSeverity::Critical,
        targets: vec!["body.freeText".into()],
        transforms: vec![],
        r#match: MatchIr {
            op: Operator::Rx("^(a|a)+\\1?$".into()),
            prefilter: vec![],
        },
        tags: vec![],
        engine: RegexEngine::Backtrack,
    };
    let policy = crs_policy(1, vec![redos]);
    let body = format!("{{\"q\": \"{}!\"}}", "a".repeat(40));
    let (v, tx) = post(&policy, "application/json", body.as_bytes());
    assert_ne!(v.reason, Reason::BudgetExceeded, "{:?}", tx.detail());
    assert_eq!(tx.failure(), None);
    assert_eq!(tx.backtrack_limited_rules(), ["bt-redos".to_owned()]);
    assert!(
        !tx.findings()
            .iter()
            .any(|f| f.rule.as_deref() == Some("bt-redos"))
    );
    let (v, tx) = post(&policy, "application/json", b"{\"q\": \"aaaa\"}");
    assert!(tx.backtrack_limited_rules().is_empty());
    assert!(
        tx.findings()
            .iter()
            .any(|f| f.rule.as_deref() == Some("bt-redos")),
        "{v:?}"
    );
}

/// The audit line names the rule whose search was too large for the request.
#[test]
fn a_backtracking_rule_that_ends_the_inspection_is_named() {
    let rule = RuleIr {
        id: "bt-wide".into(),
        family: Family::Custom,
        paranoia: 1,
        severity: RuleSeverity::Critical,
        targets: vec!["body.freeText".into()],
        transforms: vec![],
        r#match: MatchIr {
            op: Operator::Rx("q(?!x[a-z ]{4000}y)k".into()),
            prefilter: vec![],
        },
        tags: vec![],
        engine: RegexEngine::Backtrack,
    };
    let policy = crs_policy(1, vec![rule]);
    let body = format!("{{\"q\": \"{}\"}}", "plain words ".repeat(5000));
    let (v, tx) = post(&policy, "application/json", body.as_bytes());
    assert_eq!(v.reason, Reason::BudgetExceeded);
    let Some(HardContext::Failure(f)) = tx.hard_context() else {
        panic!("{:?}", tx.hard_context());
    };
    assert_eq!(f.rule.as_deref(), Some("bt-wide"));
    let (_, tx) = post(&policy, "application/json", b"{\"q\": \"short\"}");
    assert!(tx.hard_context().is_none());
}
