//! The response processors through the engine's response phases.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::{PluginRegistry, Reason};
use fastwaf_engine::{CompiledPolicy, Transaction};
use fastwaf_ir::plugins::{
    CheckAction, DlpActionIr, DlpDetectIr, DlpIr, DlpRuleIr, LeakActionIr, LeaksIr,
    ResponseValidationIr, ids,
};
use fastwaf_ir::{ApiModel, ExtensionIr, ResponseBodyMode, ResponseIr};
use fastwaf_openapi::{ImportOptions, import, import_responses};
use fastwaf_testkit::{Answer, object, policy, request, respond, rules};

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::response::register(&mut r);
    r
}

fn dlp(mode: ResponseBodyMode, ir: &DlpIr) -> Arc<CompiledPolicy> {
    policy(&registry(), vec![object(ids::RESPONSE_DLP, ir)], |p| {
        p.response = Some(ResponseIr::new(mode));
    })
}

/// [`dlp`] for a large body, which takes a test build long.
fn patient(mode: ResponseBodyMode, ir: &DlpIr) -> Arc<CompiledPolicy> {
    policy(&registry(), vec![object(ids::RESPONSE_DLP, ir)], |p| {
        p.response = Some(ResponseIr::new(mode));
        p.timeouts.request_cpu_budget_ms = 20_000;
    })
}

fn rule(name: &str, detect: DlpDetectIr, action: DlpActionIr) -> DlpRuleIr {
    DlpRuleIr {
        name: name.into(),
        detect,
        action,
    }
}

fn mask_cards() -> DlpIr {
    DlpIr {
        rules: vec![rule(
            "cards",
            DlpDetectIr::CardNumber,
            DlpActionIr::Mask { keep_last: 4 },
        )],
        leaks: None,
    }
}

fn get(
    policy: &Arc<CompiledPolicy>,
    status: u16,
    media: &str,
    parts: &[&[u8]],
) -> (Transaction, Answer) {
    let (mut tx, _) = request(policy, "GET", "/", &[], None);
    let a = respond(&mut tx, status, &[("content-type", media)], parts);
    (tx, a)
}

#[test]
fn a_card_number_is_masked_and_never_logged() {
    let p = dlp(ResponseBodyMode::Buffered, &mask_cards());
    let body = br#"{"pan":"4111 1111 1111 1111","n":4111111111111111,"id":"1234567890123456"}"#;
    let (tx, a) = get(&p, 200, "application/json", &[body]);
    assert_eq!(
        a.text(),
        r#"{"pan":"**** **** **** 1111","n":9999999999991111,"id":"1234567890123456"}"#
    );
    serde_json::from_slice::<serde_json::Value>(&a.body).expect("still JSON");
    assert_eq!(rules(&tx), ["dlp.cards"]);
    let logged = format!("{:?}", tx.findings());
    assert!(!logged.contains("4111"), "{logged}");
    assert_eq!(
        tx.verdict().map(|v| v.reason),
        Some(Reason::ResponseViolation)
    );
}

#[test]
fn a_compressed_body_is_masked_and_sent_decoded() {
    let p = dlp(ResponseBodyMode::Buffered, &mask_cards());
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b"pan 4111111111111111 end").expect("gzip");
    let body = e.finish().expect("gzip");
    let (mut tx, _) = request(&p, "GET", "/", &[], None);
    let a = respond(
        &mut tx,
        200,
        &[("content-type", "text/plain"), ("content-encoding", "gzip")],
        &[&body],
    );
    assert_eq!(a.text(), "pan ************1111 end");
    let last = a.changes.last().expect("changes");
    assert!(last.remove_headers.iter().any(|h| h == "content-encoding"));
}

#[test]
fn every_split_of_a_streamed_body_gives_the_same_result() {
    let mut ir = mask_cards();
    ir.rules.push(rule(
        "keys",
        DlpDetectIr::Secrets,
        DlpActionIr::Mask { keep_last: 0 },
    ));
    ir.rules.push(rule(
        "badge",
        DlpDetectIr::Pattern {
            regex: "EMP-[0-9]{6}".into(),
            max_length: 10,
        },
        DlpActionIr::Mask { keep_last: 2 },
    ));
    let p = dlp(ResponseBodyMode::Streamed, &ir);
    let key = concat!("glpat-", "abcdefghij0123456789");
    let body = format!("a 4111-1111-1111-1111 b {key}, EMP-123456. 99");
    let want = format!(
        "a ****-****-****-1111 b *****-{}, ***-****56. 99",
        "*".repeat(20)
    );
    for i in 0..=body.len() {
        let (x, y) = body.as_bytes().split_at(i);
        let (_, a) = get(&p, 200, "text/plain", &[x, y, b""]);
        assert_eq!(a.text(), want, "split at {i}");
    }
}

#[test]
fn an_event_leaves_as_soon_as_it_is_complete() {
    let p = dlp(ResponseBodyMode::Buffered, &mask_cards());
    let (mut tx, _) = request(&p, "GET", "/", &[], None);
    let a = respond(
        &mut tx,
        200,
        &[("content-type", "text/event-stream")],
        &[b"data: 4111111111111111\n\n", b"data: 1\n\n", b""],
    );
    assert_eq!(
        a.changes[1].body.as_deref(),
        Some(&b"data: ************1111\n\n"[..])
    );
    assert_eq!(a.changes[2].body.as_deref(), Some(&b"data: 1\n\n"[..]));
}

#[test]
fn error_details_are_replaced_and_the_status_stays() {
    let ir = DlpIr {
        rules: Vec::new(),
        leaks: Some(LeaksIr {
            stack_traces: true,
            database_errors: true,
            any_status: false,
            action: LeakActionIr::Replace,
        }),
    };
    let p = dlp(ResponseBodyMode::Buffered, &ir);
    let java = br#"{"trace":"java.lang.Error\n\tat com.example.Orders.get(Orders.java:42)"}"#;
    let (tx, a) = get(&p, 500, "application/json", &[java]);
    assert!(a.refused.is_none());
    let v: serde_json::Value = serde_json::from_slice(&a.body).expect("JSON");
    assert_eq!(v["error"], "internal error");
    assert_eq!(rules(&tx), ["leak.stackTrace"]);
    let sql = b"ERROR: You have an error in your SQL syntax; check";
    let (tx, a) = get(&p, 500, "text/html", &[sql]);
    assert!(a.text().starts_with("<!doctype html>"));
    assert_eq!(rules(&tx), ["leak.databaseError"]);
    let (_, a) = get(&p, 200, "application/json", &[java]);
    assert_eq!(a.body, java);

    let p = dlp(ResponseBodyMode::Streamed, &ir);
    let (_, a) = get(&p, 500, "text/plain", &[b"start ", sql, b""]);
    assert_eq!(a.refused.map(|v| v.reason), Some(Reason::ResponseViolation));
}

const SPEC: &str = r##"
openapi: 3.0.3
info: {title: orders, version: "1"}
paths:
  /orders:
    get:
      operationId: listOrders
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  required: [id]
                  properties: {id: {type: integer}}
                  additionalProperties: false
"##;

fn validated(action: CheckAction) -> Arc<CompiledPolicy> {
    validated_with(action, Vec::new())
}

fn validated_with(action: CheckAction, more: Vec<ExtensionIr>) -> Arc<CompiledPolicy> {
    documented(SPEC, action, more)
}

fn documented(spec: &str, action: CheckAction, more: Vec<ExtensionIr>) -> Arc<CompiledPolicy> {
    let opts = ImportOptions::new("orders");
    let (model, _) = import_responses(spec.as_bytes(), &opts).expect("responses");
    let spec = import(spec.as_bytes(), &opts).expect("spec").spec;
    let ir = ResponseValidationIr {
        models: vec![model],
        undocumented_status: action,
        content_type: action,
        body: action,
    };
    fastwaf_testkit::policy_with_api(
        &registry(),
        ApiModel { specs: vec![spec] },
        [vec![object(ids::RESPONSE_VALIDATION, &ir)], more].concat(),
        |p| p.response = Some(ResponseIr::new(ResponseBodyMode::Buffered)),
    )
}

#[test]
fn responses_are_checked_against_their_documentation() {
    let run = |action, status, media: &str, body: &[u8]| {
        let (mut tx, _) = request(&validated(action), "GET", "/orders", &[], None);
        let a = respond(&mut tx, status, &[("content-type", media)], &[body]);
        (rules(&tx), a.refused.is_some())
    };
    let json = "application/json";
    let ok: (Vec<String>, bool) = (vec![], false);
    assert_eq!(run(CheckAction::Block, 200, json, br#"[{"id":1}]"#), ok);
    for (status, media, body, id) in [
        (
            200,
            json,
            &br#"[{"id":1,"secret":"x"}]"#[..],
            "response.body",
        ),
        (200, json, b"[{", "response.body"),
        (200, "text/html", b"<p>", "response.contentType"),
        (404, json, b"{}", "response.status"),
    ] {
        assert_eq!(
            run(CheckAction::Block, status, media, body),
            (vec![id.to_owned()], true)
        );
        assert_eq!(
            run(CheckAction::Log, status, media, body),
            (vec![id.to_owned()], false)
        );
    }
}

#[test]
fn a_limit_of_the_validation_leaves_the_other_checks_running() {
    let more = vec![object(ids::RESPONSE_DLP, &mask_cards())];
    let p = validated_with(CheckAction::Log, more);
    let (mut tx, _) = request(&p, "GET", "/orders", &[], None);
    let body = format!("{}\"4111111111111111\"{}", "[".repeat(80), "]".repeat(80));
    let head = [("content-type", "application/json")];
    let a = respond(&mut tx, 200, &head, &[body.as_bytes()]);
    assert_eq!(a.text(), body.replace("411111111111", "************"));
    assert_eq!(rules(&tx), ["response.body", "dlp.cards"]);
}

#[test]
fn names_that_are_data_are_not_logged() {
    let p = validated(CheckAction::Log);
    let (mut tx, _) = request(&p, "GET", "/orders", &[], None);
    let body = br#"[{"id":1,"ann@example.com":"x"}]"#;
    respond(
        &mut tx,
        200,
        &[("content-type", "application/json")],
        &[body],
    );
    let fields: Vec<_> = tx.findings().iter().map(|f| f.field.clone()).collect();
    assert_eq!(fields, [Some("/0/*".to_owned())]);
}

#[test]
fn a_card_after_an_escape_is_masked_and_the_document_stays_valid() {
    let p = dlp(ResponseBodyMode::Streamed, &mask_cards());
    let body =
        r#"{"t":"Card:\n4111 1111 1111 1111","u":"\u00a04111111111111111","n":-4111111111111111}"#;
    let want =
        r#"{"t":"Card:\n**** **** **** 1111","u":"\u00a0************1111","n":-9999999999991111}"#;
    for i in 0..=body.len() {
        let (x, y) = body.as_bytes().split_at(i);
        let (_, a) = get(&p, 200, "application/json", &[x, y, b""]);
        assert_eq!(a.text(), want, "split at {i}");
    }
}

#[test]
fn a_masked_number_stays_a_number() {
    let p = dlp(ResponseBodyMode::Streamed, &mask_cards());
    for number in [
        "2E-4433030043897941053",
        "1e+4111111111111111",
        "0.4111111111111111",
        "-4111111111111111",
        "4111111111111111",
    ] {
        for body in [number.to_owned(), format!(r#"{{"n": {number} }}"#)] {
            for i in 0..=body.len() {
                let (x, y) = body.as_bytes().split_at(i);
                let (_, a) = get(&p, 200, "application/json", &[x, y, b""]);
                assert!(!a.text().contains('*'), "{body} at {i}: {}", a.text());
            }
        }
    }
}

fn pattern(regex: &str, max_length: u32) -> DlpDetectIr {
    DlpDetectIr::Pattern {
        regex: regex.into(),
        max_length,
    }
}

/// A body that waits for its end is read in windows; what lies across two of them is masked like
/// everything else.
#[test]
fn a_large_body_is_masked_everywhere() {
    let mask = |name, detect, keep_last| rule(name, detect, DlpActionIr::Mask { keep_last });
    let ir = DlpIr {
        rules: vec![
            mask("cards", DlpDetectIr::CardNumber, 4),
            mask("keys", DlpDetectIr::Secrets, 0),
            mask("badge", pattern(r"\bEMP-[0-9]{6}\b", 10), 2),
            // Much longer than it says.
            mask("note", pattern("<<[a-z]+>>", 8), 0),
        ],
        leaks: None,
    };
    let p = patient(ResponseBodyMode::Buffered, &ir);
    let key = concat!("glpat-", "abcdefghij0123456789");
    let note = format!("<<{}>>", "n".repeat(3000));
    let secrets = [
        ("4111-1111-1111-1111", "****-****-****-1111".to_owned()),
        (key, format!("*****-{}", "*".repeat(20))),
        ("EMP-123456", "***-****56".to_owned()),
        ("xEMP-123456", "xEMP-123456".to_owned()),
        (&note, format!("<<{}>>", "*".repeat(3000))),
    ];
    for shift in 0..40 {
        let mut body = ". ".repeat(200) + &"+".repeat(shift * 97);
        let mut want = body.clone();
        for i in 0.. {
            let (plain, masked) = &secrets[i % secrets.len()];
            body.push_str(plain);
            want.push_str(masked);
            let gap = ". ".repeat(40 + i * 7 % 300);
            body.push_str(&gap);
            want.push_str(&gap);
            if body.len() > 150_000 {
                break;
            }
        }
        let (tx, a) = get(&p, 200, "text/plain", &[body.as_bytes()]);
        let (have, want) = (a.text(), want.as_str());
        let differs = have.bytes().zip(want.bytes()).position(|(x, y)| x != y);
        assert_eq!((differs, have.len()), (None, want.len()), "shift {shift}");
        assert_eq!(rules(&tx).len(), 4);
    }
}

#[test]
fn the_digits_of_a_long_number_stay_digits() {
    let detect = pattern("7", 1);
    let ir = DlpIr {
        rules: vec![rule("seven", detect, DlpActionIr::Mask { keep_last: 0 })],
        leaks: None,
    };
    let p = patient(ResponseBodyMode::Buffered, &ir);
    let body = format!("{{\"n\":-1{},\"s\":\"7\"}}", "70".repeat(150_000));
    let (_, a) = get(&p, 200, "application/json", &[body.as_bytes()]);
    let want = format!("{{\"n\":-1{},\"s\":\"*\"}}", "90".repeat(150_000));
    assert!(a.text() == want);
}

#[test]
fn error_details_are_found_far_into_a_body() {
    let line = format!(
        "\n  at {}(app.java) in {}:line 12\n",
        "Shop.Orders.".repeat(20),
        "/srv/".repeat(50)
    );
    let ir = |action| DlpIr {
        rules: vec![rule("badge", pattern("EMP-[0-9]{6}", 10), DlpActionIr::Log)],
        leaks: Some(LeaksIr {
            stack_traces: true,
            database_errors: true,
            any_status: false,
            action,
        }),
    };
    let replace = patient(ResponseBodyMode::Buffered, &ir(LeakActionIr::Replace));
    let log = patient(ResponseBodyMode::Buffered, &ir(LeakActionIr::Log));
    for at in (64 * 1024 - 700..64 * 1024 + 100).step_by(97) {
        let mut body = "EMP-123456 ".repeat(at / 11 + 1);
        body.truncate(at);
        body.push_str(&line);
        body.push_str(&"end ".repeat(9000));
        let (tx, a) = get(&replace, 500, "text/plain", &[body.as_bytes()]);
        assert!(a.text().starts_with("Internal error."), "{at}");
        assert!(rules(&tx).contains(&"leak.stackTrace".to_owned()), "{at}");
        let (tx, a) = get(&log, 500, "text/plain", &[body.as_bytes()]);
        assert!(a.text() == body, "{at}");
        assert_eq!(rules(&tx), ["dlp.badge", "leak.stackTrace"], "{at}");
    }
}

/// Text on which `[ab][a-z]{3000}[0-9]` has thousands of ways to go on at every byte.
fn mixed(len: usize) -> String {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let letters = (1..len).map(|_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x & 1 == 0 { 'a' } else { 'z' }
    });
    std::iter::once('7').chain(letters).collect()
}

/// A search ends at the budget, in every mode, and the failure mode decides.
#[test]
fn a_slow_pattern_ends_at_the_budget() {
    let text = mixed(1024 * 1024 - 64);
    let detect = pattern("[ab][a-z]{3000}[0-9]", 3002);
    let ir = DlpIr {
        rules: vec![rule("slow", detect, DlpActionIr::Log)],
        leaks: None,
    };
    let started = Instant::now();
    for mode in [ResponseBodyMode::Buffered, ResponseBodyMode::Streamed] {
        let p = dlp(mode, &ir);
        let (tx, _) = get(&p, 200, "text/plain", &[text.as_bytes()]);
        let v = tx.verdict().expect("verdict");
        assert_eq!(v.reason, Reason::BudgetExceeded, "{mode:?}");
        assert_eq!(tx.detail(), Some("response.budget"), "{mode:?}");
    }
    let t = started.elapsed();
    assert!(t < Duration::from_secs(10), "{t:?}");
}

/// The patterns of the documented responses end at the budget too.
#[test]
fn a_slow_pattern_of_a_documented_response_ends_at_the_budget() {
    let spec = SPEC.replace(
        "{id: {type: integer}}",
        "{id: {type: string, pattern: \"[ab][a-z]{3000}[0-9]\"}}",
    );
    let p = documented(&spec, CheckAction::Log, Vec::new());
    let (mut tx, _) = request(&p, "GET", "/orders", &[], None);
    let body = format!("[{{\"id\":\"{}\"}}]", mixed(1024 * 1024 - 64));
    let started = Instant::now();
    let head = [("content-type", "application/json")];
    respond(&mut tx, 200, &head, &[body.as_bytes()]);
    assert_eq!(tx.detail(), Some("response.budget"));
    let t = started.elapsed();
    assert!(t < Duration::from_secs(5), "{t:?}");
}

/// A check of a response ends at the deadline of its message by itself.
#[test]
fn a_slow_pattern_ends_at_the_deadline() {
    let text = mixed(1024 * 1024 - 64);
    let detect = pattern("[ab][a-z]{3000}[0-9]", 3002);
    let ir = DlpIr {
        rules: vec![rule("slow", detect, DlpActionIr::Log)],
        leaks: None,
    };
    let p = policy(&registry(), vec![object(ids::RESPONSE_DLP, &ir)], |p| {
        p.response = Some(ResponseIr::new(ResponseBodyMode::Buffered));
        p.timeouts.request_cpu_budget_ms = 600_000;
    });
    let (mut tx, _) = request(&p, "GET", "/", &[], None);
    tx.set_wall_ceiling(Duration::from_secs(600));
    let started = Instant::now();
    let window = Duration::from_millis(100);
    tx.set_deadline(started + window, window);
    let head = [("content-type", "text/plain")];
    respond(&mut tx, 200, &head, &[text.as_bytes()]);
    let v = tx.verdict().expect("verdict");
    assert_eq!(v.reason, Reason::BudgetExceeded);
    assert_eq!(tx.detail(), Some("response.budget"));
    let t = started.elapsed();
    assert!(t < Duration::from_secs(5), "{t:?}");
}

/// A check that nobody waits for any more ends, whatever its budget is.
#[test]
fn a_slow_pattern_ends_when_the_evaluation_is_cancelled() {
    let text = mixed(1024 * 1024 - 64);
    let detect = pattern("[ab][a-z]{3000}[0-9]", 3002);
    let ir = DlpIr {
        rules: vec![rule("slow", detect, DlpActionIr::Log)],
        leaks: None,
    };
    let p = policy(&registry(), vec![object(ids::RESPONSE_DLP, &ir)], |p| {
        p.response = Some(ResponseIr::new(ResponseBodyMode::Buffered));
        p.timeouts.request_cpu_budget_ms = 600_000;
    });
    let (mut tx, _) = request(&p, "GET", "/", &[], None);
    let cancel = Arc::new(AtomicBool::new(false));
    tx.set_wall_ceiling(Duration::from_secs(600));
    tx.set_cancel(Arc::clone(&cancel));
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        cancel.store(true, Ordering::Relaxed);
    });
    let started = Instant::now();
    respond(
        &mut tx,
        200,
        &[("content-type", "text/plain")],
        &[text.as_bytes()],
    );
    setter.join().expect("setter");
    assert_eq!(tx.detail(), Some("response.budget"));
    let t = started.elapsed();
    assert!(t < Duration::from_secs(5), "{t:?}");
}
