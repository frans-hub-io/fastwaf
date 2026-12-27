//! The response processors through the engine's response phases.

use std::io::Write;
use std::sync::Arc;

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
    let opts = ImportOptions::new("orders");
    let (model, _) = import_responses(SPEC.as_bytes(), &opts).expect("responses");
    let spec = import(SPEC.as_bytes(), &opts).expect("spec").spec;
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
