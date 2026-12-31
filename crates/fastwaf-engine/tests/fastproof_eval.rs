//! Regressions found by running FastWAF 0.1.1 against FastProof's OpenAPI document: `propertyNames`,
//! NDJSON bodies, opaque binary uploads, the closest failing `oneOf`/`anyOf` branch and the array
//! wildcard in `exclusions.fields`. An OpenAPI document is imported by `fastwaf-openapi`, compiled
//! with the CRS v4.31.0 rule set at paranoia level 1 and driven through `Transaction`.

use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, Finding, FindingKind, GatewayKind, HeaderList, Location,
    Phases, PluginRegistry, RequestHead, RequestId, Step, TxMeta, Verdict, ViolationClass,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{ApiModel, PolicyIr};
use fastwaf_openapi::{ImportOptions, import};
use fastwaf_rules::crs::load_crs_v4_31_0;

const SPEC: &str = r##"
openapi: 3.1.0
info: {title: fastproof-like, version: "1"}
servers: [{url: "https://api.example.com"}]
paths:
  /cases:
    post:
      operationId: createCase
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                fields:
                  type: object
                  propertyNames: {pattern: "^[a-z_]+$", maxLength: 12}
                  additionalProperties: {type: string}
                mode:
                  type: object
                  propertyNames: {enum: [alpha, beta]}
                fixed:
                  type: object
                  propertyNames: {const: only}
                short:
                  type: object
                  propertyNames: {minLength: 2}
                  additionalProperties: {type: string}
  /plans:
    post:
      operationId: createPlan
      requestBody:
        required: true
        content:
          application/json:
            schema:
              oneOf:
                - type: object
                  required: [kind, size]
                  properties:
                    kind: {const: small}
                    size: {type: integer, maximum: 10}
                - type: object
                  required: [kind, owner]
                  properties:
                    kind: {const: large}
                    owner:
                      type: object
                      required: [id]
                      properties:
                        id: {type: integer}
                    note: {type: string}
              discriminator: {propertyName: kind}
  /choices:
    post:
      operationId: createChoice
      requestBody:
        required: true
        content:
          application/json:
            schema:
              anyOf:
                - type: object
                  required: [a]
                  properties:
                    a: {type: integer}
                - type: object
                  required: [b, c]
                  properties:
                    b: {type: integer}
                    c: {type: integer}
  /logs:
    post:
      operationId: logsIngest
      requestBody:
        content:
          application/x-ndjson:
            schema:
              type: object
              properties:
                message: {type: string}
  /uploads:
    post:
      operationId: uploadsCreate
      requestBody:
        required: true
        content:
          "*/*":
            schema: {type: string, format: binary}
  /blobs:
    post:
      operationId: blobsCreate
      requestBody:
        required: true
        content:
          application/octet-stream:
            schema: {type: string, format: binary}
  /notes:
    post:
      operationId: createNote
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items:
                type: object
                properties:
                  error:
                    type: object
                    properties:
                      message: {type: string}
"##;

fn import_spec() -> (ApiModel, Vec<fastwaf_core::Diagnostic>) {
    let imported = import(SPEC.as_bytes(), &ImportOptions::new("fastproof")).expect("imports");
    (
        ApiModel {
            specs: vec![imported.spec],
        },
        imported.diagnostics,
    )
}

fn policy_with(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let set = load_crs_v4_31_0().expect("crs loads").rule_set;
    let mut store = ObjectStore::new();
    let rules = store.add_rule_set(set).unwrap();
    let api = store.add_api_model(import_spec().0).unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    ir.api = Some(api);
    ir.signatures.detection_pl = 1;
    ir.signatures.blocking_pl = 1;
    if cfg!(debug_assertions) {
        ir.timeouts.request_cpu_budget_ms = 60_000;
    }
    f(&mut ir);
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

fn policy() -> Arc<CompiledPolicy> {
    policy_with(|_| {})
}

fn post(
    p: &Arc<CompiledPolicy>,
    path: &str,
    ct: &str,
    body: impl AsRef<[u8]>,
) -> (Verdict, Transaction) {
    post_chunks(p, path, ct, &[body.as_ref()])
}

fn post_chunks(
    p: &Arc<CompiledPolicy>,
    path: &str,
    ct: &str,
    chunks: &[&[u8]],
) -> (Verdict, Transaction) {
    let body: Vec<u8> = chunks.concat();
    let mut headers = HeaderList::new();
    headers.push("content-type".to_owned(), ct.as_bytes().to_vec());
    headers.push(
        "content-length".to_owned(),
        body.len().to_string().into_bytes(),
    );
    let head = RequestHead {
        method: b"POST",
        path_and_query: path.as_bytes(),
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("203.0.113.9".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_empty(),
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"fastproof-eval").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    let mut step = tx.on_request_headers(&head);
    for (i, chunk) in chunks.iter().enumerate() {
        if !matches!(step, Step::NeedBody) {
            break;
        }
        let last = i + 1 == chunks.len();
        step = tx.on_request_body(BodyChunk {
            data: chunk,
            end_of_stream: last,
            last_delivery: last,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict")
    };
    (v, tx)
}

fn json(p: &Arc<CompiledPolicy>, path: &str, body: &str) -> (Verdict, Transaction) {
    post(p, path, "application/json", body)
}

/// `(keyword, field)` of every OpenAPI body-schema finding.
fn schema_findings(tx: &Transaction) -> Vec<(String, String)> {
    tx.findings()
        .iter()
        .filter(|f| f.kind == FindingKind::Openapi && f.class == Some(ViolationClass::BodySchema))
        .map(|f| {
            (
                f.keyword.clone().unwrap_or_default(),
                f.field.clone().unwrap_or_default(),
            )
        })
        .collect()
}

fn signature_rules(tx: &Transaction) -> Vec<(String, Location, String)> {
    tx.findings()
        .iter()
        .filter(|f| f.kind != FindingKind::Openapi)
        .filter_map(|f: &Finding| {
            Some((
                f.rule.clone()?,
                f.location,
                f.field.clone().unwrap_or_default(),
            ))
        })
        .collect()
}

fn kw(findings: &[(String, String)], keyword: &str) -> Vec<String> {
    findings
        .iter()
        .filter(|(k, _)| k == keyword)
        .map(|(_, f)| f.clone())
        .collect()
}

#[test]
fn property_names_is_not_reported_as_unsupported() {
    let (_, diags) = import_spec();
    assert!(
        !diags
            .iter()
            .any(|d| d.code == "spec.unsupported" && d.message.contains("propertyNames")),
        "{diags:?}"
    );
}

#[test]
fn property_names_pattern_and_max_length_are_enforced() {
    let p = policy();
    let (_, ok) = json(&p, "/cases", r#"{"fields":{"abc_def":"x","name":"y"}}"#);
    assert!(
        schema_findings(&ok).is_empty(),
        "{:?}",
        schema_findings(&ok)
    );
    let (_, bad) = json(&p, "/cases", r#"{"fields":{"Bad-Name":"x"}}"#);
    assert_eq!(
        kw(&schema_findings(&bad), "propertyNames"),
        ["/fields/Bad-Name"]
    );
    let (_, long) = json(&p, "/cases", r#"{"fields":{"abcdefghijklmnop":"x"}}"#);
    assert_eq!(
        kw(&schema_findings(&long), "propertyNames"),
        ["/fields/abcdefghijklmnop"]
    );
}

#[test]
fn property_names_enum_const_and_min_length_are_enforced() {
    let p = policy();
    let (_, ok) = json(
        &p,
        "/cases",
        r#"{"mode":{"alpha":1,"beta":2},"fixed":{"only":1},"short":{"ab":"x"}}"#,
    );
    assert!(
        schema_findings(&ok).is_empty(),
        "{:?}",
        schema_findings(&ok)
    );
    let (_, bad) = json(
        &p,
        "/cases",
        r#"{"mode":{"gamma":1},"fixed":{"other":1},"short":{"a":"x"}}"#,
    );
    let found = kw(&schema_findings(&bad), "propertyNames");
    assert_eq!(found, ["/mode/gamma", "/fixed/other", "/short/a"]);
}

#[test]
fn property_names_failure_scores_once_and_blocks_in_strict_mode() {
    let p = policy_with(|ir| ir.mode = fastwaf_core::Mode::Strict);
    let (v, _) = json(&p, "/cases", r#"{"fields":{"Bad-Name":"x"}}"#);
    assert_eq!(v.action, Action::Block);
}

#[test]
fn one_of_failure_names_the_discriminator_selected_branch() {
    let p = policy();
    let (_, tx) = json(&p, "/plans", r#"{"kind":"large","size":5}"#);
    let found = schema_findings(&tx);
    assert_eq!(kw(&found, "oneOf"), [""], "{found:?}");
    assert_eq!(kw(&found, "required"), ["/owner"], "{found:?}");
    assert!(kw(&found, "const").is_empty(), "{found:?}");

    let (_, tx) = json(&p, "/plans", r#"{"kind":"large","owner":{"id":"x"}}"#);
    let found = schema_findings(&tx);
    assert_eq!(kw(&found, "oneOf"), [""], "{found:?}");
    assert_eq!(kw(&found, "type"), ["/owner/id"], "{found:?}");
}

#[test]
fn one_of_failure_without_a_matching_discriminator_names_the_closest_branch() {
    let p = policy();
    let (_, tx) = json(&p, "/plans", r#"{"kind":"small","size":50}"#);
    let found = schema_findings(&tx);
    assert_eq!(kw(&found, "oneOf"), [""], "{found:?}");
    assert_eq!(kw(&found, "maximum"), ["/size"], "{found:?}");
}

#[test]
fn any_of_failure_names_the_closest_branch() {
    let p = policy();
    let (_, tx) = json(&p, "/choices", r#"{"a":"x"}"#);
    let found = schema_findings(&tx);
    assert_eq!(kw(&found, "anyOf"), [""], "{found:?}");
    assert_eq!(kw(&found, "type"), ["/a"], "{found:?}");
    assert!(kw(&found, "required").is_empty(), "{found:?}");
}

#[test]
fn matching_branch_adds_no_finding() {
    let p = policy();
    let (_, tx) = json(&p, "/plans", r#"{"kind":"small","size":5}"#);
    assert!(schema_findings(&tx).is_empty());
    let (_, tx) = json(&p, "/choices", r#"{"b":1,"c":2}"#);
    assert!(schema_findings(&tx).is_empty());
}

const REPORT: &str =
    r#"{"config":{"argv":["; cat /etc/passwd","1' OR 1=1--","<script>alert(1)</script>"]},"n":1}"#;

#[test]
fn json_upload_to_a_binary_wildcard_entry_is_opaque() {
    let p = policy();
    let (v, tx) = post(&p, "/uploads", "application/json", REPORT);
    assert_eq!(v.action, Action::Allow);
    assert!(
        schema_findings(&tx).is_empty(),
        "{:?}",
        schema_findings(&tx)
    );
    assert!(
        signature_rules(&tx).is_empty(),
        "{:?}",
        signature_rules(&tx)
    );
    assert!(tx.findings().is_empty(), "{:?}", tx.findings());
}

#[test]
fn other_media_types_to_a_binary_wildcard_entry_are_opaque() {
    let p = policy();
    for ct in [
        "application/octet-stream",
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/x-ndjson",
        "application/json; charset=iso-8859-1",
    ] {
        let (_, tx) = post(&p, "/uploads", ct, REPORT);
        assert!(tx.findings().is_empty(), "{ct}: {:?}", tx.findings());
    }
}

#[test]
fn opaque_upload_keeps_the_body_limit() {
    let p = policy_with(|ir| ir.body.max_body_bytes = 1024);
    let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(2000));
    let (v, _) = post(&p, "/uploads", "application/json", big);
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.status, 413);
}

#[test]
fn json_to_a_json_entry_is_still_scanned() {
    let p = policy();
    let (_, tx) = json(
        &p,
        "/cases",
        r#"{"fields":{"abc":"1' OR 1=1-- <script>alert(1)</script>"}}"#,
    );
    assert!(!signature_rules(&tx).is_empty(), "{:?}", tx.findings());
}

#[test]
fn plain_text_body_is_scanned_as_before() {
    let p = policy();
    let (_, tx) = post(
        &p,
        "/unknown",
        "text/plain",
        "1' OR 1=1-- <script>alert(1)</script>",
    );
    let rules = signature_rules(&tx);
    assert!(!rules.is_empty(), "{:?}", tx.findings());
    assert!(
        rules.iter().all(|(_, loc, _)| *loc == Location::Body),
        "{rules:?}"
    );
}

const ESC_LINE: &str = "{\"message\":\"\\u001b[36m\"}\n";

fn rule_ids(tx: &Transaction) -> Vec<String> {
    signature_rules(tx).into_iter().map(|(r, _, _)| r).collect()
}

#[test]
fn ndjson_ansi_escape_does_not_raise_unicode_bypass_rule() {
    let p = policy();
    let (v, tx) = post(&p, "/logs", "application/x-ndjson", ESC_LINE);
    assert!(
        !rule_ids(&tx).iter().any(|r| r == "920540"),
        "{:?}",
        tx.findings()
    );
    assert!(tx.findings().is_empty(), "{:?}", tx.findings());
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn ndjson_decoded_control_character_is_judged_as_in_a_json_body() {
    let p = policy();
    let (_, as_json) = json(&p, "/notes", "[{\"error\":{\"message\":\"\\u001b[36m\"}}]");
    let (_, as_ndjson) = post(&p, "/logs", "application/x-ndjson", ESC_LINE);
    assert_eq!(
        rule_ids(&as_json),
        rule_ids(&as_ndjson),
        "{:?}",
        as_ndjson.findings()
    );
}

#[test]
fn ndjson_lines_are_scanned_as_json_values_with_the_line_index() {
    let p = policy();
    let body = "{\"message\":\"fine\"}\r\n\r\n{\"message\":\"1' OR 1=1--\"}\n";
    for ct in [
        "application/x-ndjson",
        "application/ndjson",
        "application/jsonl; charset=utf-8",
    ] {
        let (_, tx) = post(&p, "/logs", ct, body);
        let hits = signature_rules(&tx);
        assert!(!hits.is_empty(), "{ct}");
        assert!(
            hits.iter()
                .all(|(_, loc, field)| *loc == Location::Body && field == "/1/message"),
            "{ct}: {hits:?}"
        );
    }
}

#[test]
fn ndjson_line_split_across_chunks_and_without_final_newline() {
    let p = policy();
    let (_, tx) = post_chunks(
        &p,
        "/logs",
        "application/x-ndjson",
        &[
            b"{\"message\":\"ok\"}\n{\"mess",
            b"age\":\"1' OR 1=",
            b"1--\"}",
        ],
    );
    let hits = signature_rules(&tx);
    assert!(!hits.is_empty());
    assert!(
        hits.iter().all(|(_, _, field)| field == "/1/message"),
        "{hits:?}"
    );
}

#[test]
fn ndjson_member_names_are_scanned() {
    let p = policy();
    let (_, tx) = post(
        &p,
        "/logs",
        "application/x-ndjson",
        "{\"1' OR 1=1--\":\"x\"}\n",
    );
    assert!(!signature_rules(&tx).is_empty(), "{:?}", tx.findings());
}

#[test]
fn ndjson_line_that_is_not_json_is_a_scored_issue_and_still_scanned() {
    let p = policy();
    let body = "{\"message\":\"ok\"}\nnot json 1' OR 1=1-- here\n{broken\n";
    let (v, tx) = post(&p, "/logs", "application/x-ndjson", body);
    let issues: Vec<_> = tx
        .findings()
        .iter()
        .filter(|f| f.rule.as_deref() == Some("ndjson.invalidLine"))
        .collect();
    assert_eq!(issues.len(), 1, "{:?}", tx.findings());
    assert_eq!(issues[0].field.as_deref(), Some("/1"));
    assert!(
        !rule_ids(&tx).iter().all(|r| r == "ndjson.invalidLine"),
        "{:?}",
        tx.findings()
    );
    assert_ne!(v.status, 400);
}

#[test]
fn ndjson_line_that_is_not_json_is_a_parse_error_in_strict_parsing() {
    let p = policy_with(|ir| ir.mode = fastwaf_core::Mode::Strict);
    let (v, _) = post(&p, "/logs", "application/x-ndjson", "{\"a\":1}\nnot json\n");
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.status, 400);
}

#[test]
fn ndjson_line_over_the_line_limit_is_a_hard_limit() {
    let p = policy_with(|ir| ir.body.max_body_bytes = 4 * 1024 * 1024);
    let long = format!("{{\"message\":\"{}\"}}\n", "a".repeat(1024 * 1024));
    let (v, tx) = post(&p, "/logs", "application/x-ndjson", long);
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.status, 400);
    assert_eq!(tx.detail(), Some("ndjson.lineTooLong"));
}

#[test]
fn ndjson_json_limits_apply_per_line() {
    let p = policy_with(|ir| ir.limits.json.max_array_length = 2);
    let (v, _) = post(&p, "/logs", "application/x-ndjson", "{}\n{}\n{}\n");
    assert_eq!(v.action, Action::Block);
    let (v, _) = post(&p, "/logs", "application/x-ndjson", "{}\n{}\n");
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn ndjson_literal_backslash_u_text_still_raises_the_unicode_rule() {
    let p = policy();
    let (_, tx) = post(
        &p,
        "/logs",
        "application/x-ndjson",
        "{\"message\":\"\\\\u0041\"}\n",
    );
    assert!(
        rule_ids(&tx).iter().any(|r| r == "920540"),
        "{:?}",
        tx.findings()
    );
}

const ATTACK: &str = "1' OR 1=1-- <script>alert(1)</script>";

fn notes_body() -> String {
    format!(
        r#"[{{"error":{{"message":"fine"}}}},{{"error":{{"message":"{ATTACK}"}}}},{{"error":{{"message":"{ATTACK}"}}}}]"#
    )
}

fn exclusion(rules: Vec<String>, fields: &[&str]) -> fastwaf_ir::ExclusionIr {
    fastwaf_ir::ExclusionIr {
        name: "wildcard".into(),
        comment: "wildcard".into(),
        rule_ids: rules,
        tags: vec![],
        operations: vec!["createNote".into()],
        paths: vec![],
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
    }
}

fn excluded(tx: &Transaction) -> (usize, usize) {
    let hits: Vec<_> = tx
        .findings()
        .iter()
        .filter(|f| f.kind != FindingKind::Openapi)
        .collect();
    (
        hits.iter().filter(|f| f.excluded_by.is_some()).count(),
        hits.len(),
    )
}

#[test]
fn exclusion_field_wildcard_matches_any_array_index() {
    let base = policy();
    let (v, tx) = json(&base, "/notes", &notes_body());
    assert_eq!(v.action, Action::Block);
    let rules: Vec<String> = rule_ids(&tx);
    assert!(!rules.is_empty());
    assert!(
        signature_rules(&tx)
            .iter()
            .all(|(_, _, f)| f == "/1/error/message" || f == "/2/error/message"),
        "{:?}",
        signature_rules(&tx)
    );
    for field in ["/body/*/error/message", "/*/error/message"] {
        let p = policy_with(|ir| ir.exclusions.push(exclusion(rules.clone(), &[field])));
        let (v, tx) = json(&p, "/notes", &notes_body());
        let (done, total) = excluded(&tx);
        assert!(total > 0 && done == total, "{field}: {:?}", tx.findings());
        assert_ne!(v.action, Action::Block, "{field}");
    }
}

#[test]
fn exclusion_field_wildcard_is_one_array_index_only() {
    let base = policy();
    let (_, tx) = json(&base, "/notes", &notes_body());
    let rules = rule_ids(&tx);
    for field in [
        "/body/*/error",
        "/body/*/other/message",
        "/body/*",
        "/body/*/*/message",
        "/body/*/error/message/*",
    ] {
        let p = policy_with(|ir| ir.exclusions.push(exclusion(rules.clone(), &[field])));
        let (_, tx) = json(&p, "/notes", &notes_body());
        let (done, total) = excluded(&tx);
        let expect_all = matches!(field, "/body/*/error" | "/body/*");
        assert_eq!(done == total, expect_all, "{field}: {:?}", tx.findings());
    }
    let p = policy_with(|ir| {
        ir.exclusions
            .push(exclusion(rules.clone(), &["/body/*/abc"]))
    });
    let (_, tx) = json(
        &p,
        "/cases",
        &format!(r#"{{"fields":{{"abc":"{ATTACK}"}}}}"#),
    );
    let (done, total) = excluded(&tx);
    assert!(total > 0, "{:?}", tx.findings());
    assert_eq!(done, 0, "a member name is not an array index");
}

#[test]
fn exclusion_without_wildcard_still_needs_the_exact_index() {
    let base = policy();
    let (_, tx) = json(&base, "/notes", &notes_body());
    let rules = rule_ids(&tx);
    for (field, other) in [
        ("/body/1/error/message", "/2/error/message"),
        ("/body/2/error/message", "/1/error/message"),
    ] {
        let p = policy_with(|ir| ir.exclusions.push(exclusion(rules.clone(), &[field])));
        let (v, tx) = json(&p, "/notes", &notes_body());
        assert_eq!(v.action, Action::Block, "{field}");
        let mut kept: Vec<_> = tx
            .findings()
            .iter()
            .filter(|f| f.excluded_by.is_none())
            .filter_map(|f| f.field.as_deref())
            .collect();
        kept.dedup();
        assert_eq!(kept, [other], "{field}: {:?}", tx.findings());
    }
}

#[test]
fn a_path_that_only_resembles_the_declared_one_keeps_every_scan() {
    let p = policy();
    let (v, tx) = post(&p, "/uploads/", "application/json", REPORT);
    assert_eq!(tx.operation_id(), Some("uploadsCreate"));
    assert_eq!(v.action, Action::Block, "an opaque body is read");
    assert!(schema_findings(&tx).is_empty());

    let (_, tx) = json(&p, "/notes", &notes_body());
    let rules = rule_ids(&tx);
    let p = policy_with(|ir| {
        ir.exclusions
            .push(exclusion(rules, &["/body/*/error/message"]))
    });
    let (v, _) = json(&p, "/notes", &notes_body());
    assert_ne!(v.action, Action::Block);
    let (v, tx) = json(&p, "/Notes", &notes_body());
    assert_eq!(tx.operation_id(), Some("createNote"));
    assert_eq!(
        v.action,
        Action::Block,
        "an exclusion for the operation does not apply"
    );
}
