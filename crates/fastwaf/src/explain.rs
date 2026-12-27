//! `fastwaf explain` (FW-R110): why the data plane decided what an audit line records.
//!
//! The input is one audit line of the data plane (the JSON envelope with `fields`, the bare
//! `fields` object, or either behind a log prefix such as `kubectl logs --prefix`). The
//! explanation names the decision, the pipeline step that made it, each finding with its rule
//! card from the rule catalogue ([`fastwaf_rules::catalog`]), the field and the match evidence
//! (the rule's side of the match; the audit line never holds request values), and for each
//! finding that counted a scoped exclusion as `FastWafPolicy` YAML text. Nothing is applied:
//! the text is a suggestion to review and commit through the usual change process.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use fastwaf_rules::catalog::RuleCatalog;
use serde_json::{Map, Value, json};

use crate::tooling::printable;

/// Largest audit line read (events are at most 8 KiB; log prefixes add a little).
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// `fastwaf explain` flags.
#[derive(Debug, Clone, Args)]
pub struct ExplainArgs {
    /// The audit line (JSON); `-` or nothing reads it from standard input.
    pub line: Option<String>,
    /// Read the audit line from this file (the first line that holds a decision event).
    #[arg(long, conflicts_with = "line")]
    pub file: Option<PathBuf>,
    /// Print one JSON document instead of text.
    #[arg(long)]
    pub json: bool,
}

/// What each pipeline step code of the decision trace means.
pub fn step_name(code: &str) -> Option<(&'static str, &'static str)> {
    Some(match code {
        "rt" => (
            "route",
            "the gateway route the request arrived on was looked up",
        ),
        "bd" => (
            "binding",
            "the request was bound to an effective policy (or left unmapped)",
        ),
        "po" => (
            "policy",
            "the effective policy was selected from the snapshot",
        ),
        "st" => ("static rules", "the policy's staticRules were checked"),
        "vp" => (
            "virtual patches",
            "CVE rule packs and the policy's virtualPatches were checked",
        ),
        "lm" => (
            "limits",
            "protocol checks, header, body and parser limits and rate limits were checked",
        ),
        "pm" => (
            "positive model",
            "the request was validated against the policy's OpenAPI specifications",
        ),
        "sg" => (
            "signatures",
            "the signature rules (OWASP CRS and the built-in set) were evaluated",
        ),
        "sc" => (
            "score",
            "the anomaly score of the counted findings was compared with the threshold",
        ),
        "dc" => (
            "decision",
            "the verdict was applied (nothing earlier decided)",
        ),
        _ => return None,
    })
}

/// A plain-language line per verdict reason.
pub fn reason_text(reason: &str) -> &'static str {
    match reason {
        "static_deny" => "a staticRules entry of the policy denies such requests",
        "virtual_patch" => "a virtual patch (CVE rule pack or virtualPatches rule) matched",
        "protocol_violation" => {
            "the request is ambiguous or violates HTTP (for example conflicting length headers)"
        }
        "path_normalization" => {
            "the path could not be normalized safely (encoded separators, traversal, invalid encoding)"
        }
        "header_limit" => "a header count or size limit was exceeded",
        "body_oversize" => "the body is larger than body.maxBodyBytes",
        "limit_exceeded" => "an argument, JSON, multipart or decompression limit was exceeded",
        "parse_error" => "the body or a field does not parse as its declared type",
        "content_type_mismatch" => "the operation does not accept this Content-Type",
        "openapi_violation" => "the request does not match the OpenAPI specification of the policy",
        "signature_score" => {
            "signature rules matched and their anomaly score reached the threshold"
        }
        "rate_limited" => "a rate limit of the policy was exceeded",
        "unmapped" => "no policy covers the route and the unmapped action is failClosed",
        "budget_exceeded" => "the per-request CPU budget ran out and the failure mode applied",
        "overloaded" => "the data plane was overloaded and the failure mode applied",
        "internal_error" => "an internal error was caught and the failure mode applied",
        "no_snapshot" => "the data plane had no policy snapshot yet and the failure mode applied",
        "allowed" => "nothing in the policy objected",
        _ => "unknown reason",
    }
}

/// Finds the decision event in one audit line. Accepts the JSON envelope (`fields` holds the
/// event), the bare event, and a log prefix before the first `{`.
pub fn parse_audit_line(line: &str) -> Result<Map<String, Value>, String> {
    if line.len() > MAX_LINE_BYTES {
        return Err(format!(
            "the line is longer than {MAX_LINE_BYTES} bytes; audit events are at most 8 KiB"
        ));
    }
    let start = line
        .find('{')
        .ok_or_else(|| "no JSON object in the line".to_owned())?;
    let mut stream = serde_json::Deserializer::from_str(&line[start..]).into_iter::<Value>();
    let value = match stream.next() {
        Some(Ok(v)) => v,
        Some(Err(e)) => return Err(format!("the line is not a JSON audit event: {e}")),
        None => return Err("no JSON object in the line".to_owned()),
    };
    let Value::Object(mut top) = value else {
        return Err("the line is not a JSON object".to_owned());
    };
    let event = match top.remove("fields") {
        Some(Value::Object(f)) => f,
        Some(_) => return Err("`fields` is not an object".to_owned()),
        None => top,
    };
    match event.get("event").and_then(Value::as_str) {
        Some("fastwaf.decision") => {}
        Some(other) => {
            return Err(format!(
                "the line is a {} event, not a request decision (fastwaf.decision)",
                printable(other)
            ));
        }
        None if event.get("decision").is_some_and(Value::is_object) => {}
        None => {
            return Err(
                "the line has no decision: expected a FastWAF audit event (fastwaf.decision)"
                    .to_owned(),
            );
        }
    }
    Ok(event)
}

/// The first decision event among lines (a file or a log excerpt).
pub fn first_decision(text: &str) -> Result<Map<String, Value>, String> {
    let mut last_err = "no line holds a FastWAF decision event".to_owned();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match parse_audit_line(line) {
            Ok(e) => return Ok(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn s<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

/// The exclusion `fields` entry that covers a finding's field, as the engine reads it
/// (`/body/<pointer>`, `/query/<name>`, `/headers/<name>`, `/cookies/<name>`, `/path`).
pub fn exclusion_field(location: &str, field: Option<&str>) -> Option<String> {
    let field = field.filter(|f| !f.is_empty());
    match (location, field) {
        ("body", Some(f)) if f.starts_with('/') => Some(format!("/body{f}")),
        ("body", Some(f)) => Some(format!("/body/{f}")),
        ("body", None) => Some("/body".to_owned()),
        ("query", Some(f)) => Some(format!("/query/{f}")),
        ("header", Some(f)) => Some(format!("/headers/{}", f.to_ascii_lowercase())),
        ("cookie", Some(f)) => Some(format!("/cookies/{f}")),
        ("path", _) => Some("/path".to_owned()),
        _ => None,
    }
}

pub(crate) fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// A name for an exclusion made by a tool: readable parts of what it covers and a hash of all of
/// it, so that exclusions of different policies do not replace each other when merged.
pub fn exclusion_name(parts: &[&str]) -> String {
    let mut slug = String::new();
    let mut hash: u32 = 0x811c_9dc5;
    for part in parts {
        for b in part.bytes().chain([0]) {
            hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
            let c = char::from(b.to_ascii_lowercase());
            if slug.len() >= 54 {
                continue;
            }
            if c.is_ascii_alphanumeric() {
                slug.push(c);
            } else if !slug.is_empty() && !slug.ends_with('-') {
                slug.push('-');
            }
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        format!("{hash:08x}")
    } else {
        format!("{slug}-{hash:08x}")
    }
}

/// A scoped exclusion for one rule as `FastWafPolicy` YAML: the rule id, the operation (or
/// else the path) and the field, with a placeholder comment to fill in.
pub fn exclusion_yaml(
    rule: &str,
    operation: Option<&str>,
    path: Option<&str>,
    field: Option<&str>,
) -> String {
    let what = field.unwrap_or("this request");
    let mut out = String::from("spec:\n  defaults:\n    exclusions:\n");
    let name = exclusion_name(&[
        rule,
        operation.or(path).unwrap_or_default(),
        field.unwrap_or_default(),
    ]);
    out.push_str(&format!("      - name: {name}\n"));
    out.push_str(&format!(
        "        comment: {}\n",
        yaml_str(&format!(
            "<why {what} legitimately carries text that matches rule {rule}>"
        ))
    ));
    out.push_str(&format!("        ruleIds: [{}]\n", yaml_str(rule)));
    match (operation, path) {
        (Some(op), _) => out.push_str(&format!("        operations: [{}]\n", yaml_str(op))),
        (None, Some(p)) => out.push_str(&format!("        paths: [{}]\n", yaml_str(p))),
        (None, None) => {}
    }
    if let Some(f) = field {
        out.push_str(&format!("        fields: [{}]\n", yaml_str(f)));
    }
    out
}

fn card_summary(card: &Value) -> Value {
    let mut m = Map::new();
    for k in [
        "id",
        "kind",
        "title",
        "family",
        "severity",
        "paranoia",
        "summary",
        "danger",
        "falsePositives",
        "tuning",
        "owasp",
    ] {
        if let Some(v) = card.get(k) {
            m.insert(k.to_owned(), v.clone());
        }
    }
    Value::Object(m)
}

/// The card of a rule id from the catalogue (the base id for a split `X.full` rule).
pub fn card<'a>(catalog: &'a RuleCatalog, rule: &str) -> Option<&'a Value> {
    catalog
        .get(rule)
        .or_else(|| fastwaf_rules::split_base(rule).and_then(|b| catalog.get(b)))
}

/// Explains a decision event ([`parse_audit_line`]).
pub fn explain_event(event: &Map<String, Value>, catalog: &RuleCatalog) -> Value {
    let e = Value::Object(event.clone());
    let action = s(&e, "/decision/action").unwrap_or("unknown");
    let reason = s(&e, "/decision/reason").unwrap_or("unknown");
    let would_be = s(&e, "/decision/wouldBe");
    let operation = s(&e, "/request/operationId");
    let path = s(&e, "/request/path");
    let policy = s(&e, "/policy/name");
    let decided_by = s(&e, "/decidedBy");
    let mut suggestions: Vec<String> = Vec::new();

    let mut findings = Vec::new();
    for f in e
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let rule = f.get("rule").and_then(Value::as_str);
        let kind = f.get("kind").and_then(Value::as_str).unwrap_or("");
        let location = f.get("location").and_then(Value::as_str).unwrap_or("");
        let field = f.get("field").and_then(Value::as_str);
        let counted = f.get("counted").and_then(Value::as_bool).unwrap_or(false);
        let excluded = f.get("excludedBy").and_then(Value::as_str);
        let mut out = Map::new();
        for k in [
            "kind",
            "rule",
            "family",
            "paranoia",
            "class",
            "keyword",
            "score",
            "counted",
            "location",
            "field",
            "transforms",
            "severity",
        ] {
            if let Some(v) = f.get(k) {
                out.insert(k.to_owned(), v.clone());
            }
        }
        if let Some(m) = f.get("match") {
            out.insert("evidence".into(), m.clone());
        }
        if let Some(x) = excluded {
            out.insert("excludedBy".into(), json!(x));
            out.insert(
                "note".into(),
                json!(
                    "already suppressed by an exclusion of the effective policy; it did not count"
                ),
            );
        } else if f
            .get("aboveBlockingParanoia")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            out.insert(
                "note".into(),
                json!(
                    "the rule is above the policy's blocking paranoia level: logged, not counted"
                ),
            );
        }
        if let Some(r) = rule
            && let Some(c) = card(catalog, r)
        {
            out.insert("card".into(), card_summary(c));
        }
        let ex_field = exclusion_field(location, field);
        let suggest = excluded.is_none()
            && counted
            && matches!(kind, "signature" | "detector" | "normalization")
            && rule.is_some();
        if suggest && let Some(r) = rule {
            let r = fastwaf_rules::split_base(r).unwrap_or(r);
            out.insert(
                "suggestedExclusion".into(),
                json!({
                    "policy": policy,
                    "yaml": exclusion_yaml(r, operation, if operation.is_none() { path } else { None }, ex_field.as_deref()),
                    "scope": {
                        "ruleIds": [r],
                        "operations": operation.map(|o| vec![o]).unwrap_or_default(),
                        "paths": if operation.is_none() { path.map(|p| vec![p]).unwrap_or_default() } else { Vec::new() },
                        "fields": ex_field.iter().collect::<Vec<_>>(),
                    },
                }),
            );
        }
        if kind == "openapi" {
            out.insert(
                "note".into(),
                json!("OpenAPI violations cannot be excluded: fix the specification (or the client) for this operation, or set openapi.violationActions for the class"),
            );
        }
        findings.push(Value::Object(out));
    }

    let counted_rules: Vec<&Value> = findings
        .iter()
        .filter(|f| f.get("suggestedExclusion").is_some())
        .collect();
    match action {
        "block" | "log" if reason == "signature_score" && !counted_rules.is_empty() => {
            suggestions.push(
                "If the request is legitimate, add the narrowest suggested exclusion (rule, operation and field) to the policy named in suggestedExclusion.policy after review; prefer describing the field in the OpenAPI specification so the type-aware model stops scanning it.".to_owned(),
            );
        }
        _ => {}
    }
    if reason == "openapi_violation" || reason == "content_type_mismatch" {
        suggestions.push("Compare the request with the operation in the OpenAPI specification: the specification or the client is wrong. Use mode monitor while the specification is corrected.".to_owned());
    }
    if let Some(h) = e.get("hardContext") {
        let kind = h.get("kind").and_then(Value::as_str).unwrap_or("");
        let hint = match kind {
            "rateLimit" => "raise the rate limit or narrow its key or match in rateLimits",
            "static" => "change or remove the staticRules entry named in hardContext",
            "bodyLimit" => "raise body.maxBodyBytes for this route if such bodies are legitimate",
            "headerLimit" => "raise the header limit in limits for this route if legitimate",
            "parserLimit" => "raise the parser limit named in hardContext.setting if legitimate",
            "protocol" => "the request is ambiguous at the HTTP level; fix the client",
            "parse" => "the body does not parse as its declared Content-Type; fix the client",
            "virtualPatch" => {
                "check the advisory of the patch; disable the rule only in virtualPatchOverrides.disabledRules after confirming the product is not affected"
            }
            _ => "see hardContext",
        };
        suggestions.push(format!("Hard rule ({kind}): {hint}."));
    }
    if action == "allow" && would_be.is_none() {
        suggestions.push("Nothing to tune: the request was allowed.".to_owned());
    }
    if would_be == Some("block") {
        suggestions.push(format!(
            "The policy is in monitor or shadow mode: the request passed but would have been blocked ({}).",
            reason_text(reason)
        ));
    }

    let summary = {
        let verb = match (action, would_be) {
            ("block", _) => "was blocked".to_owned(),
            (_, Some(w)) => format!("was allowed but would be {w}ed"),
            ("log", None) => "was allowed and logged".to_owned(),
            ("tag", None) => "was allowed and tagged".to_owned(),
            _ => "was allowed".to_owned(),
        };
        let step = decided_by
            .and_then(step_name)
            .map(|(n, _)| format!(" at step {n}"))
            .unwrap_or_default();
        format!(
            "{} {} {verb}{step}: {}.",
            s(&e, "/request/method").unwrap_or("The request"),
            path.unwrap_or(""),
            reason_text(reason)
        )
        .trim_start()
        .to_owned()
    };

    json!({
        "requestId": e.get("requestId"),
        "summary": summary,
        "decision": e.get("decision").filter(|d| d.is_object()),
        "reasonText": reason_text(reason),
        "decidedBy": decided_by.map(|c| {
            let (name, what) = step_name(c).unwrap_or(("unknown", ""));
            json!({"step": c, "name": name, "description": what})
        }),
        "trace": e.get("trace"),
        "binding": e.get("binding"),
        "policy": e.get("policy"),
        "request": {
            "method": s(&e, "/request/method"),
            "host": s(&e, "/request/host"),
            "path": path,
            "operationId": operation,
        },
        "hardContext": e.get("hardContext"),
        "findings": findings,
        "suggestions": suggestions,
        "applied": false,
        "note": "Explanation only: FastWAF never applies a suggestion. Review the YAML, replace the comment placeholder and change the policy through your usual review process.",
    })
}

fn print_text(x: &Value) {
    println!("{}", printable(x["summary"].as_str().unwrap_or_default()));
    if let Some(id) = x["requestId"].as_str() {
        println!("request id: {}", printable(id));
    }
    if let Some(p) = x.pointer("/policy/name").and_then(Value::as_str) {
        println!("policy: {}", printable(p));
    }
    if let Some(b) = x.pointer("/binding/ref").and_then(Value::as_str) {
        println!("binding: {}", printable(b));
    }
    if let Some(d) = x.pointer("/decidedBy/name").and_then(Value::as_str) {
        println!(
            "decided by: {} ({})",
            d,
            x.pointer("/decidedBy/description")
                .and_then(Value::as_str)
                .unwrap_or("")
        );
    }
    for f in x["findings"].as_array().into_iter().flatten() {
        let rule = f["rule"]
            .as_str()
            .or_else(|| f["class"].as_str())
            .unwrap_or("-");
        println!(
            "finding {} {} at {} {} score {}{}",
            printable(f["kind"].as_str().unwrap_or("")),
            printable(rule),
            printable(f["location"].as_str().unwrap_or("")),
            printable(f["field"].as_str().unwrap_or("")),
            f["score"],
            if f["excludedBy"].is_string() {
                " (excluded)"
            } else {
                ""
            }
        );
        if let Some(t) = f.pointer("/card/title").and_then(Value::as_str) {
            println!("  rule: {}", printable(t));
        }
        if let Some(fp) = f.pointer("/card/falsePositives").and_then(Value::as_array) {
            for p in fp.iter().filter_map(Value::as_str) {
                println!("  typical false positive: {}", printable(p));
            }
        }
        if let Some(y) = f
            .pointer("/suggestedExclusion/yaml")
            .and_then(Value::as_str)
        {
            println!("  suggested exclusion (not applied):");
            for l in y.lines() {
                println!("    {}", printable(l));
            }
        }
        if let Some(n) = f["note"].as_str() {
            println!("  note: {}", printable(n));
        }
    }
    for sgg in x["suggestions"].as_array().into_iter().flatten() {
        println!("suggestion: {}", printable(sgg.as_str().unwrap_or("")));
    }
}

/// Runs `fastwaf explain`: 0 explained, 2 when the input is not a decision event.
pub fn run_explain(args: &ExplainArgs) -> ExitCode {
    let text = match (&args.file, args.line.as_deref()) {
        (Some(p), _) => crate::tooling::read_limited(p, 16 * 1024 * 1024).and_then(|b| {
            String::from_utf8(b).map_err(|_| format!("{} is not UTF-8", p.display()))
        }),
        (None, Some(l)) if l != "-" => Ok(l.to_owned()),
        _ => {
            use std::io::Read as _;
            let mut buf = Vec::new();
            std::io::stdin()
                .take(16 * 1024 * 1024)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())
                .and_then(|_| String::from_utf8(buf).map_err(|_| "input is not UTF-8".to_owned()))
        }
    };
    let event = match text.and_then(|t| first_decision(&t)) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("explain: {e}");
            return ExitCode::from(2);
        }
    };
    let catalog = match RuleCatalog::embedded() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("explain: rule catalog: {e}");
            return ExitCode::FAILURE;
        }
    };
    let x = explain_event(&event, catalog);
    if args.json {
        println!("{x}");
    } else {
        print_text(&x);
    }
    ExitCode::SUCCESS
}

/// A sample audit line (tests).
#[cfg(test)]
pub(crate) const SAMPLE_LINE: &str = r#"{"timestamp":"2026-12-12T10:00:00.123Z","level":"INFO","target":"audit","fields":{"schema":1,"event":"fastwaf.decision","requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab","adapter":"ext_proc","gateway":"envoy-gateway","binding":{"kind":"route","ref":"httproute/shop/orders/rule/0"},"policy":{"name":"shop/orders-api","digest":"sha256:9f2c","origins":[{"name":"shop/orders-api","generation":4}]},"request":{"method":"POST","host":"api.example.com","path":"/api/orders","operationId":"createOrder"},"decision":{"action":"block","enforcement":"enforced","wouldBe":null,"status":403,"reason":"signature_score","score":10,"threshold":5,"mode":"enforce-known"},"decidedBy":"sc","trace":["rt:p","bd:p","po:p","st:s:no_rules","vp:s:no_rules","lm:p","pm:p","sg:h2","sc:d","dc:h"],"findings":[{"kind":"signature","rule":"942100","family":"sqli","paranoia":1,"score":5,"counted":true,"location":"body","field":"/comment","match":{"variable":"body.values","operator":"detect","fingerprint":"s&sos"}},{"kind":"signature","rule":"941100","family":"xss","paranoia":1,"score":5,"counted":true,"location":"query","field":"q","excludedBy":"exclusions/free-text"},{"kind":"openapi","class":"bodySchema","keyword":"maxLength","location":"body","field":"/name","score":5,"counted":true}],"durationMicros":412}}"#;

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = SAMPLE_LINE;

    #[test]
    fn parses_envelopes_prefixes_and_bare_events() {
        let e = parse_audit_line(LINE).unwrap();
        assert_eq!(e["requestId"], "k3vq7m2h5xw4n6p7r2t5y7z3ab");
        let prefixed = format!("[pod/fastwaf-dataplane-0/dataplane] {LINE}");
        assert!(parse_audit_line(&prefixed).is_ok());
        let bare = serde_json::to_string(&e).unwrap();
        assert!(parse_audit_line(&bare).is_ok());
        assert!(parse_audit_line("plain text").is_err());
        assert!(parse_audit_line(r#"{"fields":{"event":"fastwaf.policy.accepted"}}"#).is_err());
        assert!(parse_audit_line(&"x".repeat(MAX_LINE_BYTES + 1)).is_err());
        let two = format!("noise\n{LINE}\n");
        assert_eq!(first_decision(&two).unwrap()["requestId"], e["requestId"]);
    }

    #[test]
    fn explains_findings_and_suggests_scoped_exclusions() {
        let catalog = RuleCatalog::embedded().unwrap();
        let x = explain_event(&parse_audit_line(LINE).unwrap(), catalog);
        assert_eq!(x["decidedBy"]["name"], "score");
        assert!(x["summary"].as_str().unwrap().contains("was blocked"));
        let f = &x["findings"][0];
        assert_eq!(f["card"]["id"], "942100");
        assert_eq!(f["evidence"]["fingerprint"], "s&sos");
        let y = f["suggestedExclusion"]["yaml"].as_str().unwrap();
        assert!(y.contains("ruleIds: [\"942100\"]"), "{y}");
        assert!(y.contains("operations: [\"createOrder\"]"), "{y}");
        assert!(y.contains("fields: [\"/body/comment\"]"), "{y}");
        assert_eq!(f["suggestedExclusion"]["policy"], "shop/orders-api");
        assert!(x["findings"][1].get("suggestedExclusion").is_none());
        assert_eq!(x["findings"][1]["excludedBy"], "exclusions/free-text");
        assert!(x["findings"][2].get("suggestedExclusion").is_none());
        assert_eq!(x["applied"], false);
        let docs = fastwaf_controller::offline::read_documents(y).unwrap();
        let ex = &docs[0]["spec"]["defaults"]["exclusions"][0];
        assert_eq!(ex["ruleIds"][0], "942100");
    }

    #[test]
    fn names_of_exclusions_are_valid_and_differ() {
        let long = "/a".repeat(100);
        let all = [
            exclusion_name(&["942100", "createOrder", "/body/comment"]),
            exclusion_name(&["942100", "createOrder", "/body-comment"]),
            exclusion_name(&["942100", &long, "/x"]),
            exclusion_name(&["942100", &long, "/y"]),
            exclusion_name(&["", "", "/"]),
        ];
        assert!(all[0].starts_with("942100-createorder-body-comment-"));
        for (i, n) in all.iter().enumerate() {
            assert!(n.len() <= 63 && !n.starts_with('-'), "{n}");
            assert!(!all[..i].contains(n), "{n}");
        }
    }

    #[test]
    fn exclusion_fields_follow_the_engine_syntax() {
        assert_eq!(
            exclusion_field("body", Some("/a/0/b")).as_deref(),
            Some("/body/a/0/b")
        );
        assert_eq!(
            exclusion_field("query", Some("q")).as_deref(),
            Some("/query/q")
        );
        assert_eq!(
            exclusion_field("header", Some("User-Agent")).as_deref(),
            Some("/headers/user-agent")
        );
        assert_eq!(
            exclusion_field("cookie", Some("sid")).as_deref(),
            Some("/cookies/sid")
        );
        assert_eq!(exclusion_field("path", None).as_deref(), Some("/path"));
        assert_eq!(exclusion_field("clientIp", None), None);
        let y = exclusion_yaml("942100", None, Some("/a"), None);
        assert!(
            y.contains("paths: [\"/a\"]") && !y.contains("fields"),
            "{y}"
        );
    }
}
