//! `fastwaf migrate v1beta1`: rewrites FastWAF manifests of 0.4 (`v1alpha1`) into the current
//! format.
//!
//! Fields that moved are moved by name. Everything else follows the schemas of the current
//! CustomResourceDefinitions: a value that is only spelled differently now takes the spelling of
//! the schema, and what still does not fit is reported with its path.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

use clap::Args;
use fastwaf_controller::crd::{API_VERSION, GROUP};
use serde_json::{Map, Value, json};

use crate::explain::exclusion_name;
use crate::mcp::schema::check_object;
use crate::migrate::{ReportItem, ReportKind, report_text, yaml};
use crate::migrate_objects::strip_server_fields;
use crate::tooling::read_document_files;

/// The CRDs that are not generated from Rust types.
const WRITTEN: [&str; 6] = [
    include_str!("../../../deploy/crds/fastwaf-gateway-brokerpolicies.yaml"),
    include_str!("../../../deploy/crds/fastwaf-gateway-listeneroverrides.yaml"),
    include_str!("../../../deploy/crds/fastwaf-gateway-listenerpolicies.yaml"),
    include_str!("../../../deploy/crds/fastwaf-gateway-proxyconfigs.yaml"),
    include_str!("../../../deploy/crds/fastwaf-gateway-routepolicies.yaml"),
    include_str!("../../../deploy/crds/fastwafconsoleaccesses.yaml"),
];

/// `fastwaf migrate v1beta1` flags.
#[derive(Debug, Clone, Args)]
pub struct V1beta1Args {
    /// YAML file or directory with FastWAF objects (multi-document, `List` objects allowed), such
    /// as manifests of your repository or the output of `kubectl get -o yaml`. Repeatable.
    #[arg(long = "file", required = true)]
    pub files: Vec<PathBuf>,
    /// Write the manifests here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// The schema of every kind.
fn schemas() -> &'static BTreeMap<String, Value> {
    static S: OnceLock<BTreeMap<String, Value>> = OnceLock::new();
    S.get_or_init(|| {
        let generated = fastwaf_controller::crds()
            .into_iter()
            .filter_map(|(_, c)| serde_json::to_value(c).ok());
        let written = WRITTEN
            .iter()
            .filter_map(|text| serde_saphyr::from_str::<Value>(text).ok());
        generated
            .chain(written)
            .filter_map(|crd| {
                let kind = crd.pointer("/spec/names/kind")?.as_str()?.to_owned();
                let schema = crd.pointer("/spec/versions/0/schema/openAPIV3Schema")?;
                Some((kind, schema.clone()))
            })
            .collect()
    })
}

struct Migration {
    source: String,
    /// Some object of the input has `accessControl`, which may apply to the same requests.
    guarded: bool,
    report: Vec<ReportItem>,
}

/// Units of the numbers that are durations now, by the end of the old name.
const UNITS: [(&str, u64); 3] = [("Millis", 1), ("Ms", 1), ("Seconds", 1000)];

/// Old and new names of fields whose name does not follow from the unit alone.
const RENAMED: [(&str, &str); 10] = [
    ("allowCidrs", "allowCIDRs"),
    ("denyCidrs", "denyCIDRs"),
    ("websocket", "webSocket"),
    ("clientIp", "clientAddress"),
    ("maxTtlSeconds", "maxTTL"),
    ("advertisedSeconds", "advertisedFor"),
    ("sessionSeconds", "sessionDuration"),
    ("learningSeconds", "learningPeriod"),
    ("stage", "action"),
    ("secret", "mountedSecret"),
];

fn duration(ms: u64) -> String {
    let parts = [
        (ms / 3_600_000, "h"),
        (ms / 60_000 % 60, "m"),
        (ms / 1000 % 60, "s"),
        (ms % 1000, "ms"),
    ];
    let text: String = parts
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect();
    if text.is_empty() { "0s".into() } else { text }
}

fn letters(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The value of `allowed` that `old` was spelled like, or replaced by.
fn respell(old: &str, allowed: &[Value]) -> Option<Value> {
    let find = |name: &str| {
        allowed
            .iter()
            .find(|v| v.as_str().is_some_and(|v| letters(v) == name))
            .cloned()
    };
    let name = letters(old);
    find(&name).or_else(|| {
        find(match name.as_str() {
            "deny" | "reject" | "enforce" => "block",
            "count" | "monitor" => "log",
            "sourceip" => "clientip",
            _ => return None,
        })
    })
}

fn object<'a>(v: &'a mut Value, pointer: &str) -> Option<&'a mut Map<String, Value>> {
    v.pointer_mut(pointer).and_then(Value::as_object_mut)
}

fn list<'a>(v: &'a mut Value, pointer: &str) -> impl Iterator<Item = &'a mut Value> {
    v.pointer_mut(pointer)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

impl Migration {
    fn item(&mut self, kind: ReportKind, item: String, reason: impl Into<String>) {
        self.report.push(ReportItem {
            kind,
            source: self.source.clone(),
            line: None,
            item,
            reason: reason.into(),
        });
    }

    fn todo(&mut self, item: String, reason: impl Into<String>) {
        self.item(ReportKind::NotTranslated, item, reason);
    }

    /// `defaults` or `overrides` of a policy: what moved.
    fn settings(&mut self, at: &str, s: &mut Value) {
        if let Some(shadow) = s.as_object_mut().and_then(|o| o.remove("shadow"))
            && shadow == json!(true)
        {
            s["mode"] = json!("Shadow");
        }
        for (i, e) in list(s, "/exclusions").enumerate() {
            let text = e.to_string();
            let Some(e) = e.as_object_mut() else { continue };
            if !e.contains_key("name") {
                let first = ["ruleIds", "tags", "families"]
                    .iter()
                    .find_map(|k| e.get(*k)?.as_array()?.first()?.as_str().map(str::to_owned));
                let name = exclusion_name(&[first.as_deref().unwrap_or("exclusion"), &text]);
                e.insert("name".into(), json!(name));
                self.item(
                    ReportKind::Note,
                    format!("{at}.exclusions[{i}].name"),
                    format!("is required now; it is {name}, change it if you like"),
                );
            }
        }
        for (i, r) in list(s, "/staticRules").enumerate() {
            let action = r.get("action").and_then(Value::as_str).map(letters);
            let empty = r.get("match").is_none_or(|m| {
                m.as_object().is_none_or(|m| {
                    m.values()
                        .all(|v| v.as_array().is_none_or(Vec::is_empty) && !v.is_boolean())
                })
            });
            if empty && matches!(action.as_deref(), Some("allow" | "tag")) {
                self.todo(
                    format!("{at}.staticRules[{i}].match"),
                    "a rule that allows or tags needs a condition",
                );
            }
        }
        if let Some(o) = object(s, "/openapi") {
            let mut classes: Map<String, Value> = Map::new();
            for (old, new) in [("violationScores", "score"), ("violationActions", "action")] {
                let values = o.remove(old);
                for (class, v) in values.iter().filter_map(Value::as_object).flatten() {
                    classes.entry(class.clone()).or_insert_with(|| json!({}))[new] = v.clone();
                }
            }
            for v in classes.values_mut().filter_map(Value::as_object_mut) {
                if v.contains_key("action") {
                    // The score of a class that has an action was never used.
                    v.remove("score");
                }
            }
            if !classes.is_empty() {
                o.insert("violations".into(), Value::Object(classes));
            }
        }
        if let Some(d) = object(s, "/ddosProtection")
            && let Some(mode) = d.remove("mode")
        {
            d.insert("action".into(), mode);
        }
        for r in list(s, "/responseInspection/dlp/rules").filter_map(Value::as_object_mut) {
            r.entry("action").or_insert_with(|| json!("Log"));
        }
        if let Some(c) = object(s, "/payloadCapture") {
            c.entry("enabled").or_insert_with(|| json!(false));
        }
        self.tokens(at, s);
    }

    /// Paths that switch a check off and now cover more than before.
    fn wider_paths(&mut self, at: &str, s: &Value) {
        let mut lists: Vec<(String, &Value)> = Vec::new();
        for (field, key, relaxes) in [
            ("exclusions", "paths", None),
            ("botProtection/rules", "paths", Some("allow")),
        ] {
            let rules = s.pointer(&format!("/{field}")).and_then(Value::as_array);
            for (i, r) in rules.into_iter().flatten().enumerate() {
                let action = r.get("action").and_then(Value::as_str).map(letters);
                if relaxes.is_none() || action.as_deref() == relaxes {
                    let field = field.replace('/', ".");
                    lists.push((format!("{at}.{field}[{i}].{key}"), &r[key]));
                }
            }
        }
        if let Some(paths) = s.pointer("/csrf/exemptPaths") {
            lists.push((format!("{at}.csrf.exemptPaths"), paths));
        }
        for (at, paths) in lists {
            for (i, p) in paths.as_array().into_iter().flatten().enumerate() {
                let Some(p) = p.as_str() else { continue };
                let mut news = Vec::new();
                if let Some(start) = p.strip_suffix("/*").filter(|s| !s.is_empty()) {
                    news.push(format!("{start} itself is covered now too"));
                }
                if p.contains('{') {
                    news.push("{name} stands for any value of a segment now".to_owned());
                }
                if !news.is_empty() {
                    self.item(
                        ReportKind::Note,
                        format!("{at}[{i}]"),
                        format!("{p}: {}", news.join("; ")),
                    );
                }
            }
        }
    }

    /// Tokens are described once, in `callerIdentity`, per issuer.
    fn tokens(&mut self, at: &str, s: &mut Value) {
        let mut found: Vec<(String, Value)> = Vec::new();
        if let Some(jwt) = s.pointer("/callerIdentity/jwt")
            && jwt.pointer("/issuers/0/issuer").is_none()
        {
            found.push((format!("{at}.callerIdentity.jwt"), jwt.clone()));
        }
        let already = s.pointer("/callerIdentity/jwt/issuers/0/issuer").is_some();
        for (i, r) in list(s, "/rateLimits").enumerate() {
            let Some(id) = object(r, "/identity") else {
                continue;
            };
            let Some(jwt) = id.remove("jwt") else {
                continue;
            };
            if let Some(claim) = jwt.get("claim") {
                id.insert("claim".into(), claim.clone());
            }
            if id.is_empty()
                && let Some(r) = r.as_object_mut()
            {
                r.remove("identity");
            }
            found.push((format!("{at}.rateLimits[{i}].identity.jwt"), jwt));
        }
        if already || found.is_empty() {
            return;
        }
        let trusted: Vec<Value> = found
            .iter()
            .filter(|(path, _)| path.ends_with("callerIdentity.jwt"))
            .filter_map(|(_, jwt)| jwt.get("issuers")?.as_array().cloned())
            .flatten()
            .collect();
        let mut header: Option<Value> = None;
        let mut issuers: Vec<Value> = Vec::new();
        for (path, jwt) in found {
            let h = jwt.get("header").cloned();
            if issuers.is_empty() {
                header = h;
            } else if h != header {
                self.todo(
                    path.clone(),
                    "the tokens of a policy come in one header; this one names another",
                );
            }
            let names = jwt.get("issuers").and_then(Value::as_array).cloned();
            let audiences = jwt.get("audiences").cloned();
            if names.as_ref().is_none_or(Vec::is_empty) || audiences.is_none() {
                self.todo(
                    path.clone(),
                    "every issuer needs its name and its audiences now; add them to callerIdentity.jwt.issuers",
                );
            }
            for name in names.unwrap_or_else(|| vec![json!("")]) {
                if path.contains(".rateLimits[") && !trusted.contains(&name) {
                    let kind = if self.guarded {
                        ReportKind::NotTranslated
                    } else {
                        ReportKind::Note
                    };
                    let name = name.as_str().filter(|n| !n.is_empty());
                    self.item(
                        kind,
                        path.clone(),
                        format!(
                            "the tokens of {} only chose a counter; in callerIdentity they also satisfy accessControl, \
                             here and in policies for the same routes. Check the rules there, or remove the issuer",
                            name.unwrap_or("this issuer")
                        ),
                    );
                }
                let mut issuer = json!({"issuer": name, "audiences": audiences.clone().unwrap_or_else(|| json!([]))});
                if let Some(jwks) = jwt.get("jwks") {
                    issuer["jwks"] = key_set(jwks);
                }
                match issuers.iter().find(|i| i["issuer"] == name) {
                    None => issuers.push(issuer),
                    Some(known) if *known == issuer => {}
                    Some(_) => self.todo(
                        path.clone(),
                        format!("issuer {name} is there twice with different keys or audiences"),
                    ),
                }
            }
        }
        let mut jwt = json!({"issuers": issuers});
        if let Some(h) = header {
            jwt["header"] = h;
        }
        s["callerIdentity"] = json!({"jwt": jwt});
    }

    /// Walks a value along its schema: old names and spellings become the current ones.
    fn follow(&self, schema: &Value, v: &mut Value) {
        match v {
            Value::Object(o) => {
                let fields = schema.get("properties").and_then(Value::as_object);
                if let Some(fields) = fields {
                    let unknown: Vec<String> = o
                        .keys()
                        .filter(|k| !fields.contains_key(*k))
                        .cloned()
                        .collect();
                    for old in unknown {
                        if let Some((new, value)) = renamed(fields, &old, &o[&old])
                            && !o.contains_key(&new)
                        {
                            o.remove(&old);
                            o.insert(new, value);
                        }
                    }
                }
                for (k, v) in o.iter_mut() {
                    let below = fields
                        .and_then(|f| f.get(k))
                        .or_else(|| schema.get("additionalProperties"));
                    if let Some(below) = below {
                        self.follow(below, v);
                    }
                }
            }
            Value::Array(items) => {
                if let Some(below) = schema.get("items") {
                    items.iter_mut().for_each(|v| self.follow(below, v));
                }
            }
            Value::String(text) => {
                if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
                    && !allowed.iter().any(|a| a.as_str() == Some(text))
                    && let Some(new) = respell(text, allowed)
                {
                    *v = new;
                }
            }
            _ => {}
        }
    }

    fn document(&mut self, d: &mut Value) {
        let kind = d["kind"].as_str().unwrap_or_default().to_owned();
        let Some(schema) = schemas().get(&kind) else {
            return;
        };
        strip_server_fields(d);
        match kind.as_str() {
            "FastWafPolicy" => {
                for block in ["defaults", "overrides"] {
                    if let Some(s) = d.pointer_mut(&format!("/spec/{block}")) {
                        self.wider_paths(&format!("spec.{block}"), s);
                        self.settings(&format!("spec.{block}"), s);
                    }
                }
                // Within a policy an override used to replace the default at its position.
                let names: Vec<Value> = list(d, "/spec/defaults/exclusions")
                    .map(|e| e["name"].clone())
                    .collect();
                for (e, name) in list(d, "/spec/overrides/exclusions").zip(names) {
                    e["name"] = name;
                }
            }
            "FastWafConsoleAccess" => {
                for b in list(d, "/spec/bindings") {
                    if let Some((kind, name)) =
                        b["subject"].as_str().and_then(|s| s.split_once(':'))
                    {
                        b["subject"] = json!({"kind": kind, "name": name});
                    }
                }
            }
            _ => {}
        }
        self.follow(schema, d);
        d["apiVersion"] = json!(API_VERSION);
        for e in check_object(schema, d).errors {
            let value = d
                .pointer(&pointer(&e.path))
                .and_then(Value::as_str)
                .unwrap_or_default();
            // `/page*` also matched `/pages`; only a person knows whether that was meant.
            if let Some(start) = value.strip_suffix('*').filter(|v| v.starts_with('/')) {
                let start = start.trim_end_matches('/');
                self.todo(
                    e.path,
                    format!(
                        "{value} is no longer possible: a star stands only at the end, after a slash. Write {start} and {start}/*, and list other paths that begin with {start}"
                    ),
                );
            } else {
                self.todo(e.path, e.message);
            }
        }
    }
}

/// `spec.rules[0].paths[1]` as a JSON pointer.
fn pointer(path: &str) -> String {
    let mut out = String::new();
    for part in path.split(['.', '[']) {
        out.push('/');
        out.push_str(part.trim_end_matches(']'));
    }
    out
}

/// The keys of an issuer: what stood in `url` stands beside the address.
fn key_set(old: &Value) -> Value {
    let mut new = old.clone();
    if let Some(Value::Object(source)) = old.get("url")
        && let Some(o) = new.as_object_mut()
    {
        o.remove("url");
        o.extend(source.clone());
    }
    new
}

/// The current name and value of a field the schema does not have.
fn renamed(fields: &Map<String, Value>, old: &str, value: &Value) -> Option<(String, Value)> {
    let listed = RENAMED.iter().find(|(o, _)| *o == old).map(|(_, n)| *n);
    let unit = UNITS.iter().find(|(end, _)| old.ends_with(end));
    let new = match (listed, unit) {
        (Some(n), _) => n,
        (None, Some((end, _))) => old.strip_suffix(end)?,
        (None, None) => return None,
    };
    let schema = fields.get(new)?;
    let value = match (unit, value.as_u64()) {
        (Some((_, ms)), Some(n)) if schema["type"] == "string" => json!(duration(n * ms)),
        _ => value.clone(),
    };
    Some((new.to_owned(), value))
}

fn ours(d: &Value) -> bool {
    d["apiVersion"]
        .as_str()
        .and_then(|v| v.split_once('/'))
        .is_some_and(|(group, _)| group == GROUP)
}

/// Rewrites the FastWAF objects among the documents; the others stay as they are.
pub fn convert(docs: &mut [Value]) -> Vec<ReportItem> {
    let mut report = Vec::new();
    let guarded = docs.iter().filter(|d| ours(d)).any(|d| {
        ["defaults", "overrides"]
            .iter()
            .any(|b| d.pointer(&format!("/spec/{b}/accessControl")).is_some())
    });
    for d in docs {
        if !ours(d) {
            continue;
        }
        let text = |p: &str| d.pointer(p).and_then(Value::as_str).unwrap_or_default();
        let namespace = text("/metadata/namespace");
        let slash = if namespace.is_empty() { "" } else { "/" };
        let mut m = Migration {
            source: format!(
                "{} {namespace}{slash}{}",
                text("/kind"),
                text("/metadata/name")
            ),
            guarded,
            report: Vec::new(),
        };
        m.document(d);
        report.append(&mut m.report);
    }
    report
}

/// Runs `fastwaf migrate v1beta1`: 0 when every object fits the current format, 1 when some
/// need attention (the output is still written), 2 for an input error.
pub fn run_v1beta1(args: &V1beta1Args) -> ExitCode {
    let done = read_document_files(&args.files).and_then(|mut docs| {
        if !docs.iter().any(ours) {
            return Err("the input has no FastWAF objects".to_owned());
        }
        let report = convert(&mut docs);
        let text = yaml(&docs)?;
        match &args.out {
            Some(p) => std::fs::write(p, &text).map_err(|e| format!("{}: {e}", p.display()))?,
            None => print!("{text}"),
        }
        Ok(report)
    });
    let report = match done {
        Ok(r) => r,
        Err(e) => {
            eprintln!("migrate: {e}");
            return ExitCode::from(2);
        }
    };
    eprint!("{}", report_text(&report));
    eprintln!(
        "migrate: stop every controller of 0.4 before you replace the objects; it would drop their renamed settings"
    );
    if report.iter().any(|r| r.kind == ReportKind::NotTranslated) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn migrated(yaml: &str) -> (Vec<Value>, Vec<ReportItem>) {
        let mut docs = fastwaf_controller::offline::read_documents(yaml).unwrap();
        let report = convert(&mut docs);
        (docs, report)
    }

    #[test]
    fn a_policy_of_0_4_takes_the_current_format() {
        let (docs, report) = migrated(
            r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop, uid: x}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    mode: monitor
    shadow: true
    failureMode: failClosed
    limits: {json: {caseVariantKeys: reject}}
    openapi:
      violationScores: {bodySchema: 9, authMissing: 3}
      violationActions: {authMissing: ignore}
    exclusions:
      - {ruleIds: ["942100"], paths: ["/search"], comment: quotes}
    staticRules:
      - {name: admin, action: deny, comment: closed, match: {paths: [{type: PathPrefix, value: /admin}]}}
    virtualPatches:
      - {id: p-1, comment: c, stage: count, rule: {targets: [body.names], match: {contains: x}}}
    rateLimits:
      - {name: ip, key: clientIPAndRoute, requests: 5, period: 1m}
      - name: user
        key: jwtClaim
        requests: 5
        identity:
          fallbackKey: route
          jwt: {claim: email, issuers: ["https://idp.example.com"], audiences: [shop], jwks: {inline: "{}"}}
    ddosProtection: {mode: enforce, learningSeconds: 600, retryAfterSeconds: 5}
    responseInspection: {bodyMode: buffered, dlp: {rules: [{name: keys, detect: secrets}]}}
    protocols:
      websocket: {}
      ai: {promptInjection: {action: count}}
    webhooks:
      endpoints: [{name: a, paths: ["/hooks/a"], sender: github, secret: {name: s, keys: [k]}}]
"#,
        );
        let d = &docs[0]["spec"]["defaults"];
        assert!(
            report.iter().all(|r| r.kind == ReportKind::Note) && report.len() == 2,
            "{report:?}"
        );
        assert_eq!(docs[0]["apiVersion"], API_VERSION);
        assert!(docs[0]["metadata"].get("uid").is_none());
        for (at, want) in [
            ("/mode", json!("Shadow")),
            ("/failureMode", json!("FailClosed")),
            ("/limits/json/caseVariantKeys", json!("Block")),
            (
                "/openapi/violations",
                json!({"bodySchema": {"score": 9}, "authMissing": {"action": "Ignore"}}),
            ),
            ("/staticRules/0/action", json!("Block")),
            ("/virtualPatches/0/action", json!("Log")),
            ("/rateLimits/0/key", json!("ClientIPAndRoute")),
            ("/rateLimits/1/key", json!("JWTClaim")),
            (
                "/rateLimits/1/identity",
                json!({"claim": "email", "fallbackKey": "Route"}),
            ),
            (
                "/callerIdentity/jwt/issuers",
                json!([{"issuer": "https://idp.example.com", "audiences": ["shop"], "jwks": {"inline": "{}"}}]),
            ),
            (
                "/ddosProtection",
                json!({"action": "Block", "learningPeriod": "10m", "retryAfter": "5s"}),
            ),
            ("/responseInspection/bodyMode", json!("Buffered")),
            (
                "/responseInspection/dlp/rules/0",
                json!({"name": "keys", "detect": "Secrets", "action": "Log"}),
            ),
            ("/protocols/webSocket", json!({})),
            ("/protocols/ai/promptInjection/action", json!("Log")),
            ("/webhooks/endpoints/0/sender", json!("GitHub")),
            (
                "/webhooks/endpoints/0/mountedSecret",
                json!({"name": "s", "keys": ["k"]}),
            ),
        ] {
            assert_eq!(d.pointer(at), Some(&want), "{at} in {d}");
        }
        assert!(
            d["exclusions"][0]["name"]
                .as_str()
                .unwrap()
                .starts_with("942100-")
        );
        let again = {
            let mut docs = docs.clone();
            assert!(convert(&mut docs).is_empty());
            docs
        };
        assert_eq!(again, docs, "a current object stays as it is");
    }

    #[test]
    fn the_other_kinds_take_the_current_format() {
        let (docs, report) = migrated(
            r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafListenerPolicy
metadata: {name: edge, namespace: infra}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: edge}]
  limits:
    denyCidrs: [203.0.113.0/24]
    idleTimeoutMs: 90000
    connectionRatePerSource: {requests: 5, periodMs: 1000}
  http:
    timeouts: {requestMs: 0, keepAliveMs: 1500}
    cache: {enabled: true, maxTtlSeconds: 3600}
    clientAddress: {header: XRealIp, trustedProxies: [198.51.100.0/24]}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafBrokerPolicy
metadata: {name: mqtt, namespace: infra}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: TCPRoute, name: broker}]
  mqtt:
    default: DENY
    rules: [{name: a, action: ALLOW, operations: [PUBLISH, WILL], topics: ["t/#"]}]
    rateLimits: [{name: r, key: SOURCE_IP, requests: 5, periodMs: 60000}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafInstallation
metadata: {name: default}
spec:
  integrations: {traefik: disabled}
  unmapped: {action: failClosed}
  engine: {queueTimeoutMillis: 100}
  clientIp: {default: {header: xForwardedFor, trustedHops: 1}}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafRuleSet
metadata: {name: lists, namespace: infra}
spec: {type: ipReputation, stage: block, addresses: {tor: [203.0.113.9]}}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafConsoleAccess
metadata: {name: platform, namespace: console}
spec: {bindings: [{subject: "group:waf:admins", role: admin, global: true}]}
---
apiVersion: v1
kind: Service
metadata: {name: untouched, uid: kept}
"#,
        );
        assert!(report.is_empty(), "{report:?}");
        for (i, at, want) in [
            (0, "/spec/limits/denyCIDRs/0", json!("203.0.113.0/24")),
            (0, "/spec/limits/idleTimeout", json!("1m30s")),
            (
                0,
                "/spec/limits/connectionRatePerSource",
                json!({"requests": 5, "period": "1s"}),
            ),
            (
                0,
                "/spec/http/timeouts",
                json!({"request": "0s", "keepAlive": "1s500ms"}),
            ),
            (0, "/spec/http/cache/maxTTL", json!("1h")),
            (0, "/spec/http/clientAddress/header", json!("XRealIP")),
            (1, "/spec/mqtt/default", json!("Deny")),
            (1, "/spec/mqtt/rules/0/action", json!("Allow")),
            (
                1,
                "/spec/mqtt/rules/0/operations",
                json!(["Publish", "Will"]),
            ),
            (
                1,
                "/spec/mqtt/rateLimits/0",
                json!({"name": "r", "key": "ClientIP", "requests": 5, "period": "1m"}),
            ),
            (2, "/spec/integrations/traefik", json!("Disabled")),
            (2, "/spec/unmapped/action", json!("FailClosed")),
            (2, "/spec/engine/queueTimeout", json!("100ms")),
            (
                2,
                "/spec/clientAddress/default/header",
                json!("XForwardedFor"),
            ),
            (3, "/spec/type", json!("IPReputation")),
            (3, "/spec/action", json!("Block")),
            (
                4,
                "/spec/bindings/0/subject",
                json!({"kind": "Group", "name": "waf:admins"}),
            ),
            (5, "/metadata/uid", json!("kept")),
        ] {
            assert_eq!(docs[i].pointer(at), Some(&want), "{at} in {}", docs[i]);
        }
    }

    #[test]
    fn the_address_of_a_key_set_moves_with_its_certificates() {
        let (docs, report) = migrated(
            r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    callerIdentity:
      jwt:
        issuers: ["https://idp.example.com"]
        audiences: [shop]
        jwks: {refreshInterval: 30s, url: {url: "https://idp.example.com/keys", secretRef: {name: idp}}}
"#,
        );
        assert!(report.is_empty(), "{report:?}");
        assert_eq!(
            docs[0]["spec"]["defaults"]["callerIdentity"]["jwt"]["issuers"][0]["jwks"],
            json!({"url": "https://idp.example.com/keys", "secretRef": {"name": "idp"}, "refreshInterval": "30s"})
        );
    }

    #[test]
    fn what_needs_a_decision_is_reported() {
        let (_, report) = migrated(
            r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    staticRules: [{name: all, action: allow, comment: open}]
    csrf: {exemptPaths: ["/pay*"]}
    callerIdentity: {jwt: {jwks: {inline: "{}"}}}
"#,
        );
        let items: Vec<&str> = report.iter().map(|r| r.item.as_str()).collect();
        for want in [
            "spec.defaults.staticRules[0].match",
            "spec.defaults.csrf.exemptPaths[0]",
            "spec.defaults.callerIdentity.jwt",
        ] {
            assert!(items.contains(&want), "{want} in {report:?}");
        }
        assert!(report.iter().all(|r| r.kind == ReportKind::NotTranslated));
        assert!(
            report
                .iter()
                .any(|r| r.reason.contains("Write /pay and /pay/*"))
        );
    }

    #[test]
    fn what_protects_less_than_before_is_reported() {
        let input = |access: &str| {
            format!(
                r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: orders, namespace: shop}}
spec:
  targetRefs: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}}]
  defaults:
    callerIdentity: {{jwt: {{issuers: ["https://staff.example.com"], audiences: [shop], jwks: {{inline: "{{}}"}}}}}}
    {access}
    csrf: {{exemptPaths: ["/pay/*"]}}
    exclusions: [{{ruleIds: ["942100"], comment: all}}]
    rateLimits:
      - name: partner
        key: jwtClaim
        requests: 5
        period: 1m
        identity:
          jwt: {{claim: sub, issuers: ["https://partner.example.net"], audiences: [shop], jwks: {{inline: "{{}}"}}}}
  overrides:
    exclusions: [{{ruleIds: ["942100"], paths: [/search], comment: one}}]
"#
            )
        };
        let access = "accessControl: {rules: [{name: admin, paths: [\"/admin/*\"], require: [{claim: role, values: [admin]}]}]}";
        for (text, kind) in [
            (input(access), ReportKind::NotTranslated),
            (input(""), ReportKind::Note),
        ] {
            let (docs, report) = migrated(&text);
            let of = |item: &str| {
                report
                    .iter()
                    .find(|r| r.item == item)
                    .unwrap_or_else(|| panic!("{item} in {report:?}"))
            };
            let partner = of("spec.defaults.rateLimits[0].identity.jwt");
            assert_eq!(partner.kind, kind);
            assert!(partner.reason.contains("https://partner.example.net"));
            assert_eq!(
                of("spec.defaults.csrf.exemptPaths[0]").kind,
                ReportKind::Note
            );
            let spec = &docs[0]["spec"];
            assert_eq!(
                spec["defaults"]["exclusions"][0]["name"],
                spec["overrides"]["exclusions"][0]["name"]
            );
        }
    }
}
