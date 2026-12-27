//! `fastwaf tune`: proposes exclusions from the requests that signature rules refused, or would
//! have refused in monitor mode, as the audit log records them.
//!
//! An attacker writes to the same log, so a proposal needs several clients, and requests of a
//! client that looks like a scanner do not count. Nothing is applied: a person reviews the text.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use fastwaf_core::inventory::{ID, NAME};
use fastwaf_core::shape::is_identifier;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams, LogParams};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::io::AsyncBufReadExt;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::explain::{exclusion_field, parse_audit_line, yaml_str};
use crate::mcp::cluster::{ClusterOptions, api_error, client};
use crate::tooling::{printable, printable_json};
use crate::watch::{PODS, running};

/// Refused requests that are kept.
const MAX_REFUSED: usize = 500_000;
/// Findings of one request that are read.
const MAX_FINDINGS: usize = 256;
/// The audit log cuts paths at this length.
const CUT_PATH: usize = 256;
/// Places where a client was refused that make it a scanner.
const SCANNER_PLACES: usize = 10;
/// Different names at one position of a path that make the position a parameter.
const MANY_NAMES: usize = 8;

/// Output of `fastwaf tune`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// One paragraph per proposal.
    Text,
    /// The exclusions of each policy, ready to review.
    Yaml,
    /// Everything as one document.
    Json,
}

/// `fastwaf tune` flags.
#[derive(Debug, Clone, Args)]
pub struct TuneArgs {
    /// Files with audit lines, `-` for standard input. Without files the logs of the pods are read.
    pub files: Vec<PathBuf>,
    /// Only this policy, `<namespace>/<name>`.
    #[arg(long)]
    pub policy: Option<String>,
    /// Clients (addresses) that a proposal needs.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..))]
    pub min_clients: u32,
    /// Only log lines of the last hours.
    #[arg(long, value_name = "HOURS", conflicts_with = "files", value_parser = clap::value_parser!(u32).range(1..=8760))]
    pub since_hours: Option<u32>,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "text")]
    pub output: Output,
    /// Kubeconfig file (default: `KUBECONFIG`, `~/.kube/config`, then the in-cluster account).
    #[arg(long)]
    pub kubeconfig: Option<PathBuf>,
    /// Kubeconfig context (default: the current context).
    #[arg(long)]
    pub context: Option<String>,
    /// Namespace FastWAF is installed in.
    #[arg(long, short = 'n', default_value = "fastwaf-system")]
    pub fastwaf_namespace: String,
}

/// Where a request went.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Place {
    /// An operation of the OpenAPI document.
    Operation(String),
    /// A path; `{id}` and `{name}` stand for one segment.
    Path(String),
}

impl Place {
    fn text(&self) -> &str {
        match self {
            Place::Operation(s) | Place::Path(s) => s,
        }
    }
}

/// A finding that added to the score.
#[derive(Debug)]
struct Hit {
    rule: String,
    /// `None` when no exclusion can name the place of the match.
    field: Option<String>,
    score: u64,
}

/// A request that signature rules refused.
#[derive(Debug)]
struct Refused {
    policy: String,
    place: Place,
    client: String,
    hits: Vec<Hit>,
    threshold: u64,
    /// The audit line leaves findings out.
    cut: bool,
}

/// One proposed exclusion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    /// The policy that decided.
    pub policy: String,
    /// The operation or the path.
    pub place: Place,
    /// The field, as in `exclusions[].fields`.
    pub field: String,
    /// The rules that matched there.
    pub rules: BTreeSet<String>,
    /// Refused requests.
    pub requests: usize,
    /// Different clients of these requests.
    pub clients: usize,
}

/// What `fastwaf tune` found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Proposals, the one with most clients first.
    pub proposals: Vec<Proposal>,
    /// Requests that signature rules refused.
    pub refused: usize,
    /// Of these, requests of clients that look like scanners.
    pub scanners: usize,
    /// Refused requests that would pass with all the proposals.
    pub would_pass: usize,
    /// Rule and field pairs that too few clients sent.
    pub too_few_clients: usize,
}

/// Collects audit lines.
#[derive(Debug, Default)]
pub struct Collector {
    refused: Vec<Refused>,
    seen: HashSet<String>,
    /// Clients that a virtual patch refused.
    attackers: HashSet<String>,
    decisions: usize,
    full: bool,
}

fn place(event: &Value) -> Option<Place> {
    let text = |p| event.pointer(p).and_then(Value::as_str);
    if let Some(op) = text("/request/operationId") {
        return Some(Place::Operation(op.to_owned()));
    }
    let path = text("/request/path").filter(|p| p.len() < CUT_PATH && !p.ends_with('*'))?;
    Some(Place::Path(
        path.split('/')
            .map(|s| if is_identifier(s) { ID } else { s })
            .collect::<Vec<_>>()
            .join("/"),
    ))
}

/// Array indexes of a body pointer become `*`.
fn any_index(field: String) -> String {
    if !field.starts_with("/body/") {
        return field;
    }
    field
        .split('/')
        .map(|s| {
            let index = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            if index { "*" } else { s }
        })
        .collect::<Vec<_>>()
        .join("/")
}

impl Collector {
    /// Reads one line; other lines than decisions are ignored.
    pub fn line(&mut self, line: &str) {
        if !line.contains("\"decision\"") {
            return;
        }
        let Ok(event) = parse_audit_line(line) else {
            return;
        };
        let e = Value::Object(event);
        let text = |p| e.pointer(p).and_then(Value::as_str);
        if let Some(id) = text("/requestId")
            && self.seen.len() < 2 * MAX_REFUSED
            && !self.seen.insert(id.to_owned())
        {
            return;
        }
        self.decisions += 1;
        if text("/decision/action") != Some("block") && text("/decision/wouldBe") != Some("block") {
            return;
        }
        let client = text("/request/clientIp").unwrap_or_default().to_owned();
        match text("/decision/reason") {
            Some("signature_score") => {}
            Some("virtual_patch") => {
                if self.attackers.len() < MAX_REFUSED {
                    self.attackers.insert(client);
                }
                return;
            }
            _ => return,
        }
        let (Some(policy), Some(place)) = (text("/policy/name"), place(&e)) else {
            return;
        };
        if self.refused.len() == MAX_REFUSED {
            self.full = true;
            return;
        }
        let flag = |f: &Value, k: &str| f.get(k).and_then(Value::as_bool).unwrap_or(false);
        let findings = e.get("findings").and_then(Value::as_array);
        let hits = findings
            .into_iter()
            .flatten()
            .take(MAX_FINDINGS)
            .filter(|f| flag(f, "counted") && f.get("excludedBy").is_none_or(Value::is_null))
            .map(|f| {
                let text = |k| f.get(k).and_then(Value::as_str);
                let rule = text("rule").unwrap_or_default();
                let field = text("field").filter(|f| !f.is_empty());
                let location = text("location").unwrap_or_default();
                Hit {
                    rule: fastwaf_rules::split_base(rule).unwrap_or(rule).to_owned(),
                    field: exclusion_field(location, field)
                        .filter(|_| !rule.is_empty() && text("kind") != Some("openapi"))
                        .map(any_index),
                    score: f.get("score").and_then(Value::as_u64).unwrap_or(0),
                }
            })
            .collect();
        self.refused.push(Refused {
            policy: policy.to_owned(),
            place,
            client,
            hits,
            threshold: e
                .pointer("/decision/threshold")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cut: flag(&e, "detailTruncated") || findings.is_some_and(|f| f.len() > MAX_FINDINGS),
        });
    }

    /// A position of a path with many different names is a parameter.
    fn name_segments(&mut self) {
        let mut names: HashMap<(String, usize, String), BTreeSet<String>> = HashMap::new();
        let wild = |path: &str, at: usize| {
            path.split('/')
                .enumerate()
                .map(|(i, s)| if i == at { NAME } else { s })
                .collect::<Vec<_>>()
                .join("/")
        };
        // From the end: `/shops/{name}/items` is found after `/shops/a/items/{name}`.
        for back in 0..16 {
            names.clear();
            let at = |path: &str| {
                path.split('/')
                    .count()
                    .checked_sub(back + 1)
                    .filter(|i| *i > 0)
            };
            for r in &self.refused {
                if let Place::Path(p) = &r.place
                    && let Some(i) = at(p)
                    && let Some(s) = p.split('/').nth(i).filter(|s| !s.is_empty() && *s != ID)
                {
                    let set = names.entry((r.policy.clone(), i, wild(p, i))).or_default();
                    if set.len() < MANY_NAMES {
                        set.insert(s.to_owned());
                    }
                }
            }
            for r in &mut self.refused {
                if let Place::Path(p) = &mut r.place
                    && let Some(i) = at(p)
                    && p.split('/')
                        .nth(i)
                        .is_some_and(|s| !s.is_empty() && s != ID)
                {
                    let w = wild(p, i);
                    let key = (r.policy.clone(), i, w);
                    if names.get(&key).is_some_and(|n| n.len() == MANY_NAMES) {
                        *p = key.2;
                    }
                }
            }
        }
    }

    /// The proposals.
    pub fn report(mut self, policy: Option<&str>, min_clients: usize) -> Report {
        self.name_segments();
        let mut places: HashMap<&str, HashSet<(&str, &Place)>> = HashMap::new();
        for r in &self.refused {
            places
                .entry(&r.client)
                .or_default()
                .insert((&r.policy, &r.place));
        }
        let scanner = |client: &str| {
            !client.is_empty()
                && (self.attackers.contains(client)
                    || places
                        .get(client)
                        .is_some_and(|p| p.len() >= SCANNER_PLACES))
        };
        let of_policy = || {
            self.refused
                .iter()
                .filter(|r| policy.is_none_or(|p| p == r.policy))
        };

        type Target<'a> = (&'a str, &'a Place, &'a str);
        let mut by_rule: BTreeMap<(Target<'_>, &str), HashSet<&str>> = BTreeMap::new();
        for r in of_policy().filter(|r| !scanner(&r.client)) {
            for h in &r.hits {
                if let Some(f) = &h.field {
                    by_rule
                        .entry(((&r.policy, &r.place, f), &h.rule))
                        .or_default()
                        .insert(&r.client);
                }
            }
        }
        let pairs = by_rule.len();
        by_rule.retain(|_, clients| clients.len() >= min_clients);
        let mut report = Report {
            too_few_clients: pairs - by_rule.len(),
            ..Report::default()
        };
        let mut found: BTreeMap<Target<'_>, (BTreeSet<String>, usize, HashSet<&str>)> =
            BTreeMap::new();
        for (target, rule) in by_rule.keys() {
            found
                .entry(*target)
                .or_default()
                .0
                .insert((*rule).to_owned());
        }
        for r in of_policy() {
            report.refused += 1;
            if scanner(&r.client) {
                report.scanners += 1;
                continue;
            }
            let mut left = 0;
            let mut counted: HashSet<&str> = HashSet::new();
            for h in &r.hits {
                let target = h
                    .field
                    .as_deref()
                    .and_then(|f| Some((f, found.get_mut(&(r.policy.as_str(), &r.place, f))?)))
                    .filter(|(_, p)| p.0.contains(&h.rule));
                match target {
                    None => left += h.score,
                    Some((f, p)) => {
                        if counted.insert(f) {
                            p.1 += 1;
                            p.2.insert(&r.client);
                        }
                    }
                }
            }
            if !counted.is_empty() && !r.cut && left < r.threshold {
                report.would_pass += 1;
            }
        }
        report.proposals = found
            .into_iter()
            .map(
                |((policy, place, field), (rules, requests, clients))| Proposal {
                    policy: policy.to_owned(),
                    place: place.clone(),
                    field: field.to_owned(),
                    rules,
                    requests,
                    clients: clients.len(),
                },
            )
            .collect();
        report
            .proposals
            .sort_by_key(|p| std::cmp::Reverse((p.clients, p.requests)));
        report
    }
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// The exclusions of each policy as YAML documents.
pub fn yaml(report: &Report) -> String {
    let mut policies: BTreeMap<&str, Vec<&Proposal>> = BTreeMap::new();
    for p in &report.proposals {
        policies.entry(&p.policy).or_default().push(p);
    }
    let mut out = String::new();
    for (policy, list) in policies {
        out.push_str(&format!("---\n# Add to policy {}\n", printable(policy)));
        out.push_str("spec:\n  defaults:\n    exclusions:\n");
        for p in list {
            let comment = format!(
                "<why {} is legitimate here>; {} from {}",
                p.field,
                plural(p.requests, "refused request"),
                plural(p.clients, "client")
            );
            let rules: Vec<String> = p.rules.iter().map(|r| yaml_str(r)).collect();
            let (key, place) = match &p.place {
                Place::Operation(o) => ("operations", o),
                Place::Path(o) => ("paths", o),
            };
            out.push_str(&format!(
                "      - comment: {}\n        ruleIds: [{}]\n        {key}: [{}]\n        fields: [{}]\n",
                printable_json(yaml_str(&comment)),
                printable_json(rules.join(", ")),
                printable_json(yaml_str(place)),
                printable_json(yaml_str(&p.field)),
            ));
        }
    }
    out
}

fn text(r: &Report) -> String {
    let mut out = String::new();
    for p in &r.proposals {
        let rules: Vec<&str> = p.rules.iter().map(String::as_str).collect();
        out.push_str(&format!(
            "{}  {}  {}\n  rules {}: {} from {}\n",
            printable(&p.policy),
            printable(p.place.text()),
            printable(&p.field),
            printable(&rules.join(", ")),
            plural(p.requests, "request"),
            plural(p.clients, "client"),
        ));
    }
    if !r.proposals.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "{} refused by signature rules, {} of them from clients that look like scanners.\n",
        plural(r.refused, "request"),
        r.scanners
    ));
    if r.proposals.is_empty() {
        out.push_str("Nothing to propose.\n");
    } else {
        out.push_str(&format!(
            "{} would pass with {}. Print them with -o yaml and check each field first.\n",
            r.would_pass,
            plural(r.proposals.len(), "exclusion")
        ));
    }
    if r.too_few_clients > 0 {
        out.push_str(&format!(
            "Left out: {} that too few clients sent (--min-clients).\n",
            plural(r.too_few_clients, "match").replace("matchs", "matches")
        ));
    }
    out
}

fn from_file(path: &Path, all: &mut Collector) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut input: Box<dyn BufRead> = if path == Path::new("-") {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(std::io::BufReader::new(
            std::fs::File::open(path).map_err(fail)?,
        ))
    };
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line).map_err(fail)? == 0 {
            return Ok(());
        }
        all.line(&String::from_utf8_lossy(&line));
    }
}

/// The container that writes the audit log.
fn container(pod: &Pod) -> Option<String> {
    let all = &pod.spec.as_ref()?.containers;
    all.iter()
        .find(|c| c.name == "dataplane" || c.name == "proxy")
        .map(|c| c.name.clone())
}

async fn from_cluster(args: &TuneArgs, all: &mut Collector) -> Result<(), String> {
    let client = client(&ClusterOptions {
        kubeconfig: args.kubeconfig.clone(),
        context: args.context.clone(),
        namespace: args.fastwaf_namespace.clone(),
        ..ClusterOptions::default()
    })
    .await?;
    let pods: Api<Pod> = Api::namespaced(client, &args.fastwaf_namespace);
    let found = pods
        .list(&ListParams::default().labels(PODS))
        .await
        .map_err(|e| api_error("list pods", e).to_string())?;
    let mut read = 0;
    let mut last = format!(
        "no running FastWAF pods in namespace {}; set --fastwaf-namespace",
        args.fastwaf_namespace
    );
    for pod in &found.items {
        let Some(name) = running(pod) else { continue };
        let params = LogParams {
            container: container(pod),
            since_seconds: args.since_hours.map(|h| i64::from(h) * 3600),
            ..LogParams::default()
        };
        let one = async {
            let stream = pods
                .log_stream(&name, &params)
                .await
                .map_err(|e| api_error("read the log", e).to_string())?;
            let mut stream = stream.compat();
            let mut line = Vec::new();
            loop {
                line.clear();
                match stream.read_until(b'\n', &mut line).await {
                    Ok(0) => return Ok(()),
                    Ok(_) => all.line(&String::from_utf8_lossy(&line)),
                    Err(e) => return Err(format!("connection lost: {e}")),
                }
            }
        };
        match one.await {
            Ok(()) => read += 1,
            Err(e) => {
                last = format!("{name}: {e}");
                eprintln!("{}", printable(&last));
            }
        }
    }
    if read == 0 { Err(last) } else { Ok(()) }
}

/// Runs `fastwaf tune`: exit 0 with or without proposals, 1 when nothing could be read, 2 for an
/// input error.
pub fn run_tune(args: &TuneArgs) -> ExitCode {
    let mut all = Collector::default();
    if args.files.is_empty() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let result = match runtime {
            Ok(r) => r.block_on(from_cluster(args, &mut all)),
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = result {
            eprintln!("tune: {}", printable(&e));
            return ExitCode::FAILURE;
        }
    }
    for f in &args.files {
        if let Err(e) = from_file(f, &mut all) {
            eprintln!("tune: {}", printable(&e));
            return ExitCode::from(2);
        }
    }
    if all.decisions == 0 {
        eprintln!("tune: no decisions in the input");
    }
    if all.full {
        eprintln!("tune: only the first {MAX_REFUSED} refused requests were read");
    }
    let min = usize::try_from(args.min_clients).unwrap_or(usize::MAX);
    let report = all.report(args.policy.as_deref(), min);
    match args.output {
        Output::Text => print!("{}", text(&report)),
        Output::Yaml => print!("{}", yaml(&report)),
        Output::Json => {
            let mut doc: Map<String, Value> = match serde_json::to_value(&report) {
                Ok(Value::Object(m)) => m,
                _ => Map::new(),
            };
            doc.insert("minClients".into(), json!(args.min_clients));
            println!("{}", printable_json(Value::Object(doc).to_string()));
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(n: usize, client: &str, path: &str, findings: &Value) -> String {
        json!({"level": "INFO", "target": "audit", "fields": {
            "schema": 1, "event": "fastwaf.decision", "requestId": format!("r{n}"),
            "policy": {"name": "shop/orders"},
            "request": {"method": "POST", "path": path, "clientIp": client},
            "decision": {"action": "log", "wouldBe": "block", "reason": "signature_score",
                         "score": 10, "threshold": 5},
            "findings": findings}})
        .to_string()
    }

    fn hit(rule: &str, field: &str) -> Value {
        json!({"kind": "signature", "rule": rule, "score": 5, "counted": true,
               "location": "body", "field": field})
    }

    #[test]
    fn several_clients_make_one_narrow_exclusion() {
        let mut c = Collector::default();
        for n in 0..4 {
            let path = format!("/api/orders/{}/notes", 100 + n);
            let f = json!([
                hit("942100", &format!("/items/{n}/note")),
                hit("942190", "/items/0/note")
            ]);
            let l = line(n, &format!("198.51.100.{n}"), &path, &f);
            c.line(&l);
            c.line(&l);
            c.line(&format!("dataplane-1 {l}"));
        }
        c.line("not an audit line");
        let r = c.report(None, 3);
        assert_eq!(r.refused, 4);
        assert_eq!(r.would_pass, 4);
        assert_eq!(r.proposals.len(), 1);
        let p = &r.proposals[0];
        assert_eq!(p.place, Place::Path("/api/orders/{id}/notes".into()));
        assert_eq!(p.field, "/body/items/*/note");
        assert_eq!((p.requests, p.clients), (4, 4));
        let y = yaml(&r);
        assert!(y.contains(r#"ruleIds: ["942100", "942190"]"#), "{y}");
        assert!(y.contains(r#"paths: ["/api/orders/{id}/notes"]"#), "{y}");
    }

    #[test]
    fn scanners_and_single_clients_do_not_count() {
        let mut c = Collector::default();
        for n in 0..12 {
            for client in 1..4 {
                c.line(&line(
                    n * 10 + client,
                    &format!("203.0.113.{client}"),
                    &format!("/p{n}/x{n}"),
                    &json!([hit("942100", "/q")]),
                ));
            }
        }
        c.line(&line(
            900,
            "198.51.100.1",
            "/p1/x1",
            &json!([hit("942100", "/q")]),
        ));
        let r = c.report(None, 3);
        assert_eq!((r.refused, r.scanners), (37, 36));
        assert_eq!(r.too_few_clients, 1);
        assert!(r.proposals.is_empty());
    }

    #[test]
    fn a_client_that_a_virtual_patch_refused_does_not_count() {
        let mut c = Collector::default();
        for n in 1..4 {
            let client = format!("203.0.113.{n}");
            c.line(&line(n, &client, "/a", &json!([hit("942100", "/q")])));
        }
        let patched =
            line(9, "203.0.113.1", "/a", &json!([])).replace("signature_score", "virtual_patch");
        c.line(&patched);
        assert!(c.report(None, 3).proposals.is_empty());
    }

    #[test]
    fn many_names_at_one_position_are_a_parameter() {
        let mut c = Collector::default();
        for n in 0..9_u8 {
            let word = char::from(b'a' + n).to_string().repeat(4);
            c.line(&line(
                n.into(),
                &format!("198.51.100.{n}"),
                &format!("/blog/{word}/comment"),
                &json!([hit("941100", "/text")]),
            ));
        }
        let r = c.report(None, 3);
        assert_eq!(r.proposals.len(), 1);
        assert_eq!(
            r.proposals[0].place,
            Place::Path("/blog/{name}/comment".into())
        );
    }

    #[test]
    fn a_match_that_stays_still_refuses() {
        let mut c = Collector::default();
        for n in 0..3 {
            let other = json!({"kind": "signature", "rule": "920100", "score": 5, "counted": true,
                               "location": "method"});
            let f = json!([hit("942100", "/q"), other]);
            c.line(&line(n, &format!("198.51.100.{n}"), "/a", &f));
        }
        let r = c.report(None, 3);
        assert_eq!((r.proposals.len(), r.would_pass), (1, 0));
    }

    #[test]
    fn text_from_the_log_cannot_leave_its_place() {
        let mut c = Collector::default();
        for n in 0..3 {
            c.line(&line(
                n,
                &format!("198.51.100.{n}"),
                "/a\"\nx: y\u{1b}[2J",
                &json!([hit("942100", "/q\n- b\u{202e}")]),
            ));
        }
        let r = c.report(None, 3);
        for out in [yaml(&r), text(&r)] {
            assert!(!out.contains(['\u{1b}', '\u{202e}']), "{out}");
            assert!(!out.contains("\nx:") && !out.contains("\n- b"), "{out}");
        }
    }
}
