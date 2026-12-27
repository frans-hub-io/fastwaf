//! `fastwaf apis`: the endpoints that `apiDiscovery` recorded, from every pod that inspects
//! traffic, as a table, as JSON or as a draft of an OpenAPI document.
//!
//! It reads the pods as [`crate::watch`] does and needs the same rights.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, ValueEnum};
use fastwaf_core::inventory::{ID, Inventory, Listed, Listing, NAME};
use fastwaf_core::shape::{Shape, TextFormat};
use fastwaf_dataplane::live;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::mcp::cluster::{ClusterOptions, api_error, client};
use crate::tooling::printable;
use crate::watch::{PODS, running};

/// The largest answer accepted from a pod.
const MAX_ANSWER: u64 = 64 * 1024 * 1024;
/// How long a pod may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Output of `fastwaf apis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// One line per endpoint.
    Table,
    /// Everything that was recorded; `--add` reads it.
    Json,
    /// An OpenAPI 3.1 document in JSON, for one route.
    Openapi,
}

/// Where to read recorded lists.
#[derive(Debug, Clone, Args)]
pub struct SourceArgs {
    /// Also counts an earlier `-o json` output (repeatable).
    #[arg(long, value_name = "FILE")]
    pub add: Vec<PathBuf>,
    /// Only reads the files of `--add`, not the cluster.
    #[arg(long, requires = "add")]
    pub offline: bool,
    /// Kubeconfig file (default: `KUBECONFIG`, `~/.kube/config`, then the in-cluster account).
    #[arg(long)]
    pub kubeconfig: Option<PathBuf>,
    /// Kubeconfig context (default: the current context).
    #[arg(long)]
    pub context: Option<String>,
    /// Namespace FastWAF is installed in.
    #[arg(long, short = 'n', default_value = "fastwaf-system")]
    pub fastwaf_namespace: String,
    /// Port of the live view in the pods.
    #[arg(long, default_value_t = fastwaf_dataplane::live::PORT)]
    pub port: u16,
}

/// `fastwaf apis` flags.
#[derive(Debug, Clone, Args)]
pub struct ApisArgs {
    /// Only routes whose reference contains this, such as `httproute/shop/`.
    #[arg(long)]
    pub route: Option<String>,
    /// Only endpoints with requests that the policy's OpenAPI documents do not describe.
    #[arg(long)]
    pub undocumented: bool,
    /// Only endpoints that answered requests without credentials with a status below 400.
    #[arg(long)]
    pub open: bool,
    /// Output format.
    #[arg(long, short, value_enum, default_value = "table")]
    pub output: Output,
    /// Where to read.
    #[command(flatten)]
    pub source: SourceArgs,
}

async fn fetch<T: DeserializeOwned, S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    path: &str,
) -> Result<T, String> {
    let head = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
    io.write_all(head.as_bytes())
        .await
        .map_err(|e| format!("not reachable: {e}"))?;
    let mut raw = Vec::new();
    (&mut io)
        .take(MAX_ANSWER)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("connection lost: {e}"))?;
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no answer")?;
    let status = raw.split(|b| *b == b' ').nth(1).unwrap_or_default();
    match status {
        b"200" => {
            serde_json::from_slice(&raw[end + 4..]).map_err(|_| "the answer is cut off".into())
        }
        b"404" => Err("an older FastWAF, which does not record this".into()),
        s => Err(format!(
            "answered {}",
            printable(&String::from_utf8_lossy(s))
        )),
    }
}

/// Reads `path` from every pod, and first the files of `--add`.
pub(crate) async fn read_all<T: DeserializeOwned>(
    args: &SourceArgs,
    path: &str,
    mut add: impl FnMut(T),
) -> Result<(), String> {
    for f in &args.add {
        let at = |e: String| format!("{}: {e}", f.display());
        let text = std::fs::read(f).map_err(|e| at(e.to_string()))?;
        add(serde_json::from_slice(&text).map_err(|e| at(e.to_string()))?);
    }
    if args.offline {
        return Ok(());
    }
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
    let found: Vec<String> = found.items.iter().filter_map(running).collect();
    if found.is_empty() {
        return Err(format!(
            "no running FastWAF pods in namespace {}; set --fastwaf-namespace",
            args.fastwaf_namespace
        ));
    }
    let mut read = 0;
    for pod in &found {
        let one = async {
            let mut forward = pods
                .portforward(pod, &[args.port])
                .await
                .map_err(|e| api_error("port-forward", e).to_string())?;
            let io = forward
                .take_stream(args.port)
                .ok_or("the port could not be forwarded")?;
            fetch(io, path).await
        };
        match tokio::time::timeout(TIMEOUT, one)
            .await
            .unwrap_or_else(|_| Err("no answer".into()))
        {
            Ok(l) => {
                add(l);
                read += 1;
            }
            Err(e) => eprintln!("{}: {}", printable(pod), printable(&e)),
        }
    }
    if read == 0 {
        return Err("no pod could be read".into());
    }
    Ok(())
}

fn is_open(e: &Listed) -> bool {
    e.endpoint.credentials.contains_key("none") && e.endpoint.statuses.keys().any(|s| *s < 400)
}

fn select(l: Listing, args: &ApisArgs) -> Listing {
    let endpoints = l
        .endpoints
        .into_iter()
        .filter(|e| args.route.as_ref().is_none_or(|r| e.route.contains(r)))
        .filter(|e| !args.undocumented || e.endpoint.undocumented.is_some_and(|n| n > 0))
        .filter(|e| !args.open || is_open(e))
        .collect();
    Listing {
        endpoints,
        hosts: l.hosts,
        dropped: l.dropped,
    }
}

fn table(l: &Listing) -> String {
    let counts = |m: Vec<(String, u64)>| {
        m.into_iter()
            .map(|(k, n)| format!("{k}:{n}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut rows = vec![
        [
            "METHOD",
            "PATH",
            "REQUESTS",
            "STATUSES",
            "CREDENTIALS",
            "SPEC",
            "LAST SEEN",
            "ROUTE",
        ]
        .map(str::to_owned),
    ];
    for e in &l.endpoints {
        let s = &e.endpoint;
        let at = i64::try_from(s.last_seen_ms).unwrap_or(0);
        rows.push([
            printable(&e.method).into_owned(),
            printable(&e.path).into_owned(),
            s.requests.to_string(),
            counts(
                s.statuses
                    .iter()
                    .map(|(k, n)| (k.to_string(), *n))
                    .collect(),
            ),
            printable(&counts(s.credentials.clone().into_iter().collect())).into_owned(),
            match s.undocumented {
                None => "-".to_owned(),
                Some(0) => "yes".to_owned(),
                Some(n) if n == s.requests => "no".to_owned(),
                Some(_) => "partly".to_owned(),
            },
            chrono::DateTime::from_timestamp_millis(at)
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default(),
            printable(&e.route).into_owned(),
        ]);
    }
    let width = |c: usize| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..7).map(width).collect();
    let mut out = String::new();
    for r in &rows {
        for (cell, w) in r.iter().zip(&widths) {
            out.push_str(&format!("{cell:<w$}  "));
        }
        out.push_str(&r[7]);
        out.push('\n');
    }
    out
}

/// The JSON Schema of a shape. A member is required when every object had it.
fn schema(s: &Shape) -> Value {
    let mut types = Vec::new();
    for (n, t) in [
        (s.objects, "object"),
        (s.arrays, "array"),
        (s.strings, "string"),
        (s.numbers, "number"),
        (if s.numbers == 0 { s.integers } else { 0 }, "integer"),
        (s.booleans, "boolean"),
        (s.nulls, "null"),
    ] {
        if n > 0 {
            types.push(t);
        }
    }
    let mut out = Map::new();
    match types.as_slice() {
        [] => {}
        [t] => drop(out.insert("type".into(), json!(t))),
        _ => drop(out.insert("type".into(), json!(types))),
    }
    let format = match s.format {
        Some(TextFormat::Uuid) => Some("uuid"),
        Some(TextFormat::Email) => Some("email"),
        Some(TextFormat::Date) => Some("date"),
        Some(TextFormat::DateTime) => Some("date-time"),
        Some(TextFormat::Plain) | None => None,
    };
    if let Some(f) = format {
        out.insert("format".into(), json!(f));
    }
    if let Some(i) = &s.items {
        out.insert("items".into(), schema(i));
    }
    if !s.members.is_empty() {
        let members: Map<String, Value> = s
            .members
            .iter()
            .map(|(k, m)| (k.clone(), schema(m)))
            .collect();
        out.insert("properties".into(), members.into());
        let required: Vec<&String> = s
            .members
            .iter()
            .filter(|(_, m)| m.seen() == s.objects)
            .map(|(k, _)| k)
            .collect();
        if !required.is_empty() {
            out.insert("required".into(), json!(required));
        }
    }
    if let Some(o) = &s.other {
        out.insert("additionalProperties".into(), schema(o));
    }
    out.into()
}

/// The path with a name for each parameter, and the names.
fn name_parameters(path: &str) -> (String, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut before = "";
    let mut out = String::new();
    for s in path.split('/').skip(1) {
        out.push('/');
        if s != ID && s != NAME {
            before = s;
            out.push_str(s);
            continue;
        }
        let mut base: String = before.chars().filter(char::is_ascii_alphanumeric).collect();
        base.push_str(if s == ID { "Id" } else { "Name" });
        let mut name = base.clone();
        let mut n = 2;
        while names.contains(&name) {
            name = format!("{base}{n}");
            n += 1;
        }
        out.push_str(&format!("{{{name}}}"));
        names.push(name);
    }
    (out, names)
}

/// A draft of the OpenAPI document of one route.
fn openapi(l: &Listing) -> Result<Value, String> {
    let mut routes: Vec<&str> = l.endpoints.iter().map(|e| e.route.as_str()).collect();
    routes.dedup();
    let route = match routes.as_slice() {
        [] => return Err("no endpoints were recorded".into()),
        [r] => *r,
        many => {
            return Err(format!(
                "a document describes one route; choose one with --route: {}",
                many.join(", ")
            ));
        }
    };
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for e in &l.endpoints {
        let s = &e.endpoint;
        if s.statuses.keys().all(|s| *s >= 400) {
            continue;
        }
        let (path, names) = name_parameters(&e.path);
        let mut parameters: Vec<Value> = names
            .iter()
            .map(|n| json!({"name": n, "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        for (n, q) in &s.query {
            // One value or a list of them cannot be told apart by what was seen.
            parameters.push(json!({"name": n, "in": "query", "schema": schema(q)}));
        }
        let answers: Map<String, Value> =
            s.answers.iter().map(|a| (a.clone(), json!({}))).collect();
        let responses: Map<String, Value> = s
            .statuses
            .keys()
            .map(|c| {
                let mut r = json!({"description": "Seen in traffic"});
                if (200..300).contains(c) && !answers.is_empty() {
                    r["content"] = answers.clone().into();
                }
                (c.to_string(), r)
            })
            .collect();
        let mut op = json!({"responses": responses});
        if !parameters.is_empty() {
            op["parameters"] = parameters.into();
        }
        if !s.bodies.is_empty() {
            let content: Map<String, Value> = s
                .bodies
                .iter()
                .map(|(m, b)| (m.clone(), json!({"schema": schema(b)})))
                .collect();
            op["requestBody"] = json!({"content": content});
        }
        paths
            .entry(path)
            .or_default()
            .insert(e.method.to_ascii_lowercase(), op);
    }
    if paths.is_empty() {
        return Err("no endpoint answered with a status below 400".into());
    }
    Ok(json!({
        "openapi": "3.1.0",
        "info": {
            "title": route,
            "version": "0.0.0",
            "description": "Draft made from traffic by FastWAF. Review it before use.",
        },
        "paths": paths,
    }))
}

async fn run(args: &ApisArgs) -> Result<String, String> {
    let mut all = Inventory::default();
    read_all(&args.source, live::APIS_PATH, |l| all.extend(l)).await?;
    let l = select(all.listing(), args);
    if l.dropped > 0 {
        eprintln!(
            "{} requests are missing: the pods had no room for more endpoints",
            l.dropped
        );
    }
    let pretty = |v: &Value| {
        serde_json::to_string_pretty(v).map(|t| crate::tooling::printable_json(t) + "\n")
    };
    match args.output {
        Output::Table if l.endpoints.is_empty() => {
            eprintln!(
                "no endpoints; does a policy have apiDiscovery, and was there traffic since the pods started?"
            );
            Ok(String::new())
        }
        Output::Table => Ok(table(&l)),
        Output::Json => serde_json::to_value(&l)
            .and_then(|v| pretty(&v))
            .map_err(|e| e.to_string()),
        Output::Openapi => pretty(&openapi(&l)?).map_err(|e| e.to_string()),
    }
}

/// Runs `fastwaf apis`: exit 0, 1 when nothing can be read or the document cannot be made.
pub fn run_apis(args: &ApisArgs) -> ExitCode {
    print(run(args))
}

/// Runs a command that reads the pods, and prints what it returns.
pub(crate) fn print(work: impl Future<Output = Result<String, String>>) -> ExitCode {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(work) {
        Ok(text) => {
            let _ = std::io::stdout().lock().write_all(text.as_bytes());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", printable(&e));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORDED: &str = r#"{"endpoints": [
      {"route": "httproute/shop/api", "hosts": ["shop.example.com"], "method": "GET", "path": "/users/{id}/orders/{id}",
       "seen": {"requests": 4, "firstSeenMs": 1, "lastSeenMs": 1798000000000, "statuses": {"200": 3, "404": 1},
         "credentials": {"none": 4}, "undocumented": 4, "query": {"page": {"integers": 2}}, "answers": ["application/json"]}},
      {"route": "httproute/shop/api", "hosts": [], "method": "POST", "path": "/users",
       "seen": {"requests": 2, "firstSeenMs": 1, "lastSeenMs": 1, "statuses": {"201": 2}, "credentials": {"bearer": 2},
         "undocumented": 0, "bodies": {"application/json": {"objects": 2, "members": {
            "name": {"strings": 2, "format": "plain"}, "age": {"integers": 1, "nulls": 1}, "mail": {"strings": 1, "format": "email"}}}}}}
    ]}"#;

    fn args(more: &[&str]) -> ApisArgs {
        #[derive(clap::Parser)]
        struct P {
            #[command(flatten)]
            a: ApisArgs,
        }
        <P as clap::Parser>::parse_from([&["apis"], more].concat()).a
    }

    fn listing(more: &[&str]) -> Listing {
        let mut i = Inventory::default();
        i.extend(serde_json::from_str(RECORDED).unwrap());
        select(i.listing(), &args(more))
    }

    #[test]
    fn the_table_names_what_is_open_and_undocumented() {
        let t = table(&listing(&[]));
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("POST    /users "), "{t}");
        assert!(
            lines[2].contains("200:3,404:1") && lines[2].contains("none:4  "),
            "{t}"
        );
        for flag in ["--open", "--undocumented"] {
            let l = listing(&[flag]);
            assert_eq!(l.endpoints.len(), 1, "{flag}");
            assert_eq!(l.endpoints[0].method, "GET");
        }
        assert!(
            listing(&["--route", "httproute/other/"])
                .endpoints
                .is_empty()
        );
    }

    #[test]
    fn the_draft_is_a_document_fastwaf_accepts() {
        let doc = openapi(&listing(&[])).unwrap();
        let get = &doc["paths"]["/users/{usersId}/orders/{ordersId}"]["get"];
        assert_eq!(get["parameters"][2]["schema"], json!({"type": "integer"}));
        let post = &doc["paths"]["/users"]["post"]["requestBody"]["content"]["application/json"];
        assert_eq!(
            post["schema"],
            json!({"type": "object", "required": ["age", "name"], "properties": {
                "age": {"type": ["integer", "null"]},
                "mail": {"type": "string", "format": "email"},
                "name": {"type": "string"}}})
        );
        let text = serde_json::to_vec(&doc).unwrap();
        let options = fastwaf_openapi::ImportOptions::new("draft");
        let r = fastwaf_openapi::import(&text, &options);
        assert!(r.is_ok(), "{:?}", r.err());
        let mut two = listing(&[]);
        two.endpoints[0].route = "httproute/shop/web".into();
        assert!(openapi(&two).unwrap_err().contains("--route"));
        assert!(openapi(&Listing::default()).is_err());
    }

    #[tokio::test]
    async fn a_pod_is_read_over_one_connection() {
        let body = RECORDED;
        let ask = |answer: String| async move {
            let (ours, mut theirs) = tokio::io::duplex(1 << 16);
            theirs.write_all(answer.as_bytes()).await.unwrap();
            theirs.shutdown().await.unwrap();
            let r = fetch::<Listing, _>(ours, live::APIS_PATH).await;
            let mut asked = vec![0; 9];
            theirs.read_exact(&mut asked).await.unwrap();
            assert_eq!(asked, b"GET /apis");
            r
        };
        let l = ask(format!("HTTP/1.0 200 OK\r\na: b\r\n\r\n{body}")).await;
        assert_eq!(l.unwrap().endpoints.len(), 2);
        assert!(
            ask(format!("HTTP/1.0 200 OK\r\n\r\n{}", &body[..99]))
                .await
                .is_err()
        );
        let old = ask("HTTP/1.0 404 Not Found\r\n\r\n".into()).await;
        assert!(old.unwrap_err().contains("older FastWAF"));
    }
}
