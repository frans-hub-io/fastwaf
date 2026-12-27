//! `fastwaf watch`: requests as they are decided, allowed ones included, from every pod that
//! inspects traffic.
//!
//! It connects to the live view of each pod ([`fastwaf_dataplane::live`]) through the
//! Kubernetes API, like `kubectl port-forward`, so the caller needs `list` on `pods` and
//! `create` on `pods/portforward` in the namespace FastWAF is installed in. Nothing is written
//! to the cluster. Events of different pods are printed as they arrive.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, ValueEnum};
use fastwaf_dataplane::live;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::mcp::cluster::{ClusterOptions, client};
use crate::tooling::printable;

/// Pods that inspect traffic.
pub(crate) const PODS: &str = "app.kubernetes.io/component in (dataplane, gateway-proxy)";
/// How often new pods are looked for.
const RESCAN: Duration = Duration::from_secs(5);
/// How soon a stream that ended is opened again.
const RETRY: Duration = Duration::from_secs(1);
/// A pod sends at least an empty line every ten seconds.
const SILENCE: Duration = Duration::from_secs(30);
/// The longest line accepted from a pod.
const MAX_LINE: u64 = 64 * 1024;

/// Output of `fastwaf watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// One readable line per request.
    Text,
    /// One JSON object per request, with the pod.
    Json,
}

/// `fastwaf watch` flags.
#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Only these decisions, comma-separated: `allow`, `tag`, `log`, `block`.
    #[arg(long, value_delimiter = ',', value_parser = ["allow", "tag", "log", "block"])]
    pub action: Vec<String>,
    /// Only this host.
    #[arg(long)]
    pub host: Option<String>,
    /// Only paths that start with this.
    #[arg(long)]
    pub path: Option<String>,
    /// Only requests bound to a route whose reference contains this, such as `httproute/shop/`.
    #[arg(long)]
    pub route: Option<String>,
    /// Only this client address.
    #[arg(long)]
    pub client: Option<std::net::IpAddr>,
    /// Only clients of these countries, comma-separated two-letter codes; `ZZ` when unknown.
    #[arg(long, value_delimiter = ',')]
    pub country: Vec<fastwaf_core::Country>,
    /// Only this request id.
    #[arg(long)]
    pub request_id: Option<String>,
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
    /// Port of the live view in the pods.
    #[arg(long, default_value_t = fastwaf_dataplane::live::PORT)]
    pub port: u16,
}

impl WatchArgs {
    /// The request target of the live view.
    fn target(&self) -> String {
        let mut q = Vec::new();
        let mut add = |k: &str, v: &str| q.push(format!("{k}={}", encode(v)));
        if !self.action.is_empty() {
            add("action", &self.action.join(","));
        }
        for (k, v) in [
            ("host", &self.host),
            ("path", &self.path),
            ("binding", &self.route),
            ("requestId", &self.request_id),
        ] {
            if let Some(v) = v {
                add(k, v);
            }
        }
        if let Some(c) = self.client {
            add("client", &c.to_string());
        }
        if !self.country.is_empty() {
            let all: Vec<String> = self.country.iter().map(ToString::to_string).collect();
            add("country", &all.join(","));
        }
        let path = fastwaf_dataplane::live::PATH;
        if q.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{}", q.join("&"))
        }
    }
}

fn encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// What a pod sent, or what happened to its connection.
#[derive(Debug, PartialEq, Eq)]
enum Item {
    /// The pod streams from now on.
    Started,
    Line(String),
    Ended(String),
}

/// Asks for the stream on a connection and hands over its lines until it ends; returns why.
async fn follow<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    target: &str,
    pod: &str,
    out: &mpsc::Sender<(String, Item)>,
) -> String {
    let head = format!("GET {target} HTTP/1.0\r\nHost: localhost\r\n\r\n");
    if let Err(e) = io.write_all(head.as_bytes()).await {
        return format!("the live view is not reachable: {e}");
    }
    let mut io = BufReader::new(io);
    let mut in_head = true;
    let mut status = None;
    loop {
        let mut raw = Vec::new();
        let mut limited = (&mut io).take(MAX_LINE);
        match tokio::time::timeout(SILENCE, limited.read_until(b'\n', &mut raw)).await {
            Err(_) => return "no answer".into(),
            Ok(Err(e)) => return format!("connection lost: {e}"),
            Ok(Ok(0)) if status.is_none() => {
                return "the pod has no live view (FastWAF older than 0.3.0?)".into();
            }
            Ok(Ok(0)) => return "the pod closed the connection".into(),
            Ok(Ok(_)) if raw.last() != Some(&b'\n') => return "the answer is cut off".into(),
            Ok(Ok(_)) => {}
        }
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end();
        if in_head {
            if status.is_none() {
                let code = line.split(' ').nth(1).unwrap_or_default();
                match code {
                    "200" => {}
                    "429" => return "too many watchers on this pod".into(),
                    other => return format!("the live view answered {}", printable(other)),
                }
                status = Some(());
            } else if line.is_empty() {
                in_head = false;
                if out.send((pod.to_owned(), Item::Started)).await.is_err() {
                    return String::new();
                }
            }
            continue;
        }
        if !line.is_empty()
            && out
                .send((pod.to_owned(), Item::Line(line.to_owned())))
                .await
                .is_err()
        {
            return String::new();
        }
    }
}

async fn follow_pod(
    pods: Api<Pod>,
    pod: String,
    port: u16,
    target: String,
    out: mpsc::Sender<(String, Item)>,
) {
    let why = match pods.portforward(&pod, &[port]).await {
        Err(e) => crate::mcp::cluster::api_error("port-forward", e).to_string(),
        Ok(mut forward) => match forward.take_stream(port) {
            Some(io) => follow(io, &target, &pod, &out).await,
            None => "the port could not be forwarded".into(),
        },
    };
    let _ = out.send((pod, Item::Ended(why))).await;
}

/// The fields a text line shows. Every one may be chosen by a client.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Shown {
    kind: String,
    at_ms: i64,
    request_id: Option<String>,
    listener: Option<String>,
    binding: Option<String>,
    policy: Option<String>,
    client_ip: Option<String>,
    country: Option<String>,
    asn: Option<u32>,
    method: String,
    host: String,
    path: String,
    action: String,
    would_be: Option<String>,
    status: Option<u16>,
    reason: String,
    score: u32,
    rules: Vec<String>,
    waf_micros: u64,
    lost: u64,
}

fn text(pod: &str, line: &str, color: bool) -> Option<String> {
    let e: Shown = serde_json::from_str(line).ok()?;
    if e.kind == live::GAP {
        return Some(format!(
            "-- {} events of {} not shown: more than the connection can carry; narrow the filter --",
            e.lost,
            printable(pod)
        ));
    }
    let at = chrono::DateTime::from_timestamp_millis(e.at_ms)
        .map(|t| t.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_default();
    let verdict = match e.status {
        Some(s) if e.kind == live::RESPONSE && e.action == "allow" => format!("answer {s}"),
        Some(s) => format!("{} {s}", e.action),
        None => e.action.clone(),
    };
    let (on, off) = match (color, e.action.as_str()) {
        (true, "block") => ("\x1b[31m", "\x1b[0m"),
        (true, "log") => ("\x1b[33m", "\x1b[0m"),
        (true, _) => ("\x1b[32m", "\x1b[0m"),
        _ => ("", ""),
    };
    let dash = |s: &str| {
        if s.is_empty() {
            "-".to_owned()
        } else {
            printable(s).into_owned()
        }
    };
    let mut client = printable(e.client_ip.as_deref().unwrap_or("-")).into_owned();
    let country = e.country.map(|c| printable(&c).into_owned());
    let place: Vec<String> = country
        .into_iter()
        .chain(e.asn.map(|n| format!("AS{n}")))
        .collect();
    if !place.is_empty() {
        client.push_str(&format!("({})", place.join(" ")));
    }
    let mut out = format!(
        "{at} {on}{:<10}{off} {} {} {}{}",
        printable(&verdict),
        client,
        dash(&e.method),
        match &e.listener {
            Some(l) => format!("listener={} ", printable(l)),
            None => printable(&e.host).into_owned(),
        },
        printable(&e.path),
    );
    if e.kind == "message" {
        out.push_str(" (message)");
    }
    let own = e.kind == live::RESPONSE && e.reason != "answered";
    if e.action != "allow" || own {
        out.push_str(&format!(" {}", printable(&e.reason)));
        if let Some(w) = e.would_be.as_deref().filter(|w| *w != e.action) {
            out.push_str(&format!(" would={}", printable(w)));
        }
        if e.score > 0 {
            out.push_str(&format!(" score={}", e.score));
        }
        if !e.rules.is_empty() {
            out.push_str(&format!(" rules={}", printable(&e.rules.join(","))));
        }
    }
    if let Some(b) = &e.binding {
        out.push_str(&format!(" route={}", printable(b)));
    }
    if let Some(p) = &e.policy {
        out.push_str(&format!(" policy={}", printable(p)));
    }
    if e.kind == "request" || e.kind == "message" {
        out.push_str(&format!(" {}us", e.waf_micros));
    }
    if let Some(id) = &e.request_id {
        out.push_str(&format!(" id={}", printable(id)));
    }
    Some(out)
}

fn json(pod: &str, line: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(line).ok()?;
    v.as_object_mut()?.insert("pod".into(), pod.into());
    serde_json::to_string(&v)
        .ok()
        .map(crate::tooling::printable_json)
}

pub(crate) fn running(pod: &Pod) -> Option<String> {
    let phase = pod.status.as_ref()?.phase.as_deref()?;
    (phase == "Running" && pod.metadata.deletion_timestamp.is_none())
        .then(|| pod.metadata.name.clone())
        .flatten()
}

async fn watch(args: &WatchArgs) -> Result<(), String> {
    let client = client(&ClusterOptions {
        kubeconfig: args.kubeconfig.clone(),
        context: args.context.clone(),
        namespace: args.fastwaf_namespace.clone(),
        ..ClusterOptions::default()
    })
    .await?;
    let pods: Api<Pod> = Api::namespaced(client, &args.fastwaf_namespace);
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (tx, mut rx) = mpsc::channel(1024);
    let target = args.target();
    // The reason a pod was last reported for, so that a retry does not repeat it; empty while
    // its stream is open.
    let mut told: HashMap<String, String> = HashMap::new();
    let mut following: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut scan = tokio::time::interval(RESCAN);
    let mut first = true;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = scan.tick() => {
                let found = match pods.list(&ListParams::default().labels(PODS)).await {
                    Ok(l) => l.items.iter().filter_map(running).collect::<Vec<_>>(),
                    Err(e) => {
                        let e = crate::mcp::cluster::api_error("list pods", e).to_string();
                        if first {
                            return Err(e);
                        }
                        eprintln!("{}", printable(&e));
                        continue;
                    }
                };
                if first && found.is_empty() {
                    return Err(format!(
                        "no running FastWAF pods in namespace {}; set --fastwaf-namespace",
                        args.fastwaf_namespace
                    ));
                }
                first = false;
                for pod in found {
                    if following.get(&pod).is_some_and(|t| !t.is_finished()) {
                        continue;
                    }
                    let task = follow_pod(pods.clone(), pod.clone(), args.port, target.clone(), tx.clone());
                    following.insert(pod, tokio::spawn(task));
                }
                following.retain(|_, t| !t.is_finished());
            }
            item = rx.recv() => match item {
                None => return Ok(()),
                Some((pod, Item::Started)) => match told.insert(pod.clone(), String::new()) {
                    None => eprintln!("watching {}", printable(&pod)),
                    Some(_) => eprintln!(
                        "watching {} again; its requests in between are not shown",
                        printable(&pod)
                    ),
                },
                Some((pod, Item::Ended(why))) => {
                    // A stream that worked is opened again soon; a refusal waits for the next scan.
                    if told.get(&pod).is_some_and(String::is_empty) {
                        scan.reset_after(RETRY);
                    }
                    if told.get(&pod) != Some(&why) {
                        eprintln!("{}: {}", printable(&pod), printable(&why));
                        told.insert(pod, why);
                    }
                }
                Some((pod, Item::Line(line))) => {
                    let shown = match args.output {
                        Output::Text => text(&pod, &line, color),
                        Output::Json => json(&pod, &line),
                    };
                    if let Some(l) = shown
                        && writeln!(std::io::stdout().lock(), "{l}").is_err()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Runs `fastwaf watch`: exit 0 when interrupted, 1 when the cluster cannot be read.
pub fn run_watch(args: &WatchArgs) -> ExitCode {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(watch(args));
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", printable(&e));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_dataplane::live::{LiveEvent, LiveTap, serve};

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        args: WatchArgs,
    }

    fn args(a: &[&str]) -> WatchArgs {
        use clap::Parser;
        Cli::parse_from([&["watch"], a].concat()).args
    }

    fn event(path: &str) -> LiveEvent {
        LiveEvent {
            kind: "request",
            at_ms: 1_800_000_000_123,
            request_id: Some(fastwaf_core::RequestId::generate()),
            listener: None,
            gateway: "envoy-gateway",
            binding: Some("httproute/shop/orders/rule/0".into()),
            policy: Some("shop/base".into()),
            client_ip: Some("192.0.2.7".parse().expect("ip")),
            country: "UA".parse().ok(),
            asn: Some(64496),
            ja4: None,
            method: "GET".into(),
            host: "a.example".into(),
            path: path.into(),
            action: "block",
            would_be: None,
            status: Some(403),
            reason: "signature_score".into(),
            score: 5,
            rules: vec!["942100".into()],
            waf_micros: 70,
        }
    }

    #[test]
    fn filters_become_an_encoded_query() {
        assert_eq!(args(&[]).target(), "/live");
        let a = args(&[
            "--action",
            "allow,block",
            "--path",
            "/a b&c",
            "--client",
            "2001:db8::1",
            "--country",
            "UA,ZZ",
        ]);
        assert_eq!(
            a.target(),
            "/live?action=allow%2Cblock&path=%2Fa%20b%26c&client=2001%3Adb8%3A%3A1&country=UA%2CZZ"
        );
    }

    #[test]
    fn a_line_cannot_control_the_terminal() {
        let e = event("/x\u{1b}]0;owned\u{7}\u{202e}\n12:00 allow");
        let line = serde_json::to_string(&e).expect("json");
        let shown = text("pod-1", &line, false).expect("text");
        assert!(
            !shown.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{shown:?}"
        );
        assert!(
            shown.contains("block 403")
                && shown.contains("192.0.2.7(UA AS64496)")
                && shown.contains("rules=942100"),
            "{shown}"
        );
    }

    #[test]
    fn lost_events_are_reported_and_json_names_the_pod() {
        let gap = r#"{"kind":"gap","lost":12}"#;
        assert!(
            text("p", gap, false)
                .expect("text")
                .contains("12 events of p")
        );
        assert_eq!(
            json("p", gap).expect("json"),
            r#"{"kind":"gap","lost":12,"pod":"p"}"#
        );
    }

    #[tokio::test]
    async fn follows_the_live_view_of_a_pod() {
        let tap = LiveTap::default();
        let stop = tokio_util::sync::CancellationToken::new();
        let srv = serve(
            "127.0.0.1:0".parse().expect("addr"),
            tap.clone(),
            stop.clone(),
        )
        .await
        .expect("bound");
        let io = tokio::net::TcpStream::connect(srv.addr)
            .await
            .expect("connect");
        let (tx, mut rx) = mpsc::channel(8);
        let target = args(&["--action", "block", "--path", "/v1"]).target();
        let task = tokio::spawn(async move { follow(io, &target, "pod-1", &tx).await });
        while !tap.active() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let started = rx.recv().await.expect("item");
        assert_eq!(started, ("pod-1".to_owned(), Item::Started));
        tap.send(event("/v2"));
        tap.send(event("/v1/orders"));
        let (pod, item) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("in time")
            .expect("item");
        assert_eq!(pod, "pod-1");
        assert!(matches!(item, Item::Line(l) if l.contains("/v1/orders")));
        stop.cancel();
        assert_eq!(task.await.expect("task"), "the pod closed the connection");
    }

    #[tokio::test]
    async fn an_unknown_answer_ends_with_a_reason() {
        let (near, mut far) = tokio::io::duplex(1024);
        let (tx, _rx) = mpsc::channel(8);
        let task = tokio::spawn(async move { follow(near, "/live", "p", &tx).await });
        far.write_all(b"HTTP/1.0 429 Too Many Requests\r\n\r\n")
            .await
            .expect("write");
        assert_eq!(task.await.expect("task"), "too many watchers on this pod");
    }
}
