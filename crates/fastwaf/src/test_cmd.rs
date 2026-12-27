//! `fastwaf test --policy … --requests file.har` (FW-R72): compiles the policies offline as the
//! controller does, loads the snapshot with the data plane's builder, and runs every HAR entry
//! through an engine transaction on the chosen route, printing the decision per request.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use crate::tooling::{
    Decision, HttpRequest, OfflineArgs, default_route, engine_snapshot, evaluate, offline_input,
    parse_route, print_notes, printable_json, read_limited, resolve_route, run_offline,
};

/// Largest HAR file.
const MAX_HAR_BYTES: u64 = 256 * 1024 * 1024;

/// `fastwaf test` flags.
#[derive(Debug, Clone, Args)]
pub struct TestArgs {
    /// Inputs.
    #[command(flatten)]
    pub input: OfflineArgs,
    /// HAR 1.2 file (browser developer tools "Save all as HAR", or a proxy export).
    #[arg(long)]
    pub requests: PathBuf,
    /// Route the requests arrive on, `[httproute/|grpcroute/]<ns>/<name>[/rule/<n>]`; default:
    /// the first target of the first policy (a Gateway target gets a probe route).
    #[arg(long)]
    pub route: Option<String>,
    /// Client address of every request.
    #[arg(long, default_value = "198.51.100.7")]
    pub client_ip: IpAddr,
    /// Policies to compare with, as `--policy`: prints only the requests that `--policy` refuses
    /// and these do not, or the other way round. Repeatable.
    #[arg(long)]
    pub baseline: Vec<PathBuf>,
    /// Print one JSON document instead of text.
    #[arg(long)]
    pub json: bool,
}

/// One HAR entry with its decision.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestResult {
    /// 1-based position in the HAR file.
    pub index: usize,
    /// Method.
    pub method: String,
    /// URL as recorded.
    pub url: String,
    /// The decision.
    #[serde(flatten)]
    pub decision: Decision,
    /// The decision of `--baseline`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Decision>,
}

/// Refused, or would be outside monitor mode.
fn refused(d: &Decision) -> bool {
    d.action == "block" || d.would_be == Some("block")
}

/// Compiled policies with the route that the requests arrive on.
struct Side {
    snapshot: fastwaf_snapshot::EngineSnapshot,
    resolved: fastwaf_dataplane::mapping::Resolved,
    notes: Value,
    ok: bool,
}

fn compile(input: &OfflineArgs, route: Option<&str>) -> Result<Side, ExitCode> {
    let input_error = |e: String| {
        eprintln!("test: {e}");
        ExitCode::from(2)
    };
    let result = offline_input(input, true)
        .and_then(run_offline)
        .map_err(input_error)?;
    print_notes(&result);
    let failures = result.failures();
    for (k, list) in &failures {
        for (t, reason, message) in list {
            eprintln!(
                "error: {}: {} {reason}: {}",
                crate::tooling::printable(&k.to_string()),
                crate::tooling::printable(t),
                crate::tooling::printable(message)
            );
        }
    }
    let snapshot = engine_snapshot(&result).map_err(|e| {
        eprintln!("test: {e}");
        ExitCode::FAILURE
    })?;
    let route = match route {
        Some(r) => parse_route(r),
        None => default_route(&result),
    }
    .map_err(input_error)?;
    let resolved = resolve_route(&result, &snapshot, &route);
    Ok(Side {
        snapshot,
        resolved,
        notes: json!(result.notes),
        ok: failures.is_empty(),
    })
}

fn describe(d: &Decision) -> String {
    let status = if d.status > 0 {
        format!(" {}", d.status)
    } else {
        String::new()
    };
    let would = d
        .would_be
        .map(|w| format!(" (would {w})"))
        .unwrap_or_default();
    format!(
        "{}{status}{would} {} score={}/{} rules=[{}]",
        d.action,
        d.reason,
        d.score,
        d.threshold,
        d.rules.join(",")
    )
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Splits an absolute URL into scheme, authority and path with query (fragment dropped).
pub fn split_url(url: &str) -> Result<(String, String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?} is not an absolute URL"))?;
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Ok((scheme.to_ascii_lowercase(), authority.to_owned(), path))
}

/// Reads the requests of a HAR 1.2 document: method, URL, headers (HTTP/2 pseudo-headers left
/// out; `:authority` becomes the authority), and `postData` (`text`, or `params` form-encoded).
pub fn parse_har(bytes: &[u8], client_ip: IpAddr) -> Result<Vec<(String, HttpRequest)>, String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("not a HAR file: {e}"))?;
    let entries = v
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| "not a HAR file: log.entries missing".to_owned())?;
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let at = |m: &str| format!("entry {}: {m}", i + 1);
        let req = e.get("request").ok_or_else(|| at("request missing"))?;
        let method = text(req, "method").ok_or_else(|| at("request.method missing"))?;
        let url = text(req, "url").ok_or_else(|| at("request.url missing"))?;
        let (scheme, mut authority, target) = split_url(url).map_err(|m| at(&m))?;
        let mut headers = Vec::new();
        for h in req
            .get("headers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(n), Some(val)) = (text(h, "name"), text(h, "value")) else {
                return Err(at("a header lacks name or value"));
            };
            if let Some(pseudo) = n.strip_prefix(':') {
                if pseudo.eq_ignore_ascii_case("authority") {
                    authority = val.to_owned();
                }
                continue;
            }
            if n.eq_ignore_ascii_case("host") {
                authority = val.to_owned();
            }
            headers.push((n.to_ascii_lowercase(), val.to_owned()));
        }
        let body = match req.get("postData") {
            None | Some(Value::Null) => Vec::new(),
            Some(pd) => match (text(pd, "text"), pd.get("params").and_then(Value::as_array)) {
                (Some(t), _) => t.as_bytes().to_vec(),
                (None, Some(params)) => params
                    .iter()
                    .map(|p| {
                        format!(
                            "{}={}",
                            form_encode(text(p, "name").unwrap_or("")),
                            form_encode(text(p, "value").unwrap_or(""))
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("&")
                    .into_bytes(),
                _ => Vec::new(),
            },
        };
        if !body.is_empty() {
            if !headers.iter().any(|(n, _)| n == "content-type")
                && let Some(mt) = req.pointer("/postData/mimeType").and_then(Value::as_str)
                && !mt.is_empty()
            {
                headers.push(("content-type".to_owned(), mt.to_owned()));
            }
            if !headers.iter().any(|(n, _)| n == "content-length") {
                headers.push(("content-length".to_owned(), body.len().to_string()));
            }
        }
        out.push((
            url.to_owned(),
            HttpRequest {
                method: method.to_ascii_uppercase(),
                target,
                authority,
                scheme,
                headers,
                body,
                client_ip: Some(client_ip),
            },
        ));
    }
    Ok(out)
}

/// Runs `fastwaf test`: 0 when every request was evaluated, 1 when the policies do not compile or
/// refuse a request that `--baseline` passes, 2 for an input error.
pub fn run_test(args: &TestArgs) -> ExitCode {
    let requests = match read_limited(&args.requests, MAX_HAR_BYTES)
        .and_then(|b| parse_har(&b, args.client_ip))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("test: {}: {e}", args.requests.display());
            return ExitCode::from(2);
        }
    };
    let route = args.route.as_deref();
    let side = match compile(&args.input, route) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let baseline = if args.baseline.is_empty() {
        None
    } else {
        let input = OfflineArgs {
            policies: args.baseline.clone(),
            ..args.input.clone()
        };
        match compile(&input, route) {
            Ok(s) => Some(s),
            Err(code) => return code,
        }
    };
    let mut results: Vec<TestResult> = requests
        .iter()
        .enumerate()
        .map(|(i, (url, req))| TestResult {
            index: i + 1,
            method: req.method.clone(),
            url: url.clone(),
            decision: evaluate(&side.snapshot, &side.resolved, req),
            baseline: baseline
                .as_ref()
                .map(|b| evaluate(&b.snapshot, &b.resolved, req)),
        })
        .collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &results {
        *counts.entry(r.decision.action).or_default() += 1;
    }
    let total = results.len();
    if baseline.is_some() {
        results.retain(|r| {
            r.baseline
                .as_ref()
                .is_some_and(|b| refused(b) != refused(&r.decision))
        });
    }
    let newly_refused = results
        .iter()
        .filter(|r| r.baseline.is_some() && refused(&r.decision))
        .count();
    let ok = side.ok && baseline.as_ref().is_none_or(|b| b.ok);
    if args.json {
        let mut out = json!({
            "policiesOk": ok,
            "notes": side.notes,
            "requests": results,
            "summary": counts,
        });
        if baseline.is_some() {
            out["compared"] = json!({
                "requests": total,
                "newlyRefused": newly_refused,
                "newlyPassed": results.len() - newly_refused,
            });
        }
        println!("{}", printable_json(out.to_string()));
    } else {
        for r in &results {
            let d = &r.decision;
            println!(
                "{:>4} {} {} -> {} binding={} policy={} requestId={}",
                r.index,
                crate::tooling::printable(&r.method),
                crate::tooling::printable(&r.url),
                describe(d),
                d.binding,
                d.policy,
                d.request_id
            );
            if let Some(b) = &r.baseline {
                println!("     before: {}", describe(b));
            }
        }
        if baseline.is_some() {
            println!(
                "{total} requests: {newly_refused} newly refused, {} newly passed",
                results.len() - newly_refused
            );
        } else {
            let summary: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
            println!("{total} requests: {}", summary.join(", "));
        }
    }
    if ok && newly_refused == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            split_url("https://api.example.com/v1/orders?x=1#frag").unwrap(),
            (
                "https".into(),
                "api.example.com".into(),
                "/v1/orders?x=1".into()
            )
        );
        assert_eq!(
            split_url("HTTP://user@app.example.com:8080?q").unwrap(),
            ("http".into(), "app.example.com:8080".into(), "/?q".into())
        );
        assert_eq!(split_url("http://example.com").unwrap().2, "/");
        assert!(split_url("/relative").is_err());
    }

    #[test]
    fn har_entries() {
        let har = br#"{"log":{"entries":[
          {"request":{"method":"post","url":"https://a.example.com/form","headers":[
            {"name":":authority","value":"b.example.com"},{"name":"X-Thing","value":"1"}],
            "postData":{"mimeType":"application/x-www-form-urlencoded","params":[
              {"name":"a b","value":"c&d"},{"name":"e","value":"f"}]}}},
          {"request":{"method":"GET","url":"http://c.example.com/x","headers":[{"name":"Host","value":"h.example.com"}]}}
        ]}}"#;
        let r = parse_har(har, "198.51.100.7".parse().unwrap()).unwrap();
        assert_eq!(r.len(), 2);
        let (url, first) = &r[0];
        assert_eq!(url, "https://a.example.com/form");
        assert_eq!(first.method, "POST");
        assert_eq!(first.authority, "b.example.com");
        assert_eq!(first.body, b"a+b=c%26d&e=f");
        assert_eq!(
            first.header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(first.header("content-length"), Some("13"));
        assert!(!first.headers.iter().any(|(n, _)| n.starts_with(':')));
        assert_eq!(r[1].1.authority, "h.example.com");
        assert!(r[1].1.body.is_empty());
        assert!(parse_har(b"{}", "198.51.100.7".parse().unwrap()).is_err());
        assert!(
            parse_har(
                br#"{"log":{"entries":[{"request":{"url":"http://x"}}]}}"#,
                "198.51.100.7".parse().unwrap()
            )
            .is_err()
        );
    }
}
