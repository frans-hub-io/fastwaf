//! Fixed requests against fixed policies with the decisions they must get
//! (`tests/fixtures/decisions`): a change of the engine, the rules, the merge or the compiler
//! that changes any decision, score or matched rule fails here.
//!
//! Every request of `requests.yaml` runs against every policy of `policies.yaml` through
//! `fastwaf test`, which compiles as the controller does and evaluates with the data plane's
//! engine. After an intended change, write the new decisions with
//! `FASTWAF_UPDATE_DECISIONS=1 cargo test -p fastwaf --test decisions` and review the diff of
//! `expected.txt`.

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

const ROUTES: [&str; 6] = [
    "signatures",
    "paranoid",
    "monitor",
    "strict",
    "tuned",
    "custom",
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/decisions")
        .join(name)
}

fn har(requests: &[Value]) -> Value {
    let entries: Vec<Value> = requests
        .iter()
        .map(|r| {
            let mut headers = vec![json!({"name": "accept", "value": "*/*"})];
            let own = r["headers"].as_object();
            if !own.is_some_and(|h| h.contains_key("user-agent")) {
                headers.push(json!({"name": "user-agent", "value": "Mozilla/5.0"}));
            }
            for (k, v) in own.into_iter().flatten() {
                headers.push(json!({"name": k, "value": v}));
            }
            let mut request = json!({
                "method": r["method"].as_str().unwrap_or("GET"),
                "url": format!("https://api.example.com{}", r["url"].as_str().unwrap()),
                "httpVersion": "HTTP/1.1",
                "headers": headers,
            });
            if let Some(body) = r["body"].as_str() {
                request["postData"] = json!({"mimeType": r["type"], "text": body});
            }
            json!({"request": request})
        })
        .collect();
    json!({"log": {"version": "1.2", "creator": {"name": "test", "version": "1"}, "entries": entries}})
}

fn line(name: &str, d: &Value) -> String {
    let rules: Vec<&str> = d["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    let mut out = format!(
        "{name}: {} {} {} score {}/{}",
        d["action"].as_str().unwrap(),
        d["status"],
        d["reason"].as_str().unwrap(),
        d["score"],
        d["threshold"]
    );
    if let Some(w) = d["wouldBe"].as_str() {
        write!(out, " would-be {w}").unwrap();
    }
    if let Some(o) = d["operationId"].as_str() {
        write!(out, " operation {o}").unwrap();
    }
    if !rules.is_empty() {
        write!(out, " rules {}", rules.join(",")).unwrap();
    }
    out
}

#[test]
fn decisions_do_not_change() {
    let dir = common::scratch("decisions");
    let requests: Vec<Value> =
        serde_saphyr::from_str(&std::fs::read_to_string(fixture("requests.yaml")).unwrap())
            .unwrap();
    let file = dir.join("requests.har");
    std::fs::write(&file, har(&requests).to_string()).unwrap();
    let mut got = String::new();
    for route in ROUTES {
        let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
            .arg("test")
            .arg("--policy")
            .arg(fixture("policies.yaml"))
            .arg("--requests")
            .arg(&file)
            .args(["--route", &format!("shop/{route}"), "--json"])
            .env_remove("FASTWAF_CONFIG")
            .output()
            .expect("run fastwaf");
        assert!(
            out.status.success(),
            "{route}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("json");
        let decisions = v["requests"].as_array().unwrap();
        assert_eq!(decisions.len(), requests.len());
        writeln!(got, "[{route}]").unwrap();
        for (r, d) in requests.iter().zip(decisions) {
            assert_eq!(d["policy"], format!("shop/{route}"));
            writeln!(got, "{}", line(r["name"].as_str().unwrap(), d)).unwrap();
        }
        got.push('\n');
    }
    let expected = fixture("expected.txt");
    if std::env::var_os("FASTWAF_UPDATE_DECISIONS").is_some() {
        std::fs::write(&expected, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&expected).unwrap();
    let changed: Vec<String> = want
        .lines()
        .zip(got.lines())
        .filter(|(w, g)| w != g)
        .map(|(w, g)| format!("- {w}\n+ {g}"))
        .collect();
    assert!(
        changed.is_empty() && want.lines().count() == got.lines().count(),
        "decisions changed:\n{}",
        changed.join("\n")
    );
}
