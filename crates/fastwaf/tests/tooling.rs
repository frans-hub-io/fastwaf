//! The offline subcommands run as a binary on small fixtures (`tests/fixtures/tooling`):
//! `compile`, `snapshot inspect`, `test`, `conformance`, `glue`, `migrate ingress-nginx`,
//! `check-config`, the "Find request" panel of the chart's Grafana dashboard, and the
//! failure-mode tables of the docs.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tooling")
}

fn fastwaf(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(args)
        .current_dir(dir)
        .env_remove("FASTWAF_CONFIG")
        .env_remove("POD_NAME")
        .env_remove("POD_NAMESPACE")
        .env_remove("POD_UID")
        .output()
        .expect("run fastwaf")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn compile_writes_a_snapshot_that_inspect_verifies() {
    let dir = common::scratch("tooling-compile");
    let f = fixtures();
    let policy = f.join("policy.yaml");
    let spec = f.join("orders.yaml");
    let out = fastwaf(
        &[
            "compile",
            "--policy",
            policy.to_str().unwrap(),
            "--spec",
            spec.to_str().unwrap(),
            "--snapshot-out",
            "snap",
            "--json",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["policies"][0]["name"], "shop/orders-api");
    assert_eq!(
        report["policies"][0]["status"]["openapi"][0]["operations"],
        3
    );
    assert!(text(&out.stderr).contains("stand-in HTTPRoute/shop/orders"));

    let out = fastwaf(&["snapshot", "inspect", "snap"], &dir);
    assert!(out.status.success(), "{}", text(&out.stdout));
    let shown = text(&out.stdout);
    assert!(shown.contains("API_MODEL"), "{shown}");
    assert!(shown.contains("snapshot: builds"), "{shown}");

    let out = fastwaf(
        &["snapshot", "inspect", "snap/manifest.json", "--json"],
        &dir,
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    let objects = report["objects"].as_array().unwrap();
    let policy_obj = objects.iter().find(|o| o["kind"] == "POLICY").unwrap();
    let hex = policy_obj["digest"]
        .as_str()
        .unwrap()
        .trim_start_matches("sha256:");
    let file = dir.join("snap/objects").join(format!("{hex}.json"));
    let out = fastwaf(&["snapshot", "inspect", file.to_str().unwrap()], &dir);
    assert!(out.status.success(), "{}", text(&out.stdout));
    let mut bytes = std::fs::read(&file).unwrap();
    bytes.push(b' ');
    std::fs::write(&file, bytes).unwrap();
    let out = fastwaf(&["snapshot", "inspect", "snap"], &dir);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stdout).contains("FAILED sha256 does not match"));

    let out = fastwaf(&["compile", "--policy", policy.to_str().unwrap()], &dir);
    assert_eq!(out.status.code(), Some(1), "the FastWafApiSpec is missing");
    assert!(
        text(&out.stdout).contains("RefNotFound"),
        "{}",
        text(&out.stdout)
    );

    let out = fastwaf(&["compile", "--policy", "absent.yaml"], &dir);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn test_runs_har_entries_through_the_policy() {
    let dir = common::scratch("tooling-test");
    let f = fixtures();
    let out = fastwaf(
        &[
            "test",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--requests",
            f.join("requests.har").to_str().unwrap(),
            "--json",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    let reqs = v["requests"].as_array().unwrap();
    assert_eq!(reqs.len(), 4);
    let actions: Vec<&str> = reqs.iter().map(|r| r["action"].as_str().unwrap()).collect();
    assert_eq!(actions, vec!["allow", "block", "allow", "block"]);
    assert_eq!(
        reqs[0]["requestId"], "har-entry-1",
        "the x-request-id is adopted"
    );
    assert_eq!(reqs[0]["binding"], "httproute/shop/orders");
    assert_eq!(reqs[0]["policy"], "shop/orders-api");
    assert_eq!(reqs[1]["status"], 403);
    assert!(
        reqs[1]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "942100")
    );
    assert_eq!(reqs[2]["operationId"], "createOrder");

    let out = fastwaf(
        &[
            "test",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--requests",
            f.join("requests.har").to_str().unwrap(),
            "--route",
            "shop/other",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("binding=unmapped"),
        "{}",
        text(&out.stdout)
    );
}

#[test]
fn test_compares_with_a_baseline() {
    let dir = common::scratch("tooling-baseline");
    let f = fixtures();
    let strict = f.join("policy.yaml");
    std::fs::write(
        dir.join("off.yaml"),
        std::fs::read_to_string(&strict)
            .unwrap()
            .replace("mode: strict", "mode: monitor\n    inboundThreshold: 1000"),
    )
    .unwrap();
    let compare = |policy: &str, baseline: &str| {
        fastwaf(
            &[
                "test",
                "--policy",
                policy,
                "--baseline",
                baseline,
                "--spec",
                f.join("orders.yaml").to_str().unwrap(),
                "--requests",
                f.join("requests.har").to_str().unwrap(),
                "--json",
            ],
            &dir,
        )
    };
    let strict = strict.to_str().unwrap();
    let same = compare(strict, strict);
    assert_eq!(same.status.code(), Some(0), "{}", text(&same.stderr));
    let v: Value = serde_json::from_slice(&same.stdout).expect("json");
    assert_eq!(v["requests"], serde_json::json!([]));
    assert_eq!(v["compared"]["requests"], 4);

    let stricter = compare(strict, "off.yaml");
    assert_eq!(
        stricter.status.code(),
        Some(1),
        "{}",
        text(&stricter.stderr)
    );
    let v: Value = serde_json::from_slice(&stricter.stdout).expect("json");
    let n = v["compared"]["newlyRefused"].as_u64().unwrap();
    assert!(n >= 1, "{v}");
    assert_eq!(v["requests"][0]["action"], "block");
    assert!(v["requests"][0]["baseline"].is_object());

    let looser = compare("off.yaml", strict);
    assert_eq!(looser.status.code(), Some(0), "{}", text(&looser.stderr));
    let v: Value = serde_json::from_slice(&looser.stdout).expect("json");
    assert_eq!(v["compared"]["newlyPassed"], n);
}

#[test]
fn conformance_writes_go_ftw_files() {
    let dir = common::scratch("tooling-conformance");
    let f = fixtures();
    let out = fastwaf(
        &[
            "conformance",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--out",
            "ftw",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("ftw/tests"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert_eq!(files.len(), 3, "one file per operation");
    let mut positive = 0;
    let mut negative = 0;
    for file in &files {
        let doc: Value =
            serde_saphyr::from_str(&std::fs::read_to_string(file).unwrap()).expect("yaml");
        let id = doc["rule_id"].as_u64().unwrap();
        assert_eq!(file.file_stem().unwrap().to_str().unwrap(), id.to_string());
        for t in doc["tests"].as_array().unwrap() {
            let stage = &t["stages"][0];
            assert!(
                stage["input"]["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with("/v1/orders")
            );
            assert_eq!(stage["input"]["headers"]["Host"], "api.example.com");
            match stage["output"]["status"].as_u64().unwrap() {
                200 => positive += 1,
                403 => negative += 1,
                s => panic!("unexpected status {s}"),
            }
        }
    }
    assert_eq!(positive, 3);
    assert!(negative >= 6, "{negative}");
    assert!(dir.join("ftw/ftw.yaml").is_file());
}

#[test]
fn conformance_expectations_do_not_depend_on_rate_limits_between_candidates() {
    // One request per minute per client: evaluated in sequence through one snapshot, every
    // candidate after the first would be answered 429 and the positives would be dropped.
    let dir = common::scratch("tooling-conformance-rate-limit");
    let f = fixtures();
    let policy = std::fs::read_to_string(f.join("policy.yaml"))
        .unwrap()
        .replace(
            "    mode: strict\n",
            "    mode: strict\n    rateLimits:\n      - {name: per-client, key: clientIP, requests: 1, period: 1m, burst: 1}\n",
        );
    assert!(policy.contains("rateLimits"));
    std::fs::write(dir.join("policy.yaml"), policy).unwrap();
    let out = fastwaf(
        &[
            "conformance",
            "--policy",
            "policy.yaml",
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--out",
            "ftw",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        !text(&out.stdout).contains("rate_limited"),
        "{}",
        text(&out.stdout)
    );
    let mut positive = 0;
    let mut negative = 0;
    for e in std::fs::read_dir(dir.join("ftw/tests")).unwrap() {
        let doc: Value =
            serde_saphyr::from_str(&std::fs::read_to_string(e.unwrap().path()).unwrap())
                .expect("yaml");
        for t in doc["tests"].as_array().unwrap() {
            match t["stages"][0]["output"]["status"].as_u64().unwrap() {
                200 => positive += 1,
                429 => panic!("a test expects 429: {}", t["desc"]),
                _ => negative += 1,
            }
        }
    }
    assert_eq!(positive, 3, "every operation keeps its positive test");
    assert!(negative >= 6, "{negative}");
}

#[test]
fn glue_prints_objects_and_manual_steps() {
    let dir = common::scratch("tooling-glue");
    let f = fixtures();
    let out = fastwaf(
        &[
            "glue",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--policy",
            "shop/orders-api",
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--gateway-kind",
            "traefik",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(shown.contains("kind: Middleware"), "{shown}");
    assert!(
        shown.contains("/v1/check/shop/fastwaf-orders-api"),
        "{shown}"
    );
    assert!(
        shown.contains("# Add to spec.rules[0].filters of HTTPRoute shop/orders"),
        "{shown}"
    );

    let out = fastwaf(
        &[
            "glue",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--policy",
            "shop/absent",
        ],
        &dir,
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn migrate_ingress_nginx_from_files() {
    let dir = common::scratch("tooling-migrate");
    let f = fixtures();
    let out = fastwaf(
        &[
            "migrate",
            "ingress-nginx",
            "--file",
            f.join("ingress.yaml").to_str().unwrap(),
            "--out",
            "policies.yaml",
            "--report",
            "report.json",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let docs: Vec<Value> =
        serde_saphyr::from_multiple(&std::fs::read_to_string(dir.join("policies.yaml")).unwrap())
            .expect("yaml");
    assert_eq!(docs.len(), 1);
    let p = &docs[0];
    assert_eq!(p["kind"], "FastWafPolicy");
    assert_eq!(p["spec"]["targetRefs"][0]["name"], "shop");
    assert_eq!(p["spec"]["defaults"]["mode"], "enforce-known");
    assert_eq!(p["spec"]["defaults"]["signatures"]["blockingParanoia"], 2);
    assert_eq!(
        p["spec"]["defaults"]["signatures"]["disabledRules"][0],
        "920350"
    );
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    let items = report["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["item"].as_str().unwrap().contains("SecAuditEngine"))
    );
    assert!(
        items
            .iter()
            .any(|i| i["item"].as_str().unwrap().contains("@contains evil"))
    );
    assert!(text(&out.stderr).contains("1 policy(ies) generated"));

    let out = fastwaf(&["compile", "--policy", "policies.yaml"], &dir);
    assert!(
        out.status.success(),
        "the output compiles: {}",
        text(&out.stdout)
    );

    let out = fastwaf(&["migrate", "ingress-nginx"], &dir);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn check_config_runs_the_start_up_checks() {
    let dir = common::scratch("tooling-check-config");
    std::fs::write(
        dir.join("dataplane.yaml"),
        "snapshot: {source: dir, dir: /nonexistent/snap}\nlogFormat: text\n",
    )
    .unwrap();
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "dataplane",
            "--config",
            "dataplane.yaml",
            "--print",
        ],
        &dir,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(v["logFormat"], "text");
    assert!(text(&out.stderr).contains("does not exist yet"));

    std::fs::write(dir.join("dataplane.yaml"), "snapshot: {source: sink}\n").unwrap();
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "dataplane",
            "--config",
            "dataplane.yaml",
            "--no-files",
        ],
        &dir,
    );
    assert!(
        out.status.success(),
        "--no-files checks a rendered configuration away from the pod: {}",
        text(&out.stderr)
    );
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "dataplane",
            "--config",
            "dataplane.yaml",
        ],
        &dir,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("POD_NAME and POD_UID"));

    std::fs::write(dir.join("dataplane.yaml"), "surprise: true\n").unwrap();
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "dataplane",
            "--config",
            "dataplane.yaml",
        ],
        &dir,
    );
    assert_eq!(out.status.code(), Some(2));

    std::fs::write(dir.join("controller.yaml"), "logFormat: text\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args([
            "check-config",
            "--role",
            "controller",
            "--config",
            "controller.yaml",
            "--no-files",
        ])
        .current_dir(&dir)
        .env("POD_NAME", "fastwaf-controller-0")
        .env("POD_NAMESPACE", "fastwaf-system")
        .env_remove("FASTWAF_CONFIG")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "controller",
            "--config",
            "controller.yaml",
            "--no-files",
        ],
        &dir,
    );
    assert!(
        out.status.success(),
        "--no-files needs no pod environment: {}",
        text(&out.stderr)
    );
    assert!(
        !text(&out.stderr).contains("fileRoot"),
        "{}",
        text(&out.stderr)
    );
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "controller",
            "--config",
            "controller.yaml",
        ],
        &dir,
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "in the pod the identity is required"
    );
    assert!(
        text(&out.stderr).contains("POD_NAME"),
        "{}",
        text(&out.stderr)
    );
    std::fs::write(
        dir.join("controller.yaml"),
        "leaderElection: {leaseSeconds: 5, renewSeconds: 10}\n",
    )
    .unwrap();
    let out = fastwaf(
        &[
            "check-config",
            "--role",
            "controller",
            "--config",
            "controller.yaml",
        ],
        &dir,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("renewSeconds"));
}

#[test]
fn dashboard_has_a_find_request_panel_on_an_optional_loki() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/helm/fastwaf/files/dashboards/fastwaf.json");
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).expect("json");
    let vars = d["templating"]["list"].as_array().unwrap();
    let var = |n: &str| vars.iter().find(|v| v["name"] == n).cloned().unwrap();
    assert_eq!(var("loki")["type"], "datasource");
    assert_eq!(var("loki")["query"], "loki");
    assert_eq!(var("requestid")["type"], "textbox");
    let panels = d["panels"].as_array().unwrap();
    let row = panels
        .iter()
        .find(|p| p["title"] == "Find request")
        .unwrap();
    assert_eq!(row["type"], "row");
    assert_eq!(
        row["collapsed"], true,
        "no Loki query runs until the row is opened"
    );
    let logs = &row["panels"][0];
    assert_eq!(logs["type"], "logs");
    assert_eq!(logs["datasource"]["uid"], "${loki}");
    let expr = logs["targets"][0]["expr"].as_str().unwrap();
    assert!(expr.contains("fields_requestId=\"$requestid\""), "{expr}");
    assert!(expr.contains("target=\"audit\""), "{expr}");
    let mut ids: Vec<u64> = panels
        .iter()
        .chain(row["panels"].as_array().unwrap())
        .map(|p| p["id"].as_u64().unwrap())
        .collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n, "panel ids are unique");
    for p in panels {
        if p["type"] != "row" {
            assert_eq!(
                p["datasource"]["uid"], "${datasource}",
                "only the row needs Loki"
            );
        }
    }
}

#[test]
fn failure_mode_docs_give_no_snapshot_to_the_data_plane_setting() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for doc in [
        "docs/concepts/failure-modes.md",
        "docs/concepts/pipeline.md",
    ] {
        let body = std::fs::read_to_string(root.join(doc)).unwrap();
        let rows: Vec<&str> = body
            .lines()
            .filter(|l| l.starts_with('|') && l.contains("`no_snapshot`"))
            .collect();
        assert!(!rows.is_empty(), "{doc}: no table row for no_snapshot");
        for row in rows {
            assert!(
                row.contains("noSnapshotAction"),
                "{doc}: without a snapshot the policy's failure mode is unknown; the row must name snapshot.noSnapshotAction: {row}"
            );
        }
    }
}

#[test]
fn dashboard_shows_overload_and_the_evaluation_queue() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/helm/fastwaf/files/dashboards/fastwaf.json");
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).expect("json");
    let exprs: Vec<String> = d["panels"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| p["targets"].as_array().cloned().unwrap_or_default())
        .map(|t| t["expr"].as_str().unwrap_or_default().to_owned())
        .collect();
    for metric in [
        "fastwaf_shed_total",
        "fastwaf_eval_rejected_total",
        "fastwaf_eval_queued",
        "fastwaf_eval_in_flight",
        "fastwaf_eval_slots",
        "fastwaf_eval_queue_wait_seconds_bucket",
        "fastwaf_busy_seconds_total",
        "fastwaf_cpus",
        "fastwaf_admission_delay_seconds_bucket",
    ] {
        assert!(
            exprs
                .iter()
                .any(|e| e.contains(metric) && e.contains("namespace=\"$namespace\"")),
            "the dashboard must chart {metric}: overload is otherwise invisible"
        );
    }
}

#[test]
fn chart_alerts_on_shedding_and_the_docs_list_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let rules = std::fs::read_to_string(root.join("deploy/helm/fastwaf/templates/monitoring.yaml"))
        .unwrap();
    let alert = rules
        .split("- alert: ")
        .find(|r| r.starts_with("FastWafShedding"))
        .expect("the chart ships FastWafShedding");
    assert!(alert.contains("fastwaf_shed_total{namespace="), "{alert}");
    assert!(alert.contains("$m.prometheusRule.sheddingFor"), "{alert}");
    let values = std::fs::read_to_string(root.join("deploy/helm/fastwaf/values.yaml")).unwrap();
    assert!(values.contains("sheddingFor: 5m"));
    let docs = std::fs::read_to_string(root.join("docs/operations/observability.md")).unwrap();
    assert!(
        docs.contains("| `FastWafShedding` |"),
        "the alert table lists it"
    );
}
