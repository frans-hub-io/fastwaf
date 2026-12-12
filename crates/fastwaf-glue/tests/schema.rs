//! Validates every golden object against the real CRD schemas with kubeconform.
//!
//! Gated: runs only when `FASTWAF_KUBECONFORM_BIN` (kubeconform binary) and
//! `FASTWAF_CRD_SCHEMAS_DIR` (output of `scripts/crd-schemas/crd2jsonschema.py convert`) are
//! set; otherwise it passes without checking anything. Schemas, not parsing: `maxItems`,
//! patterns, enums and unknown fields are enforced.

mod common;

use std::path::PathBuf;
use std::process::Command;

use common::{GOLDEN_CASES, golden_dir};

struct Kubeconform {
    bin: PathBuf,
    location: String,
}

fn kubeconform() -> Option<Kubeconform> {
    let bin = std::env::var_os("FASTWAF_KUBECONFORM_BIN")?;
    let dir = std::env::var_os("FASTWAF_CRD_SCHEMAS_DIR")?;
    let dir = PathBuf::from(dir);
    assert!(dir.is_dir(), "{} is not a directory", dir.display());
    Some(Kubeconform {
        bin: PathBuf::from(bin),
        location: format!(
            "{}/{{{{.Group}}}}/{{{{.ResourceKind}}}}_{{{{.ResourceAPIVersion}}}}.json",
            dir.display()
        ),
    })
}

fn run(k: &Kubeconform, files: &[PathBuf]) -> (bool, serde_json::Value) {
    let out = Command::new(&k.bin)
        .args(["-strict", "-summary", "-output", "json", "-schema-location"])
        .arg(&k.location)
        .args(files)
        .output()
        .expect("kubeconform runs");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "kubeconform output is not JSON ({e}): {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), report)
}

#[test]
fn golden_objects_match_crd_schemas() {
    let Some(k) = kubeconform() else {
        eprintln!("skipped: FASTWAF_KUBECONFORM_BIN and FASTWAF_CRD_SCHEMAS_DIR not set");
        return;
    };
    let files: Vec<PathBuf> = GOLDEN_CASES.iter().map(|c| golden_dir().join(c)).collect();
    let (ok, report) = run(&k, &files);
    let summary = &report["summary"];
    assert!(ok, "kubeconform rejected golden objects: {report:#}");
    assert_eq!(summary["invalid"], 0, "{report:#}");
    assert_eq!(summary["errors"], 0, "{report:#}");
    assert_eq!(summary["skipped"], 0, "{report:#}");
    let documents: usize = files
        .iter()
        .map(|f| {
            let text = std::fs::read_to_string(f).unwrap();
            1 + text.lines().filter(|l| *l == "---").count()
        })
        .sum();
    assert_eq!(summary["valid"], documents as u64, "{report:#}");
    eprintln!("kubeconform: {summary}");
}

#[test]
fn schemas_reject_known_bad_objects() {
    let Some(k) = kubeconform() else {
        eprintln!("skipped: FASTWAF_KUBECONFORM_BIN and FASTWAF_CRD_SCHEMAS_DIR not set");
        return;
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fastwaf-glue-schema-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let from: Vec<serde_json::Value> = (0..17)
        .map(|i| {
            serde_json::json!({"group": "gateway.envoyproxy.io", "kind": "EnvoyExtensionPolicy", "namespace": format!("ns{i}")})
        })
        .collect();
    let cases = [
        (
            "too-many-from.json",
            serde_json::json!({
                "apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
                "metadata": {"name": "fastwaf-glue", "namespace": "fastwaf-system"},
                "spec": {"from": from, "to": [{"group": "", "kind": "Service"}]},
            }),
        ),
        (
            "unknown-field.json",
            serde_json::json!({
                "apiVersion": "gateway.kgateway.dev/v1alpha1", "kind": "GatewayExtension",
                "metadata": {"name": "fastwaf-orders-api", "namespace": "shop"},
                "spec": {"extProc": {"grpcService": {"backendRef": {"name": "fastwaf-dataplane", "port": 9002}}, "failOpn": false}},
            }),
        ),
        (
            "bad-enum.json",
            serde_json::json!({
                "apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "EnvoyExtensionPolicy",
                "metadata": {"name": "fastwaf-orders-api", "namespace": "shop"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "orders"}],
                    "extProc": [{"backendRefs": [{"name": "fastwaf-dataplane", "port": 9002}], "processingMode": {"request": {"body": "BUFFERED_PARTIAL"}}}],
                },
            }),
        ),
    ];
    for (name, doc) in cases {
        let path = dir.join(name);
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        let (ok, report) = run(&k, std::slice::from_ref(&path));
        assert!(!ok, "{name} must be rejected: {report:#}");
        assert_eq!(report["summary"]["invalid"], 1, "{name}: {report:#}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
