//! `fastwaf glue` output is meant to be applied: names from offline input are validated like
//! the API server validates them, and comment lines never carry raw line breaks.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fastwaf::tooling::printable;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("glue-names")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn glue(case: &str, policy: &str, kind: &str) -> Output {
    let dir = scratch(case);
    let p = dir.join("policy.yaml");
    std::fs::write(&p, policy).unwrap();
    Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args([
            "glue",
            "--policy",
            p.to_str().unwrap(),
            "--gateway-kind",
            kind,
        ])
        .output()
        .unwrap()
}

fn policy(name: &str, namespace: &str, target: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap();
    format!(
        "apiVersion: fastwaf.franshub.io/v1alpha1\nkind: FastWafPolicy\nmetadata: {{name: {}, namespace: {}}}\nspec:\n  targetRefs: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, name: {}}}]\n  defaults: {{mode: enforce-known}}\n",
        q(name),
        q(namespace),
        q(target)
    )
}

/// API groups of the objects glue generators write.
const GLUE_GROUPS: [&str; 5] = [
    "gateway.envoyproxy.io",
    "gateway.networking.k8s.io",
    "traefik.io",
    "gateway.kgateway.dev",
    "networking.istio.io",
];

fn assert_only_glue(out: &Output) {
    let text = String::from_utf8_lossy(&out.stdout);
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(&text)
        .unwrap_or_else(|e| panic!("glue output is not YAML ({e}):\n{text}"));
    for d in docs.iter().filter(|d| !d.is_null()) {
        let group = d["apiVersion"]
            .as_str()
            .and_then(|a| a.split_once('/'))
            .map(|(g, _)| g)
            .unwrap_or_default();
        assert!(
            GLUE_GROUPS.contains(&group),
            "unexpected document {d}:\n{text}"
        );
    }
}

#[test]
fn names_with_line_breaks_are_refused() {
    let cases = [
        (
            "target",
            policy("orders-api", "shop", "orders\n---\nkind: X\n#"),
            "traefik",
        ),
        (
            "name",
            policy("a\n---\nkind: X\n#", "shop", "orders"),
            "envoy-gateway",
        ),
        (
            "namespace",
            policy("orders-api", "shop\nx", "orders"),
            "envoy-gateway",
        ),
        (
            "dotted-namespace",
            policy("orders-api", ".hidden", "orders"),
            "envoy-gateway",
        ),
        ("upper-case", policy("Orders", "shop", "orders"), "traefik"),
    ];
    for (case, text, kind) in cases {
        let out = glue(case, &text, kind);
        assert_eq!(out.status.code(), Some(2), "{case}: {out:?}");
        assert!(
            out.stdout.is_empty(),
            "{case}: printed glue for invalid input"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("not a valid name"), "{case}: {err}");
    }
}

#[test]
fn valid_input_gives_only_glue_documents() {
    for kind in ["traefik", "envoy-gateway"] {
        let out = glue(kind, &policy("orders-api", "shop", "orders"), kind);
        assert_only_glue(&out);
    }
}

#[test]
fn printable_escapes_line_breaks_and_terminal_controls() {
    assert_eq!(printable("plain text"), "plain text");
    let json = serde_json::to_string("a\u{9b}2J\u{202e}\u{1b}\u{457}").unwrap();
    let safe = fastwaf::tooling::printable_json(json.clone());
    assert_eq!(safe, "\"a\\u009b2J\\u202e\\u001b\u{457}\"");
    assert_eq!(
        serde_json::from_str::<String>(&safe).unwrap(),
        serde_json::from_str::<String>(&json).unwrap()
    );
    let s = printable("a\nb\r\u{1b}[2Jc\u{2028}d");
    assert!(!s.contains(['\n', '\r', '\u{1b}', '\u{2028}']), "{s}");
    assert!(s.contains("\\n") && s.contains("\\u{1b}"), "{s}");
}
