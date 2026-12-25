//! Binary and tooling tests that need no gateway.

mod common;

use std::process::Command;

use fastwaf::cli::{DataplaneArgs, load_dataplane_config};
use fastwaf_dataplane::config::{LogFormat, NoSnapshotAction};

#[test]
fn version_prints_the_community_edition() {
    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .arg("version")
        .output()
        .expect("run");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("edition: community"), "{text}");
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn dataplane_config_file_env_and_flags() {
    let dir = common::scratch("cli-config");
    let path = dir.join("dataplane.yaml");
    std::fs::write(
        &path,
        "listen: {grpc: 127.0.0.1:19002}\nsnapshot: {noSnapshotAction: allow}\nlogFormat: text\n",
    )
    .expect("write");
    let args = DataplaneArgs {
        config: Some(path.clone()),
        snapshot_dir: Some(dir.join("snap")),
        listen_admin: Some("127.0.0.1:19090".parse().expect("addr")),
        log_format: Some("json".into()),
        ..DataplaneArgs::default()
    };
    let cfg = load_dataplane_config(&args).expect("config");
    assert_eq!(cfg.listen.grpc.port(), 19002);
    assert_eq!(cfg.listen.admin.port(), 19090);
    assert_eq!(cfg.snapshot.no_snapshot_action, NoSnapshotAction::Allow);
    assert_eq!(cfg.snapshot.dir, Some(dir.join("snap")));
    assert_eq!(cfg.log_format, LogFormat::Json, "flags override the file");

    std::fs::write(&path, "listen: {grpc: 127.0.0.1:19002}\nsurprise: true\n").expect("write");
    assert!(load_dataplane_config(&args).is_err());
    let missing = DataplaneArgs {
        config: Some(dir.join("absent.yaml")),
        ..DataplaneArgs::default()
    };
    assert!(load_dataplane_config(&missing).is_err());

    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(["dataplane", "--config"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(2),
        "configuration errors exit with 2"
    );
}

#[test]
fn snapshot_build_cli_and_strict_policy_file() {
    let dir = common::scratch("cli-snapshot");
    std::fs::write(dir.join("orders.yaml"), common::OPENAPI).expect("spec");
    std::fs::write(
        dir.join("policy.yaml"),
        "policy:\n  name: demo/orders-api\nbindings:\n  routes: [{kind: HTTPRoute, namespace: demo, name: orders}]\n",
    )
    .expect("policy");
    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(["snapshot", "build", "--policy"])
        .arg(dir.join("policy.yaml"))
        .arg("--openapi")
        .arg(dir.join("orders.yaml"))
        .arg("--out")
        .arg(dir.join("out"))
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).expect("summary");
    assert_eq!(summary["objects"], 6);
    let snap = fastwaf_dataplane::load_snapshot_dir(
        &dir.join("out"),
        &fastwaf_core::PluginRegistry::new(),
        &fastwaf_engine::CompileLimits::default(),
    )
    .expect("loads");
    assert_eq!(snap.bindings.routes.len(), 1);
    let policy = snap
        .policy(&snap.bindings.routes[0].policy)
        .expect("policy");
    assert!(policy.api.is_some(), "the OpenAPI spec is attached");

    std::fs::write(
        dir.join("bad.yaml"),
        "policy:\n  name: demo/x\n  extra: 1\n",
    )
    .expect("bad");
    assert!(
        fastwaf::devsnap::build_snapshot(&dir.join("bad.yaml"), &[], &dir.join("bad-out")).is_err()
    );
    std::fs::write(dir.join("bad2.yaml"), "policy:\n  name: no-namespace\n").expect("bad");
    assert!(
        fastwaf::devsnap::build_snapshot(&dir.join("bad2.yaml"), &[], &dir.join("bad-out"))
            .is_err()
    );
}

#[test]
fn snapshot_build_with_embedded_crs_and_split_paranoia() {
    let dir = common::scratch("cli-snapshot-crs");
    std::fs::write(
        dir.join("policy.yaml"),
        "policy:\n  name: ftw/crs\n  ruleSet: crs-v4.31.0\n  detectionParanoia: 4\n  blockingParanoia: 2\nbindings:\n  routes: [{kind: HTTPRoute, namespace: ftw, name: crs}]\ntestMode: {enabled: true, ftwMarkers: true}\n",
    )
    .expect("policy");
    let summary = fastwaf::devsnap::build_snapshot(&dir.join("policy.yaml"), &[], &dir.join("out"))
        .expect("builds");
    let snap = fastwaf_dataplane::load_snapshot_dir(
        &dir.join("out"),
        &fastwaf_core::PluginRegistry::new(),
        &fastwaf_engine::CompileLimits::default(),
    )
    .expect("loads");
    let policy = snap.policy(&summary.policy).expect("policy");
    assert_eq!(policy.ir.signatures.detection_pl, 4);
    assert_eq!(policy.ir.signatures.blocking_pl, 2);
    assert!(snap.settings.test_mode.ftw_markers);

    std::fs::write(
        dir.join("both.yaml"),
        "policy:\n  name: ftw/crs\n  ruleSet: base\n  rules: rules.yaml\n",
    )
    .expect("policy");
    assert!(
        fastwaf::devsnap::build_snapshot(&dir.join("both.yaml"), &[], &dir.join("both-out"))
            .is_err(),
        "rules and ruleSet are exclusive"
    );
}

#[test]
fn gateway_rbac_prints_the_controller_rbac() {
    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args([
            "gateway",
            "rbac",
            "--namespace",
            "fastwaf-system",
            "--gateway-namespace",
            "iot",
        ])
        .output()
        .expect("run");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(
        text,
        fastwaf_gw_controller::rbac::rbac_yaml("fastwaf-system", &["iot".to_owned()])
    );
    assert!(text.contains("\"kind\": \"ClusterRole\""), "{text}");
}
