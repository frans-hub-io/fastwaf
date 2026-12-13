//! End-to-end through a real Traefik with the ForwardAuth middleware shape the controller
//! generates (§7.7): `trustForwardHeader: false`, `forwardBody: true`, `maxBodySize`,
//! `authResponseHeaders`.
//!
//! Gated: runs only when `FASTWAF_TRAEFIK_BIN` points at a Traefik binary (3.x).

mod common;

use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use common::*;
use fastwaf_core::{Action, AuditBindingKind, GatewayKind, Reason};
use fastwaf_dataplane::config::NoSnapshotAction;

/// Starts Traefik with the generated ForwardAuth shape in front of `dp` and waits until its
/// routes answer (anything but Traefik's own 404).
async fn start_traefik(
    traefik_bin: &str,
    dir: &std::path::Path,
    dp: &RunningDataPlane,
    backend: SocketAddr,
) -> (ChildGuard, SocketAddr) {
    let web = free_port();
    let ping = free_port();
    let dynamic = format!(
        r#"http:
  routers:
    app:
      entryPoints: ["web"]
      rule: "PathPrefix(`/`)"
      service: backend
      middlewares: ["fastwaf"]
  middlewares:
    fastwaf:
      forwardAuth:
        address: "http://{http}/v1/check/demo/fastwaf-traefik"
        trustForwardHeader: false
        forwardBody: true
        maxBodySize: 65536
        authResponseHeaders: ["X-Request-Id", "X-Fastwaf-Tags"]
  services:
    backend:
      loadBalancer:
        servers:
          - url: "http://{backend}"
"#,
        http = dp.http,
    );
    let dynamic_path = dir.join("dynamic.yaml");
    std::fs::write(&dynamic_path, dynamic).expect("dynamic config");
    let static_cfg = format!(
        r#"entryPoints:
  web:
    address: "127.0.0.1:{web}"
  ping:
    address: "127.0.0.1:{ping}"
ping:
  entryPoint: ping
providers:
  file:
    filename: "{file}"
    watch: false
log:
  level: ERROR
"#,
        file = dynamic_path.display()
    );
    let static_path = dir.join("traefik.yaml");
    std::fs::write(&static_path, static_cfg).expect("static config");
    let traefik = ChildGuard::spawn(
        "traefik",
        Command::new(traefik_bin).arg(format!("--configFile={}", static_path.display())),
        dir.join("traefik.log"),
    );
    let ping_addr: SocketAddr = ([127, 0, 0, 1], ping).into();
    wait_http_ok(ping_addr, "/ping", "traefik").await;
    let web_addr: SocketAddr = ([127, 0, 0, 1], web).into();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let r = http(web_addr, "GET", "/api/orders/1?q=warmup", &[], b"").await;
        if r.status != 0 && r.status != 404 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "traefik routes not ready: {} {}",
            r.status,
            traefik.log_text()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (traefik, web_addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traefik_forward_auth_end_to_end() {
    let Ok(traefik_bin) = std::env::var("FASTWAF_TRAEFIK_BIN") else {
        eprintln!("skipped: FASTWAF_TRAEFIK_BIN is not set");
        return;
    };
    let dir = scratch("traefik");
    let snapshot = build_snapshot(&dir);
    let dp = start_dataplane(&snapshot).await;
    let backend = start_backend().await;
    let (traefik, web_addr) = start_traefik(&traefik_bin, &dir, &dp, backend).await;

    let r = http(
        web_addr,
        "GET",
        "/api/orders/1?q=hello",
        &[("x-request-id", "client-chosen-id")],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "allow: {}", r.body_text());
    let backend_id = r.header("x-echo-request-id").unwrap_or_default().to_owned();
    assert_eq!(backend_id.len(), 26, "FastWAF generates the id for Traefik");
    assert_ne!(backend_id, "client-chosen-id");

    let r = http(
        web_addr,
        "GET",
        "/api/orders/1?q=1%27%20or%201%3D1--",
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "block: {}", r.body_text());
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    let rid = problem_request_id(&r);
    assert_eq!(r.header("x-request-id"), Some(rid.as_str()));
    let ev = dp.capture.wait_for(&rid).await.expect("audit event");
    assert_eq!(ev.decision.action, Action::Block);
    assert_eq!(ev.gateway, GatewayKind::Traefik);
    assert_eq!(ev.binding.kind, AuditBindingKind::Glue);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("middleware/demo/fastwaf-traefik")
    );
    assert_eq!(ev.request.path, "/api/orders/1");
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("127.0.0.1")
    );

    let r = http(
        web_addr,
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
        br#"{"item":"<script>alert(1)</script>","qty":1}"#,
    )
    .await;
    assert_eq!(r.status, 403, "body block: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::SignatureScore);

    let r = http(
        web_addr,
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
        br#"{"item":"book"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "clean body: {}", r.body_text());
    assert_eq!(r.header("x-echo-body-bytes"), Some("15"));

    let big = vec![b'a'; 100 * 1024];
    let r = http(
        web_addr,
        "POST",
        "/api/orders",
        &[("content-type", "text/plain")],
        &big,
    )
    .await;
    assert_eq!(r.status, 401, "Traefik answers 401 above maxBodySize");

    dp.token.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), dp.task).await;
    let r = http(web_addr, "GET", "/api/orders/1?q=hello", &[], b"").await;
    assert!(
        r.status >= 500,
        "data plane down fails closed: {}",
        r.status
    );
    drop(traefik);
}

/// Traefik ForwardAuth has no fail-open: under `noSnapshotAction: gateway` a data plane without a
/// snapshot answers the 503 problem with a request id (what Traefik passes to the client), on
/// every route whatever its policy's failure mode; the request is audited. Once the snapshot
/// arrives, inspection resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traefik_without_a_snapshot_fails_closed_with_a_request_id() {
    let Ok(traefik_bin) = std::env::var("FASTWAF_TRAEFIK_BIN") else {
        eprintln!("skipped: FASTWAF_TRAEFIK_BIN is not set");
        return;
    };
    let dir = scratch("traefik-nosnap");
    let snapshot_dir = dir.join("snapshot");
    let dp = start_dataplane_with(&snapshot_dir, NoSnapshotAction::Gateway).await;
    let backend = start_backend().await;
    let (traefik, web_addr) = start_traefik(&traefik_bin, &dir, &dp, backend).await;
    assert!(!dp.store.has_snapshot());

    let r = http(
        web_addr,
        "GET",
        "/api/orders/1?q=hello",
        &[("accept", "application/json")],
        b"",
    )
    .await;
    assert_eq!(r.status, 503, "{} {}", r.body_text(), traefik.log_text());
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    let rid = problem_request_id(&r);
    assert_eq!(r.header("x-request-id"), Some(rid.as_str()));
    let ev = dp.capture.wait_for(&rid).await.expect("audit event");
    assert_eq!(ev.decision.reason, Reason::NoSnapshot);
    assert_eq!(ev.decision.action, Action::Block);
    assert_eq!(ev.decision.status, Some(503));
    assert_eq!(ev.notes, vec![fastwaf_core::AuditNote::gateway_fail_mode()]);
    assert_eq!(ev.request.path, "/api/orders/1");
    assert_eq!(ev.request.method, "GET");

    build_snapshot_into(&dir, &snapshot_dir);
    wait_snapshot(&dp).await;
    let r = http(web_addr, "GET", "/api/orders/1?q=hello", &[], b"").await;
    assert_eq!(r.status, 200, "{}", r.body_text());
    let r = http(
        web_addr,
        "GET",
        "/api/orders/1?q=1%27%20or%201%3D1--",
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    drop(traefik);
}
