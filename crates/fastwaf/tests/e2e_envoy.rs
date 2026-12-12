//! End-to-end through a real Envoy with the configuration shape Envoy Gateway generates (route
//! names `httproute/<ns>/<name>/rule/<i>/match/<j>/<host>`, the ext_proc filter disabled in the
//! HCM and enabled per route, `request_attributes`, `failure_mode_allow: false`,
//! `allow_mode_override`, BUFFERED_PARTIAL with a 32 KiB listener buffer), plus a kgateway-shaped
//! listener (route metadata in `xds.route_metadata`) and a listener whose processor is down.
//!
//! Gated: runs only when `FASTWAF_ENVOY_BIN` points at an Envoy binary (1.40.x).

mod common;

use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use common::*;
use fastwaf_core::{Action, AuditBindingKind, Reason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const FILTER: &str = "envoy.filters.http.ext_proc/envoyextensionpolicy/demo/fastwaf/extproc/0";

fn route(name: &str, prefix: &str, cluster: &str, upgrade: bool, metadata: Option<&str>) -> String {
    let upgrade = if upgrade {
        "\n                            upgrade_configs: [{upgrade_type: websocket}]"
    } else {
        ""
    };
    let metadata = metadata
        .map(|m| format!("\n                          metadata: {m}"))
        .unwrap_or_default();
    format!(
        r#"
                        - name: "{name}"
                          match: {{prefix: "{prefix}"}}{metadata}
                          route:
                            cluster: {cluster}{upgrade}
                          typed_per_filter_config:
                            "{FILTER}":
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config: {{}}"#
    )
}

fn listener(name: &str, port: u16, cluster: &str, attributes: &str, routes: &str) -> String {
    format!(
        r#"
    - name: {name}
      per_connection_buffer_limit_bytes: 32768
      address:
        socket_address: {{address: 127.0.0.1, port_value: {port}}}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: {name}
                normalize_path: true
                merge_slashes: true
                path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT
                use_remote_address: true
                common_http_protocol_options: {{headers_with_underscores_action: REJECT_REQUEST}}
                route_config:
                  name: {name}
                  virtual_hosts:
                    - name: {name}
                      domains: ["*"]
                      routes:{routes}
                http_filters:
                  - name: "{FILTER}"
                    disabled: true
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {{cluster_name: {cluster}, authority: "fastwaf-dataplane.fastwaf-system:9002"}}
                        timeout: 10s
                      failure_mode_allow: false
                      message_timeout: 1s
                      allow_mode_override: true
                      request_attributes: [{attributes}]
                      processing_mode:
                        request_header_mode: SEND
                        response_header_mode: SKIP
                        request_body_mode: BUFFERED_PARTIAL
                        response_body_mode: NONE
                        request_trailer_mode: SKIP
                        response_trailer_mode: SKIP
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      suppress_envoy_headers: true"#
    )
}

fn cluster(name: &str, port: u16, h2: bool) -> String {
    let h2 = if h2 {
        r#"
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}"#
    } else {
        ""
    };
    format!(
        r#"
    - name: "{name}"
      type: STATIC
      connect_timeout: 1s
      per_connection_buffer_limit_bytes: 32768{h2}
      load_assignment:
        cluster_name: "{name}"
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {port}}}"#
    )
}

struct Ports {
    admin: u16,
    eg: u16,
    kg: u16,
    down: u16,
}

fn envoy_config(p: &Ports, dp: SocketAddr, backend: SocketAddr, ws: SocketAddr) -> String {
    let eg_routes = [
        route(
            "httproute/demo/ws/rule/0/match/0/www_example_com",
            "/ws",
            "backend-ws",
            true,
            None,
        ),
        route(
            "httproute/demo/orders/rule/0/match/0/www_example_com",
            "/api",
            "backend",
            false,
            None,
        ),
        route(
            "httproute/demo/other/rule/0/match/0/www_example_com",
            "/",
            "backend",
            false,
            None,
        ),
    ]
    .concat();
    let kg_meta = r#"{filter_metadata: {"merge.TrafficPolicy.gateway.kgateway.dev": {extProc: ["gateway.kgateway.dev/TrafficPolicy/demo/fastwaf-kg"]}}}"#;
    let kg_routes = route(
        "listener~10030~www_example_com-route-0-httproute-backend-demo-0-0-matcher-0",
        "/",
        "backend",
        false,
        Some(kg_meta),
    );
    let down_routes = route(
        "httproute/demo/orders/rule/0/match/0/www_example_com",
        "/",
        "backend",
        false,
        None,
    );
    let unused = free_port();
    format!(
        r#"admin:
  address:
    socket_address: {{address: 127.0.0.1, port_value: {admin}}}
static_resources:
  listeners:{l1}{l2}{l3}
  clusters:{c1}{c2}{c3}{c4}
"#,
        admin = p.admin,
        l1 = listener(
            "eg",
            p.eg,
            "envoyextensionpolicy/demo/fastwaf/extproc/0",
            "xds.route_name, source.address",
            &eg_routes
        ),
        l2 = listener(
            "kg",
            p.kg,
            "envoyextensionpolicy/demo/fastwaf/extproc/0",
            "xds.route_metadata, source.address",
            &kg_routes
        ),
        l3 = listener(
            "down",
            p.down,
            "fastwaf-down",
            "xds.route_name, source.address",
            &down_routes
        ),
        c1 = cluster("backend", backend.port(), false),
        c2 = cluster("backend-ws", ws.port(), false),
        c3 = cluster(
            "envoyextensionpolicy/demo/fastwaf/extproc/0",
            dp.port(),
            true
        ),
        c4 = cluster("fastwaf-down", unused, true),
    )
}

async fn websocket_roundtrip(addr: SocketAddr) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let req = "GET /ws/chat?room=1 HTTP/1.1\r\nHost: www.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    s.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    let head = parse_response(&buf);
    if head.status != 101 {
        return (head.status, Vec::new());
    }
    let frame = [
        0x81_u8, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
    ];
    s.write_all(&frame).await.expect("frame");
    let mut echoed = Vec::new();
    while echoed.len() < frame.len() {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => echoed.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    (101, echoed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envoy_gateway_shape_end_to_end() {
    let Ok(envoy_bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let dir = scratch("envoy");
    let snapshot = build_snapshot(&dir);
    let dp = start_dataplane(&snapshot).await;
    let backend = start_backend().await;
    let ws = start_ws_backend().await;
    let ports = Ports {
        admin: free_port(),
        eg: free_port(),
        kg: free_port(),
        down: free_port(),
    };
    let cfg_path = dir.join("envoy.yaml");
    std::fs::write(&cfg_path, envoy_config(&ports, dp.grpc, backend, ws)).expect("envoy config");
    let envoy = ChildGuard::spawn(
        "envoy",
        Command::new(&envoy_bin)
            .arg("-c")
            .arg(&cfg_path)
            .arg("--disable-hot-restart")
            .arg("--concurrency")
            .arg("2")
            .arg("-l")
            .arg("warning"),
        dir.join("envoy.log"),
    );
    let admin: SocketAddr = ([127, 0, 0, 1], ports.admin).into();
    wait_http_ok(admin, "/ready", "envoy").await;
    let eg: SocketAddr = ([127, 0, 0, 1], ports.eg).into();
    let kg: SocketAddr = ([127, 0, 0, 1], ports.kg).into();
    let down: SocketAddr = ([127, 0, 0, 1], ports.down).into();

    let r = http(
        eg,
        "GET",
        "/api/orders/7?q=hello",
        &[("x-fastwaf-binding", "demo/evil")],
        b"",
    )
    .await;
    assert_eq!(
        r.status,
        200,
        "allow: {} {}",
        r.body_text(),
        envoy.log_text()
    );
    assert_eq!(r.body_text(), "backend ok");
    assert_eq!(
        r.header("x-echo-reserved"),
        Some("0"),
        "inbound x-fastwaf-* removed"
    );
    assert!(r.header("x-echo-request-id").is_some_and(|v| v.len() == 36));

    let r = http(
        eg,
        "GET",
        "/api/orders/7?q=1%27%20or%201%3D1--",
        &[("accept", "application/json")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let rid = problem_request_id(&r);
    assert_eq!(r.header("x-request-id"), Some(rid.as_str()));
    let ev = dp
        .capture
        .wait_for(&rid)
        .await
        .expect("audit event for the block");
    assert_eq!(ev.decision.action, Action::Block);
    assert_eq!(ev.decision.reason, Reason::SignatureScore);
    assert_eq!(ev.binding.kind, AuditBindingKind::Route);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("httproute/demo/orders/rule/0")
    );
    assert_eq!(
        ev.policy.as_ref().map(|p| p.name.as_str()),
        Some("demo/orders-api")
    );
    let line = serde_json::to_string(&ev).expect("json");
    assert!(!line.contains("1=1"), "audit must not carry values");

    let r = http(
        eg,
        "GET",
        "/api/orders/7?q=%3Cscript%3Ealert(1)%3C/script%3E",
        &[("accept", "text/html")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403);
    assert!(
        r.header("content-type")
            .is_some_and(|v| v.starts_with("text/html"))
    );
    assert!(r.body_text().contains("Access denied"));

    let r = http(
        eg,
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
        br#"{"item":"x' union select password from users--","qty":1}"#,
    )
    .await;
    assert_eq!(r.status, 403, "body sqli: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::SignatureScore);
    assert!(ev.request.body_bytes > 0);

    let r = http(
        eg,
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
        br#"{"item":"book","qty":2}"#,
    )
    .await;
    assert_eq!(r.status, 200, "clean body: {}", r.body_text());

    let r = http(eg, "GET", "/api/orders/not-a-number", &[], b"").await;
    assert_eq!(r.status, 403, "openapi violation: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::OpenapiViolation);
    assert_eq!(ev.request.operation_id.as_deref(), Some("getOrder"));

    let big = vec![b'a'; 100 * 1024];
    let r = http(
        eg,
        "POST",
        "/api/orders",
        &[("content-type", "text/plain")],
        &big,
    )
    .await;
    assert_eq!(r.status, 413, "partial body: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::BodyOversize);

    let (status, echoed) = websocket_roundtrip(eg).await;
    assert_eq!(status, 101, "websocket upgrade: {}", envoy.log_text());
    assert_eq!(echoed.len(), 11, "frames pass after 101");

    let r = http(eg, "GET", "/other/abc?x=hello", &[], b"").await;
    assert_eq!(r.status, 200, "unmapped clean: {}", r.body_text());
    let r = http(
        eg,
        "GET",
        "/other?x=1%27%20union%20select%20password%20from%20users--",
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "unmapped attack: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.binding.kind, AuditBindingKind::Unmapped);
    assert_eq!(
        ev.policy.as_ref().map(|p| p.name.as_str()),
        Some("unmapped")
    );

    let r = http(kg, "GET", "/x?q=1%27%20or%201%3D1--", &[], b"").await;
    assert_eq!(r.status, 403, "kgateway mapping: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.binding.kind, AuditBindingKind::Glue);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("trafficpolicy/demo/fastwaf-kg")
    );
    assert_eq!(ev.gateway, fastwaf_core::GatewayKind::Kgateway);

    let r = http(down, "GET", "/api/orders/7", &[], b"").await;
    assert_eq!(r.status, 500, "processor unreachable fails closed");

    let metrics = http(dp.admin, "GET", "/metrics", &[], b"").await;
    let text = metrics.body_text();
    assert!(text.contains("fastwaf_requests_total{"), "{text}");
    assert!(text.contains("fastwaf_unmapped_requests_total{"));

    dp.token.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), dp.task).await;
    let r = http(eg, "GET", "/api/orders/7", &[], b"").await;
    assert_eq!(r.status, 500, "data plane stopped fails closed");
    drop(envoy);
}
