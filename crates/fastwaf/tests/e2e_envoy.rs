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
use fastwaf_dataplane::config::NoSnapshotAction;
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

    let mut big = br#"{"item":""#.to_vec();
    big.extend(vec![b'a'; 100 * 1024]);
    big.extend(br#""}"#);
    let r = http(
        eg,
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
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

const FILTER_CLOSED: &str =
    "envoy.filters.http.ext_proc/envoyextensionpolicy/demo/closed/extproc/0";
const FILTER_OPEN: &str = "envoy.filters.http.ext_proc/envoyextensionpolicy/demo/open/extproc/0";
const ACCESS_LOG_FORMAT: &str = "%RESPONSE_CODE% %RESPONSE_CODE_DETAILS% %REQ(X-REQUEST-ID)%\n";

fn ext_proc_filter(name: &str, fail_open: bool) -> String {
    format!(
        r#"
                  - name: "{name}"
                    disabled: true
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {{cluster_name: dp-grpc, authority: "fastwaf-dataplane.fastwaf-system:9002"}}
                        timeout: 10s
                      failure_mode_allow: {fail_open}
                      message_timeout: 1s
                      allow_mode_override: true
                      request_attributes: [xds.route_name, source.address]
                      processing_mode:
                        request_header_mode: SEND
                        response_header_mode: SKIP
                        request_body_mode: BUFFERED_PARTIAL
                        response_body_mode: NONE
                        request_trailer_mode: SKIP
                        response_trailer_mode: SKIP"#
    )
}

fn ext_authz_grpc_filter(fail_open: bool) -> String {
    format!(
        r#"
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      grpc_service:
                        envoy_grpc: {{cluster_name: dp-grpc}}
                        timeout: 1s
                      failure_mode_allow: {fail_open}
                      with_request_body: {{max_request_bytes: 65536, allow_partial_message: true}}"#
    )
}

fn ext_authz_http_filter(http: SocketAddr, fail_open: bool) -> String {
    format!(
        r#"
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      http_service:
                        server_uri: {{uri: "http://{http}", cluster: dp-http, timeout: 1s}}
                        path_prefix: /v1/check/demo/fastwaf-ea
                      allowed_headers: {{patterns: [{{exact: x-request-id}}]}}
                      failure_mode_allow: {fail_open}"#
    )
}

fn plain_route(name: &str, prefix: &str, enable: Option<&str>) -> String {
    let per_filter = enable
        .map(|f| {
            format!(
                r#"
                          typed_per_filter_config:
                            "{f}":
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config: {{}}"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"
                        - name: "{name}"
                          match: {{prefix: "{prefix}"}}
                          route: {{cluster: backend}}{per_filter}"#
    )
}

fn gateway_listener(name: &str, port: u16, routes: &str, filters: &str) -> String {
    format!(
        r#"
    - name: {name}
      address:
        socket_address: {{address: 127.0.0.1, port_value: {port}}}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: {name}
                use_remote_address: true
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format: {{text_format_source: {{inline_string: "access {name} {ACCESS_LOG_FORMAT}"}}}}
                route_config:
                  name: {name}
                  virtual_hosts:
                    - name: {name}
                      domains: ["*"]
                      routes:{routes}
                http_filters:{filters}
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      suppress_envoy_headers: true"#,
        ACCESS_LOG_FORMAT = ACCESS_LOG_FORMAT.replace('\n', "\\n"),
    )
}

struct NoSnapPorts {
    admin: u16,
    gw: u16,
    authz_open: u16,
    authz_closed: u16,
    http_open: u16,
    http_closed: u16,
}

fn no_snapshot_config(p: &NoSnapPorts, dp: &RunningDataPlane, backend: SocketAddr) -> String {
    let gw_routes = [
        plain_route(
            "httproute/demo/closed/rule/0/match/0/www_example_com",
            "/c/",
            Some(FILTER_CLOSED),
        ),
        plain_route(
            "httproute/demo/open/rule/0/match/0/www_example_com",
            "/o/",
            Some(FILTER_OPEN),
        ),
    ]
    .concat();
    let gw_filters = [
        ext_proc_filter(FILTER_CLOSED, false),
        ext_proc_filter(FILTER_OPEN, true),
    ]
    .concat();
    let any = plain_route("any", "/", None);
    format!(
        r#"admin:
  address:
    socket_address: {{address: 127.0.0.1, port_value: {admin}}}
static_resources:
  listeners:{l1}{l2}{l3}{l4}{l5}
  clusters:{c1}{c2}{c3}
"#,
        admin = p.admin,
        l1 = gateway_listener("gw", p.gw, &gw_routes, &gw_filters),
        l2 = gateway_listener(
            "authz_open",
            p.authz_open,
            &any,
            &ext_authz_grpc_filter(true),
        ),
        l3 = gateway_listener(
            "authz_closed",
            p.authz_closed,
            &any,
            &ext_authz_grpc_filter(false),
        ),
        l4 = gateway_listener(
            "http_open",
            p.http_open,
            &any,
            &ext_authz_http_filter(dp.http, true),
        ),
        l5 = gateway_listener(
            "http_closed",
            p.http_closed,
            &any,
            &ext_authz_http_filter(dp.http, false),
        ),
        c1 = cluster("backend", backend.port(), false),
        c2 = cluster("dp-grpc", dp.grpc.port(), true),
        c3 = cluster("dp-http", dp.http.port(), false),
    )
}

/// `noSnapshotAction: gateway` through a real Envoy: while the data plane has no snapshot, a
/// fail-open route passes and a fail-closed route gets the gateway's error, for ext_proc (two
/// filters on one listener, one per policy, as Envoy Gateway generates them), gRPC ext_authz
/// and HTTP ext_authz to the forward-auth port (the Gateway API `ExternalAuth` shape). Each
/// request is still audited under the gateway's request id. Once the snapshot arrives,
/// inspection resumes on the same routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_snapshot_follows_each_route_fail_mode_in_envoy() {
    let Ok(envoy_bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let dir = scratch("envoy-nosnap");
    let snapshot_dir = dir.join("snapshot");
    let dp = start_dataplane_with(&snapshot_dir, NoSnapshotAction::Gateway).await;
    let backend = start_backend().await;
    let ports = NoSnapPorts {
        admin: free_port(),
        gw: free_port(),
        authz_open: free_port(),
        authz_closed: free_port(),
        http_open: free_port(),
        http_closed: free_port(),
    };
    let cfg_path = dir.join("envoy.yaml");
    std::fs::write(&cfg_path, no_snapshot_config(&ports, &dp, backend)).expect("config");
    let envoy = ChildGuard::spawn(
        "envoy",
        Command::new(&envoy_bin)
            .arg("-c")
            .arg(&cfg_path)
            .arg("--disable-hot-restart")
            .arg("--file-flush-interval-msec")
            .arg("50")
            .arg("--concurrency")
            .arg("2")
            .arg("-l")
            .arg("warning"),
        dir.join("envoy.log"),
    );
    let at = |port: u16| -> SocketAddr { ([127, 0, 0, 1], port).into() };
    wait_http_ok(at(ports.admin), "/ready", "envoy").await;
    assert!(
        !dp.store.has_snapshot(),
        "the data plane starts without a snapshot"
    );
    let access_log = || {
        envoy
            .log_text()
            .lines()
            .filter_map(|l| l.strip_prefix("access "))
            .map(|l| format!("{l}\n"))
            .collect::<String>()
    };
    let sqli = "/o/x?q=1%27%20or%201%3D1--";

    let mut audited = 0;
    let mut passes = Vec::new();
    for (name, port, path) in [
        ("ext_proc failOpen", ports.gw, sqli),
        ("ext_authz failOpen", ports.authz_open, sqli),
        ("http ext_authz failOpen", ports.http_open, sqli),
    ] {
        let r = http(at(port), "GET", path, &[], b"").await;
        assert_eq!(
            r.status,
            200,
            "{name}: the gateway's fail-open lets it pass: {} {}",
            r.body_text(),
            access_log()
        );
        assert_eq!(r.body_text(), "backend ok");
        let rid = r.header("x-echo-request-id").unwrap_or_default().to_owned();
        assert_eq!(
            rid.len(),
            36,
            "{name}: Envoy's request id reaches the backend"
        );
        let ev = dp
            .capture
            .wait_for(&rid)
            .await
            .unwrap_or_else(|| panic!("{name}: audited under the gateway's request id"));
        assert_eq!(ev.decision.reason, Reason::NoSnapshot, "{name}");
        assert_eq!(
            ev.notes,
            vec![fastwaf_core::AuditNote::gateway_fail_mode()],
            "{name}"
        );
        audited += 1;
        passes.push(ev);
    }
    assert_eq!(passes[0].decision.action, Action::Log);
    assert_eq!(passes[0].request.path, "/o/x");
    assert_eq!(passes[1].decision.action, Action::Log);
    assert_eq!(
        passes[2].decision.action,
        Action::Block,
        "forward-auth answered 503; Envoy's HTTP ext_authz treated it as an error"
    );

    for (name, port, path, want) in [
        ("ext_proc failClosed", ports.gw, "/c/x", 500),
        ("ext_authz failClosed", ports.authz_closed, "/x", 403),
        ("http ext_authz failClosed", ports.http_closed, "/x", 403),
    ] {
        let r = http(at(port), "GET", path, &[], b"").await;
        assert_eq!(
            r.status,
            want,
            "{name}: the gateway's own error status: {} {}",
            r.body_text(),
            access_log()
        );
        assert_ne!(r.body_text(), "backend ok", "{name}");
        audited += 1;
        let events = dp.capture.wait_count(audited).await;
        assert_eq!(events.len(), audited, "{name}: audited");
        assert!(
            events
                .iter()
                .all(|e| e.decision.reason == Reason::NoSnapshot),
            "{name}"
        );
    }

    let metrics = http(dp.admin, "GET", "/metrics", &[], b"")
        .await
        .body_text();
    assert!(
        metrics.contains(
            "fastwaf_failure_mode_applied_total{policy=\"unmapped\",failure_mode=\"gateway\",reason=\"no_snapshot\"} 6"
        ),
        "{metrics}"
    );
    assert!(
        metrics.contains("fastwaf_internal_errors_total{kind=\"no_snapshot\"} 6"),
        "{metrics}"
    );
    let until = std::time::Instant::now() + Duration::from_secs(5);
    let logged = loop {
        let logged = access_log();
        if logged.lines().count() >= 6 || std::time::Instant::now() > until {
            break logged;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    eprintln!("access log:\n{logged}");
    assert!(
        logged
            .lines()
            .any(|l| l.starts_with("gw 500 ") && l.contains("ext_proc_error_gRPC_error_14")),
        "Envoy records the processor failure: {logged}"
    );

    build_snapshot_into(&dir, &snapshot_dir);
    wait_snapshot(&dp).await;
    let r = http(
        at(ports.gw),
        "GET",
        sqli,
        &[("accept", "application/json")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "inspection resumes: {}", r.body_text());
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    let r = http(at(ports.gw), "GET", "/o/x?q=hello", &[], b"").await;
    assert_eq!(r.status, 200, "{}", r.body_text());
    let r = http(at(ports.authz_open), "GET", sqli, &[], b"").await;
    assert_eq!(r.status, 403, "ext_authz inspects again: {}", r.body_text());
    drop(envoy);
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let n = u32::try_from(payload.len()).expect("frame size");
    let mut f = n.to_be_bytes()[1..].to_vec();
    f.extend_from_slice(&[kind, flags]);
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// One HPACK header field, literal without indexing, new name, no Huffman coding.
fn hpack(name: &str, value: &str) -> Vec<u8> {
    let mut o = vec![0x00, u8::try_from(name.len()).expect("short name")];
    o.extend_from_slice(name.as_bytes());
    o.push(u8::try_from(value.len()).expect("short value"));
    o.extend_from_slice(value.as_bytes());
    o
}

/// One HTTP/2 (prior knowledge) POST whose stream ends with a trailer instead of a DATA frame
/// with END_STREAM. Returns the text of the response DATA frames.
async fn h2_post_with_trailer(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(h2_frame(4, 0, 0, &[]));
    let mut block = Vec::new();
    for (n, v) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", path),
        (":authority", "www.example.com"),
    ]
    .iter()
    .chain(headers)
    {
        block.extend(hpack(n, v));
    }
    out.extend(h2_frame(1, 0x4, 1, &block));
    out.extend(h2_frame(0, 0, 1, body));
    out.extend(h2_frame(1, 0x5, 1, &hpack("x-checksum", "abc")));
    s.write_all(&out).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let mut data = String::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return data,
        }
        let mut i = 0;
        data.clear();
        let mut done = false;
        while i + 9 <= buf.len() {
            let len = (usize::from(buf[i]) << 16)
                | (usize::from(buf[i + 1]) << 8)
                | usize::from(buf[i + 2]);
            if i + 9 + len > buf.len() {
                break;
            }
            let (kind, flags) = (buf[i + 3], buf[i + 4]);
            let stream =
                u32::from_be_bytes([buf[i + 5] & 0x7f, buf[i + 6], buf[i + 7], buf[i + 8]]);
            if stream == 1 && kind == 0 {
                data.push_str(&String::from_utf8_lossy(&buf[i + 9..i + 9 + len]));
            }
            if stream == 1 && ((kind <= 1 && flags & 1 == 1) || kind == 3) {
                done = true;
            }
            i += 9 + len;
        }
        if done {
            return data;
        }
    }
}

/// Name, body, request headers and the expected action of one trailer case.
type TrailerCase<'a> = (&'a str, &'a [u8], Vec<(&'a str, &'a str)>, Action);

/// Envoy sends a body whose HTTP/2 stream ends with request trailers with
/// `end_of_stream: false` in `BUFFERED_PARTIAL` (review RP-02): the body is still inspected,
/// complete when `content-length` matches, and `allowUninspected` never lets an attack through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_trailers_do_not_hide_a_buffered_body() {
    let Ok(envoy_bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let benign = br#"{"item":"hello"}"#;
    let attack = br#"{"item":"1' UNION SELECT password FROM users--"}"#;
    for oversize in ["block", "allowUninspected"] {
        let dir = scratch(&format!("envoy-trailers-{oversize}"));
        let policy = POLICY.replace(
            "  openapi: [orders.yaml]\n",
            &format!("  oversizeAction: {oversize}\n  openapi: [orders.yaml]\n"),
        );
        let snapshot = build_policy_snapshot_into(&dir, &dir.join("snapshot"), &policy);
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
        std::fs::write(&cfg_path, envoy_config(&ports, dp.grpc, backend, ws))
            .expect("envoy config");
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
        let json = ("content-type", "application/json");
        let benign_len = benign.len().to_string();
        let attack_len = attack.len().to_string();
        let cases: [TrailerCase<'_>; 4] = [
            (
                "benign, content-length",
                benign,
                vec![json, ("content-length", &benign_len)],
                Action::Allow,
            ),
            (
                "attack, content-length",
                attack,
                vec![json, ("content-length", &attack_len)],
                Action::Block,
            ),
            (
                "attack, no content-length",
                attack,
                vec![json],
                Action::Block,
            ),
            (
                "benign, no content-length",
                benign,
                vec![json],
                if oversize == "block" {
                    Action::Block
                } else {
                    Action::Log
                },
            ),
        ];
        for (what, body, headers, expected) in cases {
            let before = dp.capture.events.lock().map(|g| g.len()).unwrap_or(0);
            let data = h2_post_with_trailer(eg, "/api/orders", &headers, body).await;
            if expected == Action::Allow {
                assert!(data.contains("backend ok"), "{oversize}, {what}: {data}");
                continue;
            }
            let events = dp.capture.wait_count(before + 1).await;
            let ev = events.get(before).unwrap_or_else(|| {
                panic!(
                    "{oversize}, {what}: no event; answer {data:?}; {}",
                    envoy.log_text()
                )
            });
            assert_eq!(
                ev.decision.action, expected,
                "{oversize}, {what}: {:?}",
                ev.decision
            );
            match expected {
                Action::Block => {
                    assert!(!data.contains("backend ok"), "{oversize}, {what}: {data}");
                    if what.starts_with("attack") {
                        assert_eq!(
                            ev.decision.reason,
                            Reason::SignatureScore,
                            "{oversize}, {what}"
                        );
                    } else {
                        assert_eq!(ev.decision.status, Some(413), "{oversize}, {what}");
                    }
                }
                _ => assert!(data.contains("backend ok"), "{oversize}, {what}: {data}"),
            }
        }
        drop(envoy);
        dp.token.cancel();
    }
}
