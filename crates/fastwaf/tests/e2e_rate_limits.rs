//! Local rate limits end to end (FW-R28): a real gateway in front of the data plane answers
//! 429 with `Retry-After` after N requests from one client, other clients pass, and a spoofed
//! `X-Forwarded-For` neither creates a new key nor escapes the limit.
//!
//! Envoy (ext_proc, the Envoy Gateway route-name shape): a listener without trusted hops
//! (the peer is the client) and one with `xff_num_trusted_hops: 1` (Envoy picks the client from
//! `X-Forwarded-For`, the data plane takes `source.address`). Traefik (ForwardAuth): a plain
//! entrypoint and a PROXY protocol entrypoint that gives each connection its own client.
//!
//! Gated: Envoy tests run only when `FASTWAF_ENVOY_BIN` points at an Envoy binary (1.40.x),
//! Traefik tests only with `FASTWAF_TRAEFIK_BIN` (3.x).

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_core::{GatewayKind, HardContext, RateLimitKey, Reason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const FILTER: &str = "envoy.filters.http.ext_proc/envoyextensionpolicy/demo/fastwaf/extproc/0";

/// Three requests per minute per client, burst 3; a route-wide limit far above it.
const POLICY: &str = r#"policy:
  name: demo/orders-api
  mode: enforce-known
  failureMode: failClosed
  messageTimeoutMs: 1000
  openapi: [orders.yaml]
  rateLimits:
    - {name: per-client, key: clientIP, requests: 3, periodMs: 60000, burst: 3}
    - {name: per-route, key: route, requests: 1000, periodMs: 1000, burst: 1000}
bindings:
  routes:
    - {kind: HTTPRoute, namespace: demo, name: orders}
  glue:
    - {namespace: demo, name: fastwaf-traefik, gatewayKind: traefik, glueKind: Middleware, forwardSource: xForwardedHeaders}
unmapped: {action: baseline}
"#;

const LIMIT: usize = 3;

fn build(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("orders.yaml"), OPENAPI).expect("spec");
    std::fs::write(dir.join("policy.yaml"), POLICY).expect("policy");
    let out = dir.join("snapshot");
    fastwaf::devsnap::build_snapshot(&dir.join("policy.yaml"), &[], &out).expect("snapshot");
    out
}

fn addr(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

async fn metrics_text(dp: &RunningDataPlane) -> String {
    http(dp.admin, "GET", "/metrics", &[], b"")
        .await
        .body_text()
}

fn retry_after(r: &HttpResponse) -> u64 {
    r.header("retry-after")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no Retry-After: {:?}", r.headers))
}

/// The audit event of a 429, checked for the rate-limit context.
async fn limited_event(dp: &RunningDataPlane, r: &HttpResponse, client: &str) {
    let ev = dp
        .capture
        .wait_for(&problem_request_id(r))
        .await
        .expect("audit event");
    assert_eq!(ev.decision.reason, Reason::RateLimited);
    assert_eq!(ev.decision.status, Some(429));
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some(client)
    );
    let Some(HardContext::RateLimit(c)) = &ev.hard_context else {
        panic!("no rate-limit context: {ev:?}");
    };
    assert_eq!(c.name, "per-client");
    assert_eq!(c.key, RateLimitKey::ClientIp);
    assert_eq!((c.limit, c.burst, c.window_millis), (3, 3, 60_000));
    assert!(c.observed > 3, "observed {}", c.observed);
    assert_eq!(c.scope, "pod");
    assert!(
        (1..=60).contains(&c.retry_after_seconds),
        "{}",
        c.retry_after_seconds
    );
}

// ---------------------------------------------------------------- Envoy

fn listener(name: &str, port: u16, hops: u32) -> String {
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
                xff_num_trusted_hops: {hops}
                route_config:
                  name: {name}
                  virtual_hosts:
                    - name: {name}
                      domains: ["*"]
                      routes:
                        - name: "httproute/demo/orders/rule/0/match/0/www_example_com"
                          match: {{prefix: "/"}}
                          route: {{cluster: backend}}
                          typed_per_filter_config:
                            "{FILTER}":
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config: {{}}
                http_filters:
                  - name: "{FILTER}"
                    disabled: true
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {{cluster_name: fastwaf}}
                        timeout: 10s
                      failure_mode_allow: false
                      message_timeout: 2s
                      request_attributes: [xds.route_name, source.address]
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

fn envoy_config(admin: u16, peer: u16, hops: u16, dp: SocketAddr, backend: SocketAddr) -> String {
    format!(
        r#"admin:
  address:
    socket_address: {{address: 127.0.0.1, port_value: {admin}}}
static_resources:
  listeners:{l1}{l2}
  clusters:
    - name: fastwaf
      type: STATIC
      connect_timeout: 1s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {{}}
      load_assignment:
        cluster_name: fastwaf
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {dp_port}}}
    - name: backend
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: backend
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {backend_port}}}
"#,
        l1 = listener("peer", peer, 0),
        l2 = listener("hops", hops, 1),
        dp_port = dp.port(),
        backend_port = backend.port(),
    )
}

async fn get(port: u16, xff: Option<&str>) -> HttpResponse {
    let mut headers = vec![("accept", "application/json")];
    if let Some(x) = xff {
        headers.push(("x-forwarded-for", x));
    }
    http(addr(port), "GET", "/api/orders/7", &headers, b"").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envoy_rate_limit_per_client() {
    let Ok(bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let dir = scratch("rl-envoy");
    let dp = start_dataplane(&build(&dir)).await;
    let backend = start_backend().await;
    let (admin, peer, hops) = (free_port(), free_port(), free_port());
    let path = dir.join("envoy.yaml");
    std::fs::write(&path, envoy_config(admin, peer, hops, dp.grpc, backend)).expect("config");
    let envoy = ChildGuard::spawn(
        "envoy",
        Command::new(&bin)
            .arg("-c")
            .arg(&path)
            .arg("--disable-hot-restart")
            .arg("--concurrency")
            .arg("2")
            .arg("-l")
            .arg("warning"),
        dir.join("envoy.log"),
    );
    wait_http_ok(addr(admin), "/ready", "envoy").await;

    // Envoy picks the client from X-Forwarded-For (one trusted hop). Client A gets its burst,
    // then 429 with Retry-After.
    for i in 0..LIMIT {
        let r = get(hops, Some("203.0.113.10")).await;
        assert_eq!(
            r.status,
            200,
            "request {i}: {} {}",
            r.body_text(),
            envoy.log_text()
        );
    }
    let r = get(hops, Some("203.0.113.10")).await;
    assert_eq!(r.status, 429, "{}", r.body_text());
    let wait = retry_after(&r);
    assert!((15..=20).contains(&wait), "Retry-After {wait}");
    limited_event(&dp, &r, "203.0.113.10").await;

    // Other clients are not affected.
    for c in ["203.0.113.11", "198.51.100.12"] {
        let r = get(hops, Some(c)).await;
        assert_eq!(r.status, 200, "{c}: {}", r.body_text());
    }
    // Prepending addresses does not escape: Envoy trusts one hop, the client stays A.
    for spoof in ["198.51.100.99, 203.0.113.10", "10.0.0.1,203.0.113.10"] {
        let r = get(hops, Some(spoof)).await;
        assert_eq!(r.status, 429, "spoofed {spoof}: {}", r.body_text());
    }

    // No trusted hops: the peer is the client. Varying X-Forwarded-For creates no new key.
    for i in 0..LIMIT {
        let xff = format!("198.51.100.{}", i + 1);
        let r = get(peer, Some(&xff)).await;
        assert_eq!(r.status, 200, "request {i}: {}", r.body_text());
    }
    for i in 0..3 {
        let xff = format!("203.0.113.{}", 100 + i);
        let r = get(peer, Some(&xff)).await;
        assert_eq!(r.status, 429, "spoofed {xff}: {}", r.body_text());
        if i == 0 {
            limited_event(&dp, &r, "127.0.0.1").await;
        }
    }

    let text = metrics_text(&dp).await;
    let line = r#"fastwaf_rate_limited_total{policy="demo/orders-api",limit="per-client",binding="httproute/demo/orders/rule/0"} "#;
    let count: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix(line))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {line}\n{text}"));
    assert_eq!(count, 6, "{text}");
    assert!(text.contains("fastwaf_rate_limit_keys "), "{text}");
    drop(envoy);
}

// ---------------------------------------------------------------- Traefik

struct TraefikPorts {
    ping: u16,
    web: u16,
    pp: u16,
}

async fn start_traefik(
    bin: &str,
    dir: &Path,
    dp: &RunningDataPlane,
    backend: SocketAddr,
) -> (ChildGuard, TraefikPorts) {
    let p = TraefikPorts {
        ping: free_port(),
        web: free_port(),
        pp: free_port(),
    };
    let dynamic = format!(
        r#"http:
  routers:
    web:
      entryPoints: ["web"]
      rule: "PathPrefix(`/`)"
      service: backend
      middlewares: ["fastwaf"]
    pp:
      entryPoints: ["pp"]
      rule: "PathPrefix(`/`)"
      service: backend
      middlewares: ["fastwaf"]
  middlewares:
    fastwaf:
      forwardAuth:
        address: "http://127.0.0.1:{dp_port}/v1/check/demo/fastwaf-traefik"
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
        dp_port = dp.http.port()
    );
    let dynamic_path = dir.join("dynamic.yaml");
    std::fs::write(&dynamic_path, dynamic).expect("dynamic config");
    let static_cfg = format!(
        r#"entryPoints:
  ping:
    address: "127.0.0.1:{ping}"
  web:
    address: "127.0.0.1:{web}"
  pp:
    address: "127.0.0.1:{pp}"
    proxyProtocol:
      trustedIPs: ["127.0.0.1/32"]
ping:
  entryPoint: ping
providers:
  file:
    filename: "{file}"
    watch: false
log:
  level: ERROR
"#,
        ping = p.ping,
        web = p.web,
        pp = p.pp,
        file = dynamic_path.display()
    );
    let static_path = dir.join("traefik.yaml");
    std::fs::write(&static_path, static_cfg).expect("static config");
    let traefik = ChildGuard::spawn(
        "traefik",
        Command::new(bin).arg(format!("--configFile={}", static_path.display())),
        dir.join("traefik.log"),
    );
    wait_http_ok(addr(p.ping), "/ping", "traefik").await;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let r = proxied(p.pp, "192.0.2.250", None).await;
        if r.status != 0 && r.status != 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "traefik routes not ready: {} {}",
            r.status,
            traefik.log_text()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (traefik, p)
}

/// One request through the PROXY protocol entrypoint with `client` as the source, optionally
/// claiming another address in `X-Forwarded-For`.
async fn proxied(port: u16, client: &str, xff: Option<&str>) -> HttpResponse {
    let mut s = TcpStream::connect(addr(port)).await.expect("connect");
    let xff = xff
        .map(|x| format!("X-Forwarded-For: {x}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "PROXY TCP4 {client} 127.0.0.1 40000 {port}\r\nGET /api/orders/7 HTTP/1.1\r\nHost: www.example.com\r\nAccept: application/json\r\n{xff}Connection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await;
    parse_response(&raw)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traefik_rate_limit_per_client() {
    let Ok(bin) = std::env::var("FASTWAF_TRAEFIK_BIN") else {
        eprintln!("skipped: FASTWAF_TRAEFIK_BIN is not set");
        return;
    };
    let dir = scratch("rl-traefik");
    let dp = start_dataplane(&build(&dir)).await;
    let backend = start_backend().await;
    let (traefik, p) = start_traefik(&bin, &dir, &dp, backend).await;

    // PROXY protocol: each connection's source is the client.
    for i in 0..LIMIT {
        let r = proxied(p.pp, "203.0.113.20", None).await;
        assert_eq!(
            r.status,
            200,
            "request {i}: {} {}",
            r.body_text(),
            traefik.log_text()
        );
    }
    let r = proxied(p.pp, "203.0.113.20", None).await;
    assert_eq!(r.status, 429, "{}", r.body_text());
    let wait = retry_after(&r);
    assert!((15..=20).contains(&wait), "Retry-After {wait}");
    limited_event(&dp, &r, "203.0.113.20").await;
    for c in ["203.0.113.21", "198.51.100.22"] {
        let r = proxied(p.pp, c, None).await;
        assert_eq!(r.status, 200, "{c}: {}", r.body_text());
    }
    // Traefik replaces X-Forwarded-For with its peer: a claimed address does not escape.
    let r = proxied(p.pp, "203.0.113.20", Some("198.51.100.200")).await;
    assert_eq!(r.status, 429, "spoofed: {}", r.body_text());

    // The plain entrypoint: the peer (127.0.0.1) is the client whatever the header claims.
    for i in 0..LIMIT {
        let xff = format!("198.51.100.{}", 30 + i);
        let r = http(
            addr(p.web),
            "GET",
            "/api/orders/7",
            &[("accept", "application/json"), ("x-forwarded-for", &xff)],
            b"",
        )
        .await;
        assert_eq!(r.status, 200, "request {i}: {}", r.body_text());
    }
    let r = http(
        addr(p.web),
        "GET",
        "/api/orders/7",
        &[
            ("accept", "application/json"),
            ("x-forwarded-for", "203.0.113.77"),
        ],
        b"",
    )
    .await;
    assert_eq!(r.status, 429, "spoofed: {}", r.body_text());
    assert!(retry_after(&r) >= 1);
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.gateway, GatewayKind::Traefik);
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("127.0.0.1")
    );

    let text = metrics_text(&dp).await;
    assert!(
        text.contains(r#"fastwaf_rate_limited_total{policy="demo/orders-api",limit="per-client",binding="middleware/demo/fastwaf-traefik"} 3"#),
        "{text}"
    );
    drop(traefik);
}
