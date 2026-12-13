//! Gateway trust end to end: mTLS between a real gateway and the data plane (FW-R93) and the
//! client address behind proxies (contract §7.9).
//!
//! Envoy: ext_proc clusters with an `UpstreamTlsContext` the way Envoy Gateway, kgateway and
//! Istio configure a TLS backend (client certificate, CA, SNI, SAN match), plus clusters
//! without a client certificate, with a foreign client certificate, in plain text and trusting
//! the wrong CA; listeners with and without `xff_num_trusted_hops`. Traefik: ForwardAuth over
//! `https` with `tls.ca`/`cert`/`key`, the same negative cases, a PROXY protocol entrypoint and
//! a CDN header. Both rotate the data-plane certificate and client CA under load.
//!
//! Gated: Envoy tests run only when `FASTWAF_ENVOY_BIN` points at an Envoy binary (1.40.x),
//! Traefik tests only with `FASTWAF_TRAEFIK_BIN` (3.x).

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use fastwaf_core::{GatewayKind, Reason};
use fastwaf_dataplane::DataPlaneConfig;
use fastwaf_dataplane::config::{ClientIpRule, ForwardHeader, TlsListener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const FILTER: &str = "envoy.filters.http.ext_proc/envoyextensionpolicy/demo/fastwaf/extproc/0";
const SNI: &str = "fastwaf-dataplane.fastwaf-system.svc";

const POLICY: &str = r#"policy:
  name: demo/orders-api
  mode: enforce-known
  failureMode: failClosed
  messageTimeoutMs: 1000
  openapi: [orders.yaml]
  staticRules:
    - name: deny-test-net
      action: deny
      comment: test network blocked on one path
      match:
        sourceCIDRs: [203.0.113.0/24]
        methods: []
        paths: [{type: Exact, value: /api/orders/13}]
        headers: []
bindings:
  routes:
    - {kind: HTTPRoute, namespace: demo, name: orders}
  glue:
    - {namespace: demo, name: fastwaf-kg, gatewayKind: kgateway, glueKind: TrafficPolicy}
    - {namespace: demo, name: fastwaf-traefik, gatewayKind: traefik, glueKind: Middleware, forwardSource: xForwardedHeaders}
unmapped: {action: baseline}
"#;

fn certs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fastwaf-dataplane/tests/certs/gateway")
}

fn cert(name: &str) -> String {
    certs().join(name).display().to_string()
}

/// Copies through a temporary file and a rename, as a Secret volume update does.
fn replace(from: &Path, to: &Path) {
    let tmp = to.with_extension("tmp");
    std::fs::copy(from, &tmp).expect("copy");
    std::fs::rename(&tmp, to).expect("rename");
}

fn build_policy_snapshot(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("orders.yaml"), OPENAPI).expect("spec");
    std::fs::write(dir.join("policy.yaml"), POLICY).expect("policy");
    let out = dir.join("snapshot");
    fastwaf::devsnap::build_snapshot(&dir.join("policy.yaml"), &[], &out).expect("snapshot build");
    out
}

/// Server files the data plane reads, in `dir/tls` so tests can rotate them.
struct ServerFiles {
    crt: PathBuf,
    key: PathBuf,
    ca: PathBuf,
}

fn server_files(dir: &Path) -> ServerFiles {
    let tls = dir.join("tls");
    std::fs::create_dir_all(&tls).expect("tls dir");
    let f = ServerFiles {
        crt: tls.join("tls.crt"),
        key: tls.join("tls.key"),
        ca: tls.join("ca.crt"),
    };
    replace(&certs().join("server.crt"), &f.crt);
    replace(&certs().join("server.key"), &f.key);
    replace(&certs().join("ca.crt"), &f.ca);
    f
}

fn gateway_tls(cfg: &mut DataPlaneConfig, f: &ServerFiles) {
    let g = &mut cfg.tls.gateway;
    g.enabled = true;
    g.cert_file = Some(f.crt.clone());
    g.key_file = Some(f.key.clone());
    g.client_ca_file = Some(f.ca.clone());
    g.reload_seconds = 1;
    g.handshake_timeout_seconds = 2;
    g.listeners = vec![TlsListener::Grpc, TlsListener::Http];
}

async fn metrics_text(dp: &RunningDataPlane) -> String {
    http(dp.admin, "GET", "/metrics", &[], b"")
        .await
        .body_text()
}

async fn wait_metric(dp: &RunningDataPlane, needle: &str) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let text = metrics_text(dp).await;
        if text.contains(needle) {
            return;
        }
        assert!(Instant::now() < until, "metric {needle} missing:\n{text}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn counter(text: &str, prefix: &str) -> u64 {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------- Envoy

#[derive(Clone, Copy)]
enum Upstream {
    /// TLS with the client certificate.
    Mtls,
    /// TLS without a client certificate.
    NoCert,
    /// TLS with a client certificate from a foreign CA.
    Rogue,
    /// h2c.
    Plain,
    /// TLS with the client certificate, trusting the wrong CA for the data plane.
    WrongCa,
}

fn cluster(name: &str, port: u16, up: Upstream) -> String {
    let tls_cert = |c: &str| {
        format!(
            r#"
            tls_certificates:
              - certificate_chain: {{filename: "{}"}}
                private_key: {{filename: "{}"}}"#,
            cert(&format!("{c}.crt")),
            cert(&format!("{c}.key"))
        )
    };
    let tls = |client: Option<&str>, ca: &str| {
        format!(
            r#"
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: {SNI}
          common_tls_context:
            alpn_protocols: [h2]{certs}
            validation_context:
              trusted_ca: {{filename: "{ca}"}}
              match_typed_subject_alt_names:
                - san_type: DNS
                  matcher: {{exact: {SNI}}}"#,
            certs = client.map(tls_cert).unwrap_or_default(),
            ca = cert(ca),
        )
    };
    let socket = match up {
        Upstream::Mtls => tls(Some("client"), "ca.crt"),
        Upstream::NoCert => tls(None, "ca.crt"),
        Upstream::Rogue => tls(Some("rogue-client"), "ca.crt"),
        Upstream::Plain => String::new(),
        Upstream::WrongCa => tls(Some("client"), "ca2.crt"),
    };
    format!(
        r#"
    - name: "{name}"
      type: STATIC
      connect_timeout: 1s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          common_http_protocol_options: {{max_requests_per_connection: 4}}
          explicit_http_config:
            http2_protocol_options: {{}}{socket}
      load_assignment:
        cluster_name: "{name}"
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {port}}}"#
    )
}

fn backend_cluster(port: u16) -> String {
    format!(
        r#"
    - name: backend
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: backend
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {port}}}"#
    )
}

/// A listener on `port` whose ext_proc filter uses `cluster`; `kg` gives it the kgateway route
/// metadata shape, otherwise Envoy Gateway route names; `hops` sets `xff_num_trusted_hops`.
fn listener(name: &str, port: u16, cluster: &str, kg: bool, hops: u32) -> String {
    let (route_name, metadata, attributes) = if kg {
        (
            "listener~10030~www_example_com-route-0-httproute-backend-demo-0-0-matcher-0",
            r#"
                          metadata: {filter_metadata: {"merge.TrafficPolicy.gateway.kgateway.dev": {extProc: ["gateway.kgateway.dev/TrafficPolicy/demo/fastwaf-kg"]}}}"#,
            "xds.route_metadata, source.address",
        )
    } else {
        (
            "httproute/demo/orders/rule/0/match/0/www_example_com",
            "",
            "xds.route_name, source.address",
        )
    };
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
                        - name: "{route_name}"
                          match: {{prefix: "/"}}{metadata}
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
                        envoy_grpc: {{cluster_name: {cluster}}}
                        timeout: 10s
                      failure_mode_allow: false
                      message_timeout: 2s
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

struct EnvoyPorts {
    admin: u16,
    mtls: u16,
    kg: u16,
    hops: u16,
    nocert: u16,
    rogue: u16,
    plain: u16,
    wrongca: u16,
}

fn envoy_config(p: &EnvoyPorts, dp: SocketAddr, backend: SocketAddr) -> String {
    let listeners = [
        listener("mtls", p.mtls, "fastwaf-mtls", false, 0),
        listener("kg", p.kg, "fastwaf-mtls", true, 0),
        listener("hops", p.hops, "fastwaf-mtls", false, 1),
        listener("nocert", p.nocert, "fastwaf-nocert", false, 0),
        listener("rogue", p.rogue, "fastwaf-rogue", false, 0),
        listener("plain", p.plain, "fastwaf-plain", false, 0),
        listener("wrongca", p.wrongca, "fastwaf-wrongca", false, 0),
    ]
    .concat();
    let clusters = [
        cluster("fastwaf-mtls", dp.port(), Upstream::Mtls),
        cluster("fastwaf-nocert", dp.port(), Upstream::NoCert),
        cluster("fastwaf-rogue", dp.port(), Upstream::Rogue),
        cluster("fastwaf-plain", dp.port(), Upstream::Plain),
        cluster("fastwaf-wrongca", dp.port(), Upstream::WrongCa),
        backend_cluster(backend.port()),
    ]
    .concat();
    format!(
        r#"admin:
  address:
    socket_address: {{address: 127.0.0.1, port_value: {admin}}}
static_resources:
  listeners:{listeners}
  clusters:{clusters}
"#,
        admin = p.admin
    )
}

fn addr(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

async fn start_envoy(
    bin: &str,
    dir: &Path,
    dp: &RunningDataPlane,
    backend: SocketAddr,
) -> (ChildGuard, EnvoyPorts) {
    let p = EnvoyPorts {
        admin: free_port(),
        mtls: free_port(),
        kg: free_port(),
        hops: free_port(),
        nocert: free_port(),
        rogue: free_port(),
        plain: free_port(),
        wrongca: free_port(),
    };
    let path = dir.join("envoy.yaml");
    std::fs::write(&path, envoy_config(&p, dp.grpc, backend)).expect("envoy config");
    let envoy = ChildGuard::spawn(
        "envoy",
        Command::new(bin)
            .arg("-c")
            .arg(&path)
            .arg("--disable-hot-restart")
            .arg("--concurrency")
            .arg("2")
            .arg("-l")
            .arg("warning"),
        dir.join("envoy.log"),
    );
    wait_http_ok(addr(p.admin), "/ready", "envoy").await;
    (envoy, p)
}

/// mTLS matrix through a real Envoy, then rotation of the data-plane certificate and client CA
/// under load with zero failed requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envoy_mtls_to_the_data_plane() {
    let Ok(bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let dir = scratch("trust-envoy-mtls");
    let snapshot = build_snapshot(&dir);
    let files = server_files(&dir);
    let dp = start_dataplane_configured(&snapshot, |cfg| gateway_tls(cfg, &files)).await;
    wait_snapshot(&dp).await;
    let backend = start_backend().await;
    let (envoy, p) = start_envoy(&bin, &dir, &dp, backend).await;

    let r = http(addr(p.mtls), "GET", "/api/orders/7?q=hello", &[], b"").await;
    assert_eq!(
        r.status,
        200,
        "inspected over mTLS: {} {}",
        r.body_text(),
        envoy.log_text()
    );
    assert_eq!(r.body_text(), "backend ok");
    let r = http(
        addr(p.mtls),
        "GET",
        "/api/orders/7?q=1%27%20or%201%3D1--",
        &[("accept", "application/json")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "attack blocked over mTLS: {}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::SignatureScore);

    for (port, result, what) in [
        (
            p.nocert,
            "no_client_cert",
            "a gateway without a client certificate",
        ),
        (
            p.rogue,
            "unknown_ca",
            "a client certificate from another CA",
        ),
        (p.plain, "plaintext", "plain text"),
        (
            p.wrongca,
            "peer_alert",
            "a gateway that does not trust the data-plane CA",
        ),
    ] {
        let r = http(addr(port), "GET", "/api/orders/7?q=hello", &[], b"").await;
        assert!(
            r.status >= 500,
            "{what} must not pass: {} {}",
            r.status,
            r.body_text()
        );
        assert_ne!(r.body_text(), "backend ok", "{what}");
        wait_metric(
            &dp,
            &format!(
                r#"fastwaf_gateway_tls_handshakes_total{{listener="grpc",result="{result}"}}"#
            ),
        )
        .await;
    }

    // Rotation under load: a new server certificate and a CA bundle with the next CA. Envoy
    // opens a new connection every 4 streams, so new handshakes happen throughout.
    let before = metrics_text(&dp).await;
    let ok_prefix = r#"fastwaf_gateway_tls_handshakes_total{listener="grpc",result="ok"}"#;
    let handshakes_before = counter(&before, ok_prefix);
    let mtls = addr(p.mtls);
    let load = tokio::spawn(async move {
        let mut statuses = Vec::new();
        let until = Instant::now() + Duration::from_secs(6);
        while Instant::now() < until {
            statuses.push(
                http(mtls, "GET", "/api/orders/7?q=load", &[], b"")
                    .await
                    .status,
            );
        }
        statuses
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    replace(&certs().join("server2.key"), &files.key);
    replace(&certs().join("server2.crt"), &files.crt);
    replace(&certs().join("ca-bundle.crt"), &files.ca);
    let statuses = load.await.expect("load");
    assert!(statuses.len() > 20, "load ran: {}", statuses.len());
    assert!(
        statuses.iter().all(|s| *s == 200),
        "no failed request during rotation: {statuses:?}"
    );
    wait_metric(&dp, r#"fastwaf_gateway_tls_reloads_total{result="ok"} 1"#).await;
    let after = metrics_text(&dp).await;
    assert!(
        counter(&after, ok_prefix) > handshakes_before + 2,
        "new handshakes after the rotation: {after}"
    );
    let r = http(addr(p.mtls), "GET", "/api/orders/7?q=after", &[], b"").await;
    assert_eq!(r.status, 200);
    drop(envoy);
}

/// Client address through a real Envoy: the default trusts only the peer (a spoofed
/// X-Forwarded-For changes nothing), trusted proxies walk the chain, Envoy's own trusted hops
/// are used as is; static CIDR rules match the resolved address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envoy_client_ip_behind_proxies() {
    let Ok(bin) = std::env::var("FASTWAF_ENVOY_BIN") else {
        eprintln!("skipped: FASTWAF_ENVOY_BIN is not set");
        return;
    };
    let dir = scratch("trust-envoy-ip");
    let snapshot = build_policy_snapshot(&dir);
    let files = server_files(&dir);
    let dp = start_dataplane_configured(&snapshot, |cfg| {
        gateway_tls(cfg, &files);
        cfg.client_ip.gateways.insert(
            GatewayKind::Kgateway,
            ClientIpRule {
                trusted_proxies: vec!["127.0.0.0/8".into()],
                ..ClientIpRule::default()
            },
        );
    })
    .await;
    wait_snapshot(&dp).await;
    let backend = start_backend().await;
    let (envoy, p) = start_envoy(&bin, &dir, &dp, backend).await;
    let get = |port: u16, path: &'static str, xff: &'static str| async move {
        let headers: Vec<(&str, &str)> = if xff.is_empty() {
            vec![("accept", "application/json")]
        } else {
            vec![("accept", "application/json"), ("x-forwarded-for", xff)]
        };
        http(addr(port), "GET", path, &headers, b"").await
    };

    // Default: the peer. A spoofed header neither changes the address nor trips the static
    // rule for 203.0.113.0/24.
    let r = get(p.mtls, "/api/orders/13?q=%3Cscript%3E", "203.0.113.9").await;
    assert_eq!(r.status, 403, "{} {}", r.body_text(), envoy.log_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.gateway, GatewayKind::EnvoyGateway);
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        ev.request
            .client_ip_source
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("peer")
    );
    assert_eq!(
        ev.decision.reason,
        Reason::SignatureScore,
        "not the static rule"
    );
    let line = serde_json::to_string(&ev).expect("json");
    assert!(line.contains(r#""clientIpSource":"peer""#), "{line}");
    wait_metric(
        &dp,
        r#"fastwaf_client_ip_shared_peer_total{gateway="envoy-gateway"} 1"#,
    )
    .await;

    // Trusted proxies (kgateway rule): the address left of the peer, even when the client also
    // claims another address; the static rule applies to the resolved address.
    let r = get(p.kg, "/api/orders/13", "198.51.100.1, 203.0.113.9").await;
    assert_eq!(
        r.status,
        403,
        "static rule on the resolved address: {}",
        r.body_text()
    );
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.gateway, GatewayKind::Kgateway);
    assert_eq!(ev.decision.reason, Reason::StaticDeny);
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(
        ev.request
            .client_ip_source
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("xff[1]")
    );
    let r = get(p.kg, "/api/orders/13", "198.51.100.40").await;
    assert_eq!(
        r.status,
        200,
        "another client is not blocked: {}",
        r.body_text()
    );

    // Envoy's own trusted hops: source.address already is the client; FastWAF uses it.
    let r = get(p.hops, "/api/orders/13", "203.0.113.50").await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::StaticDeny);
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("203.0.113.50")
    );
    assert_eq!(
        ev.request
            .client_ip_source
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("gateway")
    );
    drop(envoy);
}

// ---------------------------------------------------------------- Traefik

struct TraefikPorts {
    ping: u16,
    mtls: u16,
    nocert: u16,
    plain: u16,
    wrongca: u16,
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
        mtls: free_port(),
        nocert: free_port(),
        plain: free_port(),
        wrongca: free_port(),
        pp: free_port(),
    };
    let fa = |scheme: &str, tls: &str| {
        format!(
            r#"
      forwardAuth:
        address: "{scheme}://127.0.0.1:{port}/v1/check/demo/fastwaf-traefik"
        trustForwardHeader: false
        forwardBody: true
        maxBodySize: 65536
        authResponseHeaders: ["X-Request-Id", "X-Fastwaf-Tags"]{tls}"#,
            port = dp.http.port()
        )
    };
    let tls = |ca: &str, client: bool| {
        let client = if client {
            format!(
                "\n          cert: \"{}\"\n          key: \"{}\"",
                cert("client.crt"),
                cert("client.key")
            )
        } else {
            String::new()
        };
        format!("\n        tls:\n          ca: \"{}\"{client}", cert(ca))
    };
    let router = |name: &str, mw: &str| {
        format!(
            "\n    {name}:\n      entryPoints: [\"{name}\"]\n      rule: \"PathPrefix(`/`)\"\n      service: backend\n      middlewares: [\"{mw}\"]"
        )
    };
    let dynamic = format!(
        r#"http:
  routers:{r1}{r2}{r3}{r4}{r5}
  middlewares:
    fa-mtls:{m1}
    fa-nocert:{m2}
    fa-plain:{m3}
    fa-wrongca:{m4}
  services:
    backend:
      loadBalancer:
        servers:
          - url: "http://{backend}"
"#,
        r1 = router("mtls", "fa-mtls"),
        r2 = router("nocert", "fa-nocert"),
        r3 = router("plain", "fa-plain"),
        r4 = router("wrongca", "fa-wrongca"),
        r5 = router("pp", "fa-mtls"),
        m1 = fa("https", &tls("ca.crt", true)),
        m2 = fa("https", &tls("ca.crt", false)),
        m3 = fa("http", ""),
        m4 = fa("https", &tls("ca2.crt", true)),
    );
    let dynamic_path = dir.join("dynamic.yaml");
    std::fs::write(&dynamic_path, dynamic).expect("dynamic config");
    let static_cfg = format!(
        r#"entryPoints:
  ping:
    address: "127.0.0.1:{ping}"
  mtls:
    address: "127.0.0.1:{mtls}"
  nocert:
    address: "127.0.0.1:{nocert}"
  plain:
    address: "127.0.0.1:{plain}"
  wrongca:
    address: "127.0.0.1:{wrongca}"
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
        mtls = p.mtls,
        nocert = p.nocert,
        plain = p.plain,
        wrongca = p.wrongca,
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
        let r = http(addr(p.mtls), "GET", "/api/orders/1?q=warmup", &[], b"").await;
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

/// One request through Traefik's PROXY protocol entrypoint, claiming `client` as the source.
async fn proxied(port: u16, client: &str, path: &str) -> HttpResponse {
    let mut s = TcpStream::connect(addr(port)).await.expect("connect");
    let req = format!(
        "PROXY TCP4 {client} 127.0.0.1 40000 {port}\r\nGET {path} HTTP/1.1\r\nHost: www.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await;
    parse_response(&raw)
}

/// ForwardAuth over TLS with a client certificate, the negative cases, rotation under load,
/// and the client address from PROXY protocol and from a CDN header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traefik_mtls_and_client_ip() {
    let Ok(bin) = std::env::var("FASTWAF_TRAEFIK_BIN") else {
        eprintln!("skipped: FASTWAF_TRAEFIK_BIN is not set");
        return;
    };
    let dir = scratch("trust-traefik");
    let snapshot = build_policy_snapshot(&dir);
    let files = server_files(&dir);
    let dp = start_dataplane_configured(&snapshot, |cfg| {
        gateway_tls(cfg, &files);
        cfg.client_ip.gateways.insert(
            GatewayKind::Traefik,
            ClientIpRule {
                trusted_proxies: vec!["127.0.0.0/8".into()],
                header: ForwardHeader::Custom,
                custom_header: "cf-connecting-ip".into(),
                ..ClientIpRule::default()
            },
        );
    })
    .await;
    wait_snapshot(&dp).await;
    let backend = start_backend().await;
    let (traefik, p) = start_traefik(&bin, &dir, &dp, backend).await;

    let r = http(addr(p.mtls), "GET", "/api/orders/1?q=hello", &[], b"").await;
    assert_eq!(
        r.status,
        200,
        "allowed over mTLS: {} {}",
        r.body_text(),
        traefik.log_text()
    );
    let r = http(
        addr(p.mtls),
        "GET",
        "/api/orders/1?q=1%27%20or%201%3D1--",
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "blocked over mTLS: {}", r.body_text());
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

    for (port, result, what) in [
        (
            p.nocert,
            "no_client_cert",
            "Traefik without a client certificate",
        ),
        (p.plain, "plaintext", "plain http"),
        (p.wrongca, "peer_alert", "Traefik trusting the wrong CA"),
    ] {
        let r = http(addr(port), "GET", "/api/orders/1?q=hello", &[], b"").await;
        assert!(
            r.status >= 500,
            "{what} must not pass: {} {}",
            r.status,
            r.body_text()
        );
        assert_ne!(r.body_text(), "backend ok", "{what}");
        wait_metric(
            &dp,
            &format!(
                r#"fastwaf_gateway_tls_handshakes_total{{listener="http",result="{result}"}}"#
            ),
        )
        .await;
    }

    // A spoofed X-Forwarded-For never reaches FastWAF (Traefik replaces it with its peer).
    let r = http(
        addr(p.mtls),
        "GET",
        "/api/orders/13",
        &[
            ("accept", "application/json"),
            ("x-forwarded-for", "203.0.113.9"),
        ],
        b"",
    )
    .await;
    assert_eq!(
        r.status,
        200,
        "spoofed X-Forwarded-For ignored: {}",
        r.body_text()
    );

    // A CDN header from a trusted peer is used, and the static rule applies to it.
    let r = http(
        addr(p.mtls),
        "GET",
        "/api/orders/13",
        &[
            ("accept", "application/json"),
            ("cf-connecting-ip", "203.0.113.70"),
        ],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(ev.decision.reason, Reason::StaticDeny);
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("203.0.113.70")
    );
    assert_eq!(
        ev.request
            .client_ip_source
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("cf-connecting-ip")
    );

    // PROXY protocol on the entrypoint: Traefik's peer is the client.
    let r = proxied(p.pp, "203.0.113.80", "/api/orders/13").await;
    assert_eq!(r.status, 403, "{}", r.body_text());
    let ev = dp
        .capture
        .wait_for(&problem_request_id(&r))
        .await
        .expect("audit");
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("203.0.113.80")
    );
    assert_eq!(
        ev.request
            .client_ip_source
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("peer")
    );
    let r = proxied(p.pp, "198.51.100.80", "/api/orders/13").await;
    assert_eq!(r.status, 200, "{}", r.body_text());

    // Rotation under load. Traefik keeps its
    // connection to the data plane open, so this proves the open connection survives; new
    // handshakes with the new files are covered by the Envoy test and the unit tests.
    let pp = p.pp;
    let load = tokio::spawn(async move {
        let mut statuses = Vec::new();
        let until = Instant::now() + Duration::from_secs(6);
        let mut i = 0_u32;
        while Instant::now() < until {
            let client = format!("198.51.100.{}", i % 250 + 1);
            statuses.push(proxied(pp, &client, "/api/orders/7?q=load").await.status);
            i += 1;
        }
        statuses
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    replace(&certs().join("server2.key"), &files.key);
    replace(&certs().join("server2.crt"), &files.crt);
    replace(&certs().join("ca-bundle.crt"), &files.ca);
    let statuses = load.await.expect("load");
    assert!(statuses.len() > 20, "load ran: {}", statuses.len());
    assert!(
        statuses.iter().all(|s| *s == 200),
        "no failed request during rotation: {statuses:?}"
    );
    wait_metric(&dp, r#"fastwaf_gateway_tls_reloads_total{result="ok"} 1"#).await;
    drop(traefik);
}
