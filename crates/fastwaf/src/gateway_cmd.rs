//! `fastwaf gateway …` (L4 gateway contract §3.2): the gateway controller, the gateway proxy
//! and the RBAC printer (`rbac` prints `fastwaf_gw_controller::rbac::rbac_yaml`, the RBAC the chart
//! renders).
//!
//! The gateway controller runs together with the WAF controller, which compiles the policies of the
//! HTTP routes; `--config` names the WAF controller's configuration. The flags map one to one onto
//! [`fastwaf_gw_controller::GatewayControllerConfig`] and
//! [`fastwaf_gw_proxy::GatewayProxyConfig`].

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context as _;
use clap::{Args, Subcommand};
use fastwaf_controller::{ControllerConfig, GatewayWaf};
use fastwaf_dataplane::config::LogFormat;
use fastwaf_snapshot::TlsFiles;
use tokio_util::sync::CancellationToken;

use crate::wiring::Wiring;

/// Default `service.name` of the gateway controller's OTLP traces and logs.
pub const GATEWAY_CONTROLLER_SERVICE: &str = "fastwaf-gateway-controller";
/// Default `service.name` of the gateway proxy's OTLP traces and logs.
pub const GATEWAY_PROXY_SERVICE: &str = "fastwaf-gateway-proxy";

/// `fastwaf gateway`.
#[derive(Debug, Args)]
pub struct GatewayCommand {
    /// Gateway subcommand.
    #[command(subcommand)]
    pub command: GatewaySubcommand,
}

/// `fastwaf gateway …` subcommands.
#[derive(Debug, Subcommand)]
pub enum GatewaySubcommand {
    /// Run the gateway controller together with the WAF controller (leader-elected; implements
    /// HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and UDPRoute, provisions one proxy per Gateway,
    /// pushes its snapshots). Replaces `fastwaf controller`.
    Controller(GatewayControllerArgs),
    /// Run the gateway proxy (one Deployment per Gateway, created by the controller).
    Proxy(GatewayProxyArgs),
    /// Print the RBAC the gateway controller needs.
    Rbac(GatewayRbacArgs),
}

/// Snapshot mTLS files.
#[derive(Debug, Args)]
pub struct SnapshotTlsArgs {
    /// Certificate chain.
    #[arg(long, default_value = "/etc/fastwaf/tls/tls.crt")]
    pub snapshot_cert: PathBuf,
    /// Private key.
    #[arg(long, default_value = "/etc/fastwaf/tls/tls.key")]
    pub snapshot_key: PathBuf,
    /// CA of the peer.
    #[arg(long, default_value = "/etc/fastwaf/tls/ca.crt")]
    pub snapshot_ca: PathBuf,
}

impl SnapshotTlsArgs {
    fn files(&self) -> TlsFiles {
        TlsFiles::new(&self.snapshot_cert, &self.snapshot_key, &self.snapshot_ca)
    }
}

/// `fastwaf gateway controller` flags.
#[derive(Debug, Args)]
pub struct GatewayControllerArgs {
    /// Configuration of the WAF controller (`FASTWAF_CONFIG`, default
    /// /etc/fastwaf/controller.yaml).
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub config: Option<PathBuf>,
    /// Release namespace: data-plane objects live here.
    #[arg(long, env = "POD_NAMESPACE")]
    pub namespace: String,
    /// Namespace whose Gateways may reference certificate Secrets (repeatable, required).
    #[arg(long = "gateway-namespace", required = true)]
    pub gateway_namespaces: Vec<String>,
    /// GatewayClass name.
    #[arg(long, default_value = "fastwaf")]
    pub class_name: String,
    /// Image of the gateway proxy.
    #[arg(long, env = "FASTWAF_GATEWAY_PROXY_IMAGE")]
    pub proxy_image: String,
    /// Proxy replicas per Gateway.
    #[arg(long, default_value_t = 2)]
    pub replicas: i32,
    /// Service type of each Gateway: LoadBalancer or ClusterIP.
    #[arg(long, default_value = "LoadBalancer")]
    pub service_type: String,
    /// Open connections per listener and proxy pod (1 to 1 000 000).
    #[arg(long, default_value_t = 10_000)]
    pub max_connections: u32,
    /// Open connections per source address and listener, IPv6 per /64 (1 to max-connections).
    #[arg(long, default_value_t = 256)]
    pub max_connections_per_source: u32,
    /// UDP sessions per listener and proxy pod (1 to 1 000 000).
    #[arg(long, default_value_t = 10_000)]
    pub udp_max_sessions: u32,
    /// UDP sessions per source address (1 to udp-max-sessions).
    #[arg(long, default_value_t = 64)]
    pub udp_max_sessions_per_source: u32,
    /// UDP session idle timeout in milliseconds (1000 to 3600000).
    #[arg(long, default_value_t = 30_000)]
    pub udp_idle_timeout_ms: u32,
    /// Unconfirmed UDP sessions per listener and proxy pod; 0 means a quarter of
    /// udp-max-sessions.
    #[arg(long, default_value_t = 0)]
    pub udp_max_unconfirmed_sessions: u32,
    /// SO_SNDBUF and SO_RCVBUF of client and upstream sockets in bytes (4096 to 4194304).
    #[arg(long, default_value_t = fastwaf_gw_controller::DEFAULT_SOCKET_BUFFER_BYTES)]
    pub socket_buffer_bytes: u32,
    /// Silent connections one source address may hold per listener and proxy pod.
    #[arg(long, default_value_t = fastwaf_gw_controller::DEFAULT_MAX_SILENT_PER_SOURCE)]
    pub max_silent_connections_per_source: u32,
    /// Percent of a proxy's memory budget that the HTTP requests of one source address may
    /// hold; 100 sets no limit.
    #[arg(long, default_value_t = fastwaf_gw_controller::DEFAULT_MEMORY_PERCENT_PER_SOURCE)]
    pub max_memory_percent_per_source: u8,
    /// Client certificate for the proxies (gateway controller SAN).
    #[arg(long, default_value = "/etc/fastwaf/gateway-tls/tls.crt")]
    pub snapshot_cert: PathBuf,
    /// Its private key.
    #[arg(long, default_value = "/etc/fastwaf/gateway-tls/tls.key")]
    pub snapshot_key: PathBuf,
    /// CA of the proxies.
    #[arg(long, default_value = "/etc/fastwaf/gateway-tls/ca.crt")]
    pub snapshot_ca: PathBuf,
    /// Admin listen address; the WAF controller has its own (`listen.admin`).
    #[arg(long, default_value = "0.0.0.0:9091")]
    pub admin: SocketAddr,
    /// Log format: json or text (`FASTWAF_LOG_FORMAT`).
    #[arg(long, env = "FASTWAF_LOG_FORMAT", default_value = "json")]
    pub log_format: String,
}

/// `fastwaf gateway proxy` flags.
#[derive(Debug, Args)]
pub struct GatewayProxyArgs {
    /// Snapshot sink listen address.
    #[arg(long, default_value = "0.0.0.0:9444")]
    pub snapshot_listen: SocketAddr,
    /// Snapshot server certificate.
    #[command(flatten)]
    pub tls: SnapshotTlsArgs,
    /// SAN the controller's client certificate must carry.
    #[arg(long, env = "FASTWAF_CONTROLLER_SAN")]
    pub controller_san: String,
    /// Admin listen address (metrics and probes).
    #[arg(long, default_value = "0.0.0.0:9090")]
    pub admin_listen: SocketAddr,
    /// Listen address of the live view (`fastwaf watch`), a loopback address.
    #[arg(long, default_value = "127.0.0.1:9091")]
    pub live_listen: SocketAddr,
    /// Pod name.
    #[arg(long, env = "POD_NAME", default_value = "")]
    pub pod_name: String,
    /// Pod uid.
    #[arg(long, env = "POD_UID", default_value = "")]
    pub pod_uid: String,
    /// Data-plane configuration of the WAF: evaluation, audit and plugin settings. Listen
    /// addresses and the snapshot source in it are not used.
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub waf_config: Option<PathBuf>,
    /// Memory limit in bytes (default: the cgroup memory.max).
    #[arg(long)]
    pub memory_limit_bytes: Option<u64>,
    /// Namespace of the Gateway this proxy serves; snapshots of other Gateways are refused.
    #[arg(
        long = "gateway-namespace",
        env = "FASTWAF_GATEWAY_NAMESPACE",
        default_value = ""
    )]
    pub gateway_namespace: String,
    /// Name of the Gateway this proxy serves.
    #[arg(
        long = "gateway-name",
        env = "FASTWAF_GATEWAY_NAME",
        default_value = ""
    )]
    pub gateway_name: String,
    /// `metadata.uid` of the Gateway this proxy serves.
    #[arg(long = "gateway-uid", env = "FASTWAF_GATEWAY_UID", default_value = "")]
    pub gateway_uid: String,
    /// Log format: json or text (`FASTWAF_LOG_FORMAT`).
    #[arg(long, env = "FASTWAF_LOG_FORMAT", default_value = "json")]
    pub log_format: String,
}

/// `fastwaf gateway rbac` flags.
#[derive(Debug, Args)]
pub struct GatewayRbacArgs {
    /// Release namespace.
    #[arg(long, default_value = "fastwaf-system")]
    pub namespace: String,
    /// Namespace whose Gateways may reference certificate Secrets (repeatable).
    #[arg(long = "gateway-namespace")]
    pub gateway_namespaces: Vec<String>,
}

impl GatewayControllerArgs {
    /// The data-plane template these flags describe; the controller checks its limits
    /// (`DataPlaneTemplate::limit_problems`) before it starts.
    pub fn dataplane(&self) -> fastwaf_gw_controller::DataPlaneTemplate {
        let mut t = fastwaf_gw_controller::DataPlaneTemplate {
            image: self.proxy_image.clone(),
            replicas: self.replicas,
            service_type: self.service_type.clone(),
            ..Default::default()
        };
        t.listener_limits.max_connections = self.max_connections;
        t.listener_limits.max_connections_per_source = self.max_connections_per_source;
        t.udp.max_sessions = self.udp_max_sessions;
        t.udp.max_sessions_per_source = self.udp_max_sessions_per_source;
        t.udp.idle_ms = self.udp_idle_timeout_ms;
        t.udp.max_unconfirmed_sessions =
            (self.udp_max_unconfirmed_sessions > 0).then_some(self.udp_max_unconfirmed_sessions);
        t.budget.socket_buffer_bytes = (self.socket_buffer_bytes
            != fastwaf_gw_controller::DEFAULT_SOCKET_BUFFER_BYTES)
            .then_some(self.socket_buffer_bytes);
        t.listener_limits.max_silent_per_source = (self.max_silent_connections_per_source
            != fastwaf_gw_controller::DEFAULT_MAX_SILENT_PER_SOURCE)
            .then_some(self.max_silent_connections_per_source);
        t.listener_limits.max_memory_percent_per_source = (self.max_memory_percent_per_source
            != fastwaf_gw_controller::DEFAULT_MEMORY_PERCENT_PER_SOURCE)
            .then_some(self.max_memory_percent_per_source);
        t
    }
}

fn log_format(text: &str) -> LogFormat {
    if text == "text" {
        LogFormat::Text
    } else {
        LogFormat::Json
    }
}

fn run_async<F>(format: LogFormat, service: &str, what: &str, f: F) -> ExitCode
where
    F: AsyncFnOnce(CancellationToken) -> anyhow::Result<()>,
{
    let (rt, telemetry) = match crate::cli::runtime_with_telemetry(format, service) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let code = rt.block_on(async {
        let token = CancellationToken::new();
        tokio::spawn(crate::cli::shutdown_signal(token.clone()));
        match f(token).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "{what} failed");
                ExitCode::FAILURE
            }
        }
    });
    telemetry.shutdown();
    code
}

/// Runs `fastwaf gateway …` with the plugins and licensing of `wiring`.
pub fn run_gateway(cmd: GatewayCommand, wiring: &Wiring) -> ExitCode {
    match cmd.command {
        GatewaySubcommand::Controller(args) => {
            let waf = match crate::controller_cmd::load(args.config.as_deref()) {
                Ok(c) => c,
                Err(code) => return code,
            };
            if waf.listen.admin == args.admin {
                eprintln!(
                    "configuration error: --admin and listen.admin are both {}",
                    args.admin
                );
                return ExitCode::from(2);
            }
            let dataplane = args.dataplane();
            let cfg = fastwaf_gw_controller::GatewayControllerConfig {
                namespace: args.namespace,
                gateway_namespaces: args.gateway_namespaces,
                class_name: args.class_name,
                dataplane,
                snapshot_tls: TlsFiles::new(
                    &args.snapshot_cert,
                    &args.snapshot_key,
                    &args.snapshot_ca,
                ),
                admin: args.admin,
            };
            run_async(
                log_format(&args.log_format),
                GATEWAY_CONTROLLER_SERVICE,
                "gateway controller",
                async move |token| run_controllers(cfg, waf, wiring, token).await,
            )
        }
        GatewaySubcommand::Proxy(args) => {
            let waf = match args.waf_config.as_deref() {
                None => fastwaf_dataplane::DataPlaneConfig::default(),
                Some(path) => match crate::cli::read_dataplane_config(path)
                    .and_then(|c| c.validate().map(|()| c))
                {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("configuration error: {e}");
                        return ExitCode::from(2);
                    }
                },
            };
            let mut cfg = fastwaf_gw_proxy::GatewayProxyConfig {
                snapshot_listen: args.snapshot_listen,
                snapshot_tls: args.tls.files(),
                controller_san: args.controller_san,
                admin_listen: args.admin_listen,
                live_listen: args.live_listen,
                pod: fastwaf_gw_proxy::PodIdentity {
                    name: args.pod_name,
                    uid: args.pod_uid,
                },
                memory_limit_bytes: args.memory_limit_bytes,
                waf: fastwaf_gw_proxy::WafOptions {
                    plugins: (wiring.registry)(),
                    services: Vec::new(),
                    config: waf,
                },
                gateway: Some(fastwaf_gw_proxy::GatewayIdentity {
                    namespace: args.gateway_namespace,
                    name: args.gateway_name,
                    uid: args.gateway_uid,
                }),
            };
            run_async(
                log_format(&args.log_format),
                GATEWAY_PROXY_SERVICE,
                "gateway proxy",
                async move |token| {
                    let waf = &mut cfg.waf;
                    waf.services = (wiring.dataplane_plugins)(&waf.config, &mut waf.plugins)
                        .context("plugin configuration")?;
                    fastwaf_gw_proxy::run(cfg, token).await
                },
            )
        }
        GatewaySubcommand::Rbac(args) => {
            print!(
                "{}",
                fastwaf_gw_controller::rbac::rbac_yaml(&args.namespace, &args.gateway_namespaces)
            );
            ExitCode::SUCCESS
        }
    }
}

/// Runs both controllers until `shutdown`; when one ends, the other is stopped too.
async fn run_controllers(
    mut cfg: fastwaf_gw_controller::GatewayControllerConfig,
    waf: ControllerConfig,
    wiring: &Wiring,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let joined = Arc::new(GatewayWaf::watching(&waf.watch_namespaces));
    cfg.dataplane.geo = waf.data_plane.geo;
    let client = crate::controller_cmd::client().await?;
    let stop = shutdown.child_token();
    let both = |r| {
        stop.cancel();
        r
    };
    let policies = crate::controller_cmd::run(
        waf,
        wiring,
        client.clone(),
        Some(Arc::clone(&joined)),
        stop.clone(),
    );
    let gateways = fastwaf_gw_controller::run_with_waf(cfg, client, joined, stop.clone());
    let (a, b) = tokio::join!(async { both(policies.await) }, async {
        both(gateways.await)
    });
    a.and(b)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Controller {
        #[command(flatten)]
        args: GatewayControllerArgs,
    }

    fn parse(extra: &[&str]) -> Result<GatewayControllerArgs, clap::Error> {
        let mut argv = vec![
            "controller",
            "--namespace",
            "fastwaf-system",
            "--gateway-namespace",
            "iot",
            "--proxy-image",
            "example.com/fastwaf:dev",
        ];
        argv.extend_from_slice(extra);
        Controller::try_parse_from(argv).map(|c| c.args)
    }

    #[derive(Debug, Parser)]
    struct ProxyCli {
        #[command(flatten)]
        args: GatewayProxyArgs,
    }

    #[test]
    fn proxy_identity_flags_name_the_gateway() {
        let p = ProxyCli::try_parse_from([
            "proxy",
            "--controller-san",
            "c.example.com",
            "--gateway-namespace",
            "app",
            "--gateway-name",
            "gw",
            "--gateway-uid",
            "u-1",
        ])
        .unwrap()
        .args;
        assert_eq!(
            (
                p.gateway_namespace.as_str(),
                p.gateway_name.as_str(),
                p.gateway_uid.as_str()
            ),
            ("app", "gw", "u-1")
        );
    }

    #[test]
    fn limit_flags_default_to_the_contract_values() {
        let t = parse(&[]).unwrap().dataplane();
        assert_eq!(t.listener_limits.max_connections, 10_000);
        assert_eq!(t.listener_limits.max_connections_per_source, 256);
        assert_eq!(t.udp.max_sessions, 10_000);
        assert_eq!(t.udp.max_sessions_per_source, 64);
        assert_eq!(t.udp.idle_ms, 30_000);
        assert_eq!(t.udp.max_unconfirmed_sessions, None);
        assert_eq!(t.budget.socket_buffer_bytes, None);
        assert_eq!(t.listener_limits.max_silent_per_source, None);
        assert!(t.limit_problems().is_empty());
    }

    #[test]
    fn socket_buffer_silent_and_unconfirmed_flags_reach_the_template_and_are_checked() {
        let t = parse(&[
            "--socket-buffer-bytes=16384",
            "--max-silent-connections-per-source=64",
            "--max-memory-percent-per-source=40",
            "--udp-max-unconfirmed-sessions=500",
        ])
        .unwrap()
        .dataplane();
        assert_eq!(t.budget.socket_buffer_bytes, Some(16_384));
        assert_eq!(t.listener_limits.max_silent_per_source, Some(64));
        assert_eq!(t.listener_limits.max_memory_percent_per_source, Some(40));
        assert_eq!(t.udp.max_unconfirmed_sessions, Some(500));
        assert!(t.limit_problems().is_empty(), "{:?}", t.limit_problems());
        let bad = parse(&[
            "--socket-buffer-bytes=65536",
            "--max-silent-connections-per-source=0",
            "--udp-max-unconfirmed-sessions=20000",
        ])
        .unwrap()
        .dataplane();
        let p = bad.limit_problems();
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(
            p.iter()
                .any(|e| e.contains("socketBufferBytes 65536 is above the platform maximum 32768"))
        );
        let tiny = parse(&["--socket-buffer-bytes=1024"]).unwrap().dataplane();
        assert_eq!(tiny.limit_problems().len(), 1);
    }

    #[test]
    fn limit_flags_reach_the_template_and_are_checked() {
        let t = parse(&[
            "--max-connections=20000",
            "--max-connections-per-source=5000",
            "--udp-max-sessions=20000",
            "--udp-max-sessions-per-source=2500",
            "--udp-idle-timeout-ms=120000",
        ])
        .unwrap()
        .dataplane();
        assert_eq!(t.listener_limits.max_connections, 20_000);
        assert_eq!(t.listener_limits.max_connections_per_source, 5_000);
        assert_eq!(t.udp.max_sessions, 20_000);
        assert_eq!(t.udp.max_sessions_per_source, 2_500);
        assert_eq!(t.udp.idle_ms, 120_000);
        assert!(t.limit_problems().is_empty());
        let bad = parse(&[
            "--max-connections=100",
            "--max-connections-per-source=101",
            "--udp-idle-timeout-ms=0",
        ])
        .unwrap()
        .dataplane();
        assert_eq!(bad.limit_problems().len(), 2, "{:?}", bad.limit_problems());
        assert!(parse(&["--max-connections=-1"]).is_err());
    }
}
