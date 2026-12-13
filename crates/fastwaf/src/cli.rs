//! Command line (contract §10.2, §10.4).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use fastwaf_core::ConfigError;
use fastwaf_dataplane::DataPlaneConfig;
use fastwaf_dataplane::config::LogFormat;
use tokio_util::sync::CancellationToken;

/// Default data-plane configuration path.
pub const DEFAULT_DATAPLANE_CONFIG: &str = "/etc/fastwaf/dataplane.yaml";

/// `fastwaf`.
#[derive(Debug, Parser)]
#[command(
    name = "fastwaf",
    version,
    about = "FastWAF: a web application firewall for Kubernetes Gateway API"
)]
pub struct Cli {
    /// Subcommand.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the data plane (ext_proc, ext_authz, forward-auth, admin).
    Dataplane(DataplaneArgs),
    /// Run the controller (leader-elected; watches policies, writes glue, pushes snapshots).
    Controller(crate::controller_cmd::ControllerArgs),
    /// Print the FastWafPolicy CustomResourceDefinition.
    Crd,
    /// Print the version and edition.
    Version,
    /// Snapshot tooling.
    Snapshot {
        /// Snapshot subcommand.
        #[command(subcommand)]
        command: SnapshotCommand,
    },
}

/// `fastwaf snapshot …`.
#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Compile a dev policy and OpenAPI specs into a snapshot directory.
    Build {
        /// Dev policy file (YAML).
        #[arg(long)]
        policy: PathBuf,
        /// OpenAPI spec added to the policy (repeatable).
        #[arg(long)]
        openapi: Vec<PathBuf>,
        /// Output directory.
        #[arg(long)]
        out: PathBuf,
    },
}

/// `fastwaf dataplane` flags; each overrides the configuration file.
#[derive(Debug, Default, Args)]
pub struct DataplaneArgs {
    /// Configuration file (`FASTWAF_CONFIG`, default /etc/fastwaf/dataplane.yaml).
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub config: Option<PathBuf>,
    /// Load snapshots from this directory instead of the controller push (`snapshot.source:
    /// dir`; dev and tests, `fastwaf snapshot build` output).
    #[arg(long)]
    pub snapshot_dir: Option<PathBuf>,
    /// Poll interval of `--snapshot-dir` in milliseconds.
    #[arg(long)]
    pub snapshot_poll_millis: Option<u64>,
    /// ext_proc / ext_authz listen address.
    #[arg(long)]
    pub listen_grpc: Option<SocketAddr>,
    /// Forward-auth listen address.
    #[arg(long)]
    pub listen_http: Option<SocketAddr>,
    /// Admin listen address.
    #[arg(long)]
    pub listen_admin: Option<SocketAddr>,
    /// Drain period on shutdown in seconds.
    #[arg(long)]
    pub drain_seconds: Option<u64>,
    /// Log format: json or text (`FASTWAF_LOG_FORMAT`).
    #[arg(long, env = "FASTWAF_LOG_FORMAT")]
    pub log_format: Option<String>,
}

/// Reads the configuration file and applies environment and flag overrides.
pub fn load_dataplane_config(args: &DataplaneArgs) -> Result<DataPlaneConfig, ConfigError> {
    let (path, explicit) = match &args.config {
        Some(p) => (p.clone(), true),
        None => (PathBuf::from(DEFAULT_DATAPLANE_CONFIG), false),
    };
    let mut cfg = if explicit || Path::new(&path).exists() {
        let meta = std::fs::metadata(&path).map_err(|e| ConfigError {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        if meta.len() > fastwaf_dataplane::config::MAX_CONFIG_BYTES as u64 {
            return Err(ConfigError {
                path: path.display().to_string(),
                message: "configuration file larger than 1 MiB".into(),
            });
        }
        let bytes = std::fs::read(&path).map_err(|e| ConfigError {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        DataPlaneConfig::from_yaml(&bytes)?
    } else {
        DataPlaneConfig::default()
    };
    if let Some(d) = &args.snapshot_dir {
        cfg.snapshot.dir = Some(d.clone());
        cfg.snapshot.source_kind = Some(fastwaf_dataplane::SourceKind::Dir);
    }
    if let Some(ms) = args.snapshot_poll_millis {
        cfg.snapshot.poll_millis = ms;
    }
    if let Some(a) = args.listen_grpc {
        cfg.listen.grpc = a;
    }
    if let Some(a) = args.listen_http {
        cfg.listen.http = a;
    }
    if let Some(a) = args.listen_admin {
        cfg.listen.admin = a;
    }
    if let Some(s) = args.drain_seconds {
        cfg.shutdown.drain_seconds = s;
    }
    if let Some(f) = &args.log_format {
        cfg.log_format = f.parse()?;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Initializes logging.
pub fn init_logging(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let _ = match format {
        LogFormat::Json => builder.json().flatten_event(false).try_init(),
        LogFormat::Text => builder.try_init(),
    };
}

/// Cancels `token` on SIGTERM or Ctrl-C.
pub async fn shutdown_signal(token: CancellationToken) {
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    token.cancel();
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    token.cancel();
}

fn run_dataplane(args: &DataplaneArgs, wiring: &crate::Wiring) -> ExitCode {
    let cfg = match load_dataplane_config(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    init_logging(cfg.log_format);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async {
        let token = CancellationToken::new();
        tokio::spawn(shutdown_signal(token.clone()));
        match fastwaf_dataplane::run_dataplane((wiring.registry)(), cfg, token).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "data plane failed");
                ExitCode::FAILURE
            }
        }
    })
}

/// Entry point of the Community binary.
pub fn main() -> ExitCode {
    main_with(&crate::Wiring::community())
}

/// Entry point of a binary with the given wiring (same subcommands and configuration for every
/// edition).
pub fn main_with(wiring: &crate::Wiring) -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Dataplane(args) => run_dataplane(&args, wiring),
        Command::Controller(args) => crate::controller_cmd::run_controller_wired(&args, wiring),
        Command::Crd => crate::controller_cmd::print_crd(),
        Command::Version => {
            println!("fastwaf {}", env!("CARGO_PKG_VERSION"));
            println!("edition: {}", wiring.edition);
            for note in &wiring.version_notes {
                println!("{note}");
            }
            ExitCode::SUCCESS
        }
        Command::Snapshot {
            command:
                SnapshotCommand::Build {
                    policy,
                    openapi,
                    out,
                },
        } => match crate::devsnap::build_snapshot(&policy, &openapi, &out) {
            Ok(s) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "manifest": s.manifest.to_string(),
                        "sequence": s.sequence,
                        "policy": s.policy.to_string(),
                        "baseline": s.baseline.to_string(),
                        "objects": s.objects,
                        "out": out.display().to_string(),
                    })
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("snapshot build failed: {e:#}");
                ExitCode::FAILURE
            }
        },
    }
}
