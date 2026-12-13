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
    /// Rule tooling.
    Rules {
        /// Rules subcommand.
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Compile policies offline as the controller does and print the status it would write.
    /// Exit 0 accepted, 1 errors, 2 input error.
    Compile(crate::compile_cmd::CompileArgs),
    /// Run the requests of a HAR file through the compiled policy and print each decision.
    Test(crate::test_cmd::TestArgs),
    /// Generate per-endpoint positive and negative go-ftw tests from the policy's OpenAPI specs.
    Conformance(crate::conformance::ConformanceArgs),
    /// Translate another WAF's configuration into FastWafPolicy objects.
    Migrate {
        /// Migration source.
        #[command(subcommand)]
        command: crate::migrate::MigrateCommand,
    },
    /// Print the glue objects and the manual steps the controller would write for policies.
    Glue(crate::compile_cmd::GlueArgs),
    /// Validate a role's configuration and environment as it would at start-up, without
    /// starting it. Exit 0 valid, 2 invalid.
    CheckConfig(crate::check_config::CheckConfigArgs),
}

/// `fastwaf rules …`.
#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// Gate CVE rule packs: samples and variants block, corpora stay clean, CRS baseline, time
    /// budget. Exit 0 pass, 1 fail, 2 input error.
    Gate(GateArgs),
}

/// `fastwaf rules gate` flags.
#[derive(Debug, Default, Args)]
pub struct GateArgs {
    /// CVE rule pack file (repeatable; all packs are loaded together).
    #[arg(long = "pack", required = true)]
    pub packs: Vec<PathBuf>,
    /// Match-sample file: `pack`, `attack` (rule and request), `legitimate` (repeatable).
    #[arg(long = "samples")]
    pub samples: Vec<PathBuf>,
    /// Generated variant file, same format as samples (repeatable).
    #[arg(long = "variants")]
    pub variants: Vec<PathBuf>,
    /// Legitimate corpus directory (repeatable; every rule is checked against every corpus).
    #[arg(long = "corpus")]
    pub corpora: Vec<PathBuf>,
    /// Replay every corpus against the embedded OWASP CRS v4.31.0 and fail on any block.
    #[arg(long)]
    pub crs_baseline: bool,
    /// Paranoia level of the CRS baseline.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=4))]
    pub crs_paranoia: u8,
    /// Per-rule mean evaluation time budget per request, in microseconds.
    #[arg(long)]
    pub budget_us: Option<f64>,
    /// Timing repetitions per request (the minimum is kept).
    #[arg(long, default_value_t = 20)]
    pub budget_iterations: u32,
    /// Write the full report as JSON to this file.
    #[arg(long)]
    pub report: Option<PathBuf>,
}

/// Runs `fastwaf rules gate`: prints the summary, writes the report, returns the exit code.
pub fn run_rules_gate(args: &GateArgs) -> ExitCode {
    if args.budget_us.is_some_and(|b| !(b.is_finite() && b > 0.0)) {
        eprintln!("--budget-us must be a positive number");
        return ExitCode::from(2);
    }
    let opts = crate::gate::GateOptions {
        packs: args.packs.clone(),
        samples: args.samples.clone(),
        variants: args.variants.clone(),
        corpora: args.corpora.clone(),
        crs_baseline: args.crs_baseline,
        crs_paranoia: args.crs_paranoia,
        budget_us: args.budget_us,
        budget_iterations: args.budget_iterations,
    };
    let report = match crate::gate::run_gate(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rules gate: {e}");
            return ExitCode::from(2);
        }
    };
    print!("{}", report.summary());
    if let Some(path) = &args.report {
        let written = serde_json::to_vec_pretty(&report)
            .map_err(|e| e.to_string())
            .and_then(|b| std::fs::write(path, b).map_err(|e| e.to_string()));
        if let Err(e) = written {
            eprintln!("rules gate: cannot write {}: {e}", path.display());
            return ExitCode::from(2);
        }
    }
    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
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
    /// Print a snapshot's manifest and objects (canonical JSON, digests, sizes) and verify
    /// every digest. Exit 0 valid, 1 otherwise.
    Inspect(crate::inspect::InspectArgs),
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
        let mut registry = (wiring.registry)();
        let extras = match (wiring.dataplane_plugins)(&cfg, &mut registry) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "data-plane plugin configuration");
                return ExitCode::from(2);
            }
        };
        match fastwaf_dataplane::run_dataplane_with(registry, extras, cfg, token).await {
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
        Command::Rules {
            command: RulesCommand::Gate(args),
        } => run_rules_gate(&args),
        Command::Compile(args) => crate::compile_cmd::run_compile(&args),
        Command::Test(args) => crate::test_cmd::run_test(&args),
        Command::Conformance(args) => crate::conformance::run_conformance(&args),
        Command::Migrate {
            command: crate::migrate::MigrateCommand::IngressNginx(args),
        } => crate::migrate::run_ingress_nginx(&args),
        Command::Glue(args) => crate::compile_cmd::run_glue(&args),
        Command::CheckConfig(args) => crate::check_config::run_check_config(&args),
        Command::Snapshot {
            command: SnapshotCommand::Inspect(args),
        } => crate::inspect::run_inspect(&args),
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
