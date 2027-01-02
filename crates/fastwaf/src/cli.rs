//! Command line (contract §10.2, §10.4).
//!
//! Every edition parses with the Community [`Cli`]. An edition binary adds subcommands of its
//! own through [`crate::Wiring::commands`] ([`ExtraCommand`]: a clap command and the function
//! that runs it) and `check-config` roles through [`crate::Wiring::check_config_roles`].
//! [`command`] builds the parser with them, so they appear in `--help`, get the same error
//! handling and never shadow a Community subcommand; with none registered the parser is
//! exactly [`Cli`].

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::builder::{PossibleValue, PossibleValuesParser};
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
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
    /// Take signed CVE rule packs from a rule feed, or verify a downloaded one.
    Feed(fastwaf_rule_feed::cli::FeedCli),
    /// Print the FastWAF CustomResourceDefinitions (policies, API specs, rule sets and
    /// installation settings).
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
    /// Translate another WAF's configuration, or older FastWAF manifests, into FastWAF objects.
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
    /// Explain an audit log line: decision, deciding step, rules, fields, evidence and a
    /// scoped exclusion to review (never applied). Exit 0 explained, 2 input error.
    Explain(crate::explain::ExplainArgs),
    /// Propose exclusions for rules that refused legitimate requests, from the audit log of the
    /// cluster or from files (never applied).
    Tune(crate::tune::TuneArgs),
    /// Watch requests as they are decided, allowed ones included, with your kubeconfig and RBAC.
    Watch(crate::watch::WatchArgs),
    /// List the endpoints that `apiDiscovery` recorded, or draft an OpenAPI document from them,
    /// with your kubeconfig and RBAC.
    Apis(crate::apis::ApisArgs),
    /// List the scripts of the pages that `pageScripts` watches, or draft the list of a policy.
    Scripts(crate::scripts::ScriptsArgs),
    /// Run the read-only MCP server for AI agents (stdio or Streamable HTTP); cluster tools use
    /// your kubeconfig and RBAC and never write.
    Mcp(crate::mcp::McpArgs),
    /// L4 gateway for TLSRoute, TCPRoute and UDPRoute with MQTT inspection: controller, proxy
    /// and RBAC.
    Gateway(crate::gateway_cmd::GatewayCommand),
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

/// Reads a data-plane configuration file.
pub(crate) fn read_dataplane_config(path: &Path) -> Result<DataPlaneConfig, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|e| ConfigError {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if meta.len() > fastwaf_dataplane::config::MAX_CONFIG_BYTES as u64 {
        return Err(ConfigError {
            path: path.display().to_string(),
            message: "configuration file larger than 1 MiB".into(),
        });
    }
    let bytes = std::fs::read(path).map_err(|e| ConfigError {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    DataPlaneConfig::from_yaml(&bytes)
}

/// Reads the configuration file and applies environment and flag overrides.
pub fn load_dataplane_config(args: &DataplaneArgs) -> Result<DataPlaneConfig, ConfigError> {
    let (path, explicit) = match &args.config {
        Some(p) => (p.clone(), true),
        None => (PathBuf::from(DEFAULT_DATAPLANE_CONFIG), false),
    };
    let mut cfg = if explicit || Path::new(&path).exists() {
        read_dataplane_config(&path)?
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

/// Default `service.name` of the data plane's OTLP traces and logs.
pub const DATAPLANE_SERVICE: &str = "fastwaf-dataplane";
/// Default `service.name` of the controller's OTLP traces and logs.
pub const CONTROLLER_SERVICE: &str = "fastwaf-controller";

fn observe_format(format: LogFormat) -> fastwaf_observe::LogFormat {
    match format {
        LogFormat::Json => fastwaf_observe::LogFormat::Json,
        LogFormat::Text => fastwaf_observe::LogFormat::Text,
    }
}

/// Initializes stdout logging only.
pub fn init_logging(format: LogFormat) {
    let _ = fastwaf_observe::init_with(observe_format(format), None);
}

/// Initializes stdout logging and, when the `OTEL_*` environment asks for it, OTLP export of
/// traces and logs with `service` as the default `service.name`. Call it with the runtime
/// entered (gRPC export runs on it); shut the result down before the runtime stops.
pub fn init_telemetry(
    format: LogFormat,
    service: &str,
) -> Result<fastwaf_observe::Telemetry, fastwaf_observe::InitError> {
    fastwaf_observe::init(observe_format(format), service)
}

/// Builds the multi-thread runtime and starts telemetry on it; `Err` is the exit code after
/// the message was printed.
pub fn runtime_with_telemetry(
    format: LogFormat,
    service: &str,
) -> Result<(tokio::runtime::Runtime, fastwaf_observe::Telemetry), ExitCode> {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    let telemetry = {
        let _entered = rt.enter();
        init_telemetry(format, service)
    };
    match telemetry {
        Ok(t) => Ok((rt, t)),
        Err(e) => {
            eprintln!("configuration error: {e}");
            Err(ExitCode::from(2))
        }
    }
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
    let (rt, telemetry) = match runtime_with_telemetry(cfg.log_format, DATAPLANE_SERVICE) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let code = rt.block_on(async {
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
    });
    telemetry.shutdown();
    code
}

/// Runs an [`ExtraCommand`] with the matches of its subcommand.
pub type ExtraCommandFn = Arc<dyn Fn(&ArgMatches) -> ExitCode + Send + Sync>;

/// A subcommand an edition binary adds to the Community parser
/// ([`crate::Wiring::commands`]).
#[derive(Clone)]
pub struct ExtraCommand {
    /// The subcommand; its name is what follows `fastwaf` on the command line.
    pub command: clap::Command,
    /// Runs it with the matches of the subcommand (`ArgMatches` of `command`, so a derived
    /// parser reads them with `FromArgMatches::from_arg_matches`).
    pub run: ExtraCommandFn,
}

impl ExtraCommand {
    /// A subcommand from a clap command and its runner.
    pub fn new(
        command: clap::Command,
        run: impl Fn(&ArgMatches) -> ExitCode + Send + Sync + 'static,
    ) -> Self {
        ExtraCommand {
            command,
            run: Arc::new(run),
        }
    }

    /// The subcommand name.
    pub fn name(&self) -> &str {
        self.command.get_name()
    }
}

impl std::fmt::Debug for ExtraCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtraCommand")
            .field("name", &self.name())
            .finish_non_exhaustive()
    }
}

/// The parser of a binary: [`Cli`] plus the wiring's extra subcommands and `check-config`
/// roles.
///
/// # Panics
///
/// When an extra subcommand or role reuses a name the parser already has (a wiring error,
/// caught by the edition's own tests).
pub fn command(wiring: &crate::Wiring) -> clap::Command {
    let mut cmd = Cli::command();
    if !wiring.check_config_roles.is_empty() {
        let mut values: Vec<PossibleValue> = crate::check_config::Role::value_variants()
            .iter()
            .filter_map(ValueEnum::to_possible_value)
            .collect();
        for role in &wiring.check_config_roles {
            assert!(
                !values.iter().any(|v| v.matches(role.name, false)),
                "check-config role `{}` is already defined",
                role.name
            );
            values.push(PossibleValue::new(role.name).help(role.help));
        }
        cmd = cmd.mut_subcommand("check-config", |c| {
            c.mut_arg("role", |a| {
                a.value_parser(PossibleValuesParser::new(values))
            })
        });
    }
    for extra in &wiring.commands {
        assert!(
            cmd.find_subcommand(extra.name()).is_none(),
            "subcommand `{}` is already defined",
            extra.name()
        );
        cmd = cmd.subcommand(extra.command.clone());
    }
    cmd
}

/// `fastwaf check-config` when the wiring adds roles (`--role` is then a string).
fn check_config_with_roles(m: &ArgMatches, wiring: &crate::Wiring) -> ExitCode {
    let role = m.get_one::<String>("role").cloned().unwrap_or_default();
    let request = crate::check_config::CheckConfigRequest {
        config: m.get_one::<PathBuf>("config").cloned(),
        no_files: m.get_flag("no_files"),
        print: m.get_flag("print"),
    };
    if let Some(extra) = wiring.check_config_roles.iter().find(|r| r.name == role) {
        return (extra.run)(&request);
    }
    match <crate::check_config::Role as ValueEnum>::from_str(&role, false) {
        Ok(role) => crate::check_config::run_check_config(&crate::check_config::CheckConfigArgs {
            role,
            config: request.config,
            no_files: request.no_files,
            print: request.print,
        }),
        Err(e) => {
            eprintln!("--role: {e}");
            ExitCode::from(2)
        }
    }
}

/// Entry point of the Community binary.
pub fn main() -> ExitCode {
    main_with(&crate::Wiring::community())
}

/// Entry point of a binary with the given wiring (same subcommands and configuration for every
/// edition, plus the wiring's extra subcommands).
pub fn main_with(wiring: &crate::Wiring) -> ExitCode {
    main_with_args(wiring, std::env::args_os())
}

/// [`main_with`] over explicit arguments (the first is the program name). Parse errors print
/// clap's message and return 2; `--help` and `--version` print and return 0.
pub fn main_with_args<I, T>(wiring: &crate::Wiring, args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = match command(wiring).try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => return clap_exit(&e),
    };
    if let Some((name, sub)) = matches.subcommand() {
        if let Some(extra) = wiring.commands.iter().find(|c| c.name() == name) {
            return (extra.run)(sub);
        }
        if name == "check-config" && !wiring.check_config_roles.is_empty() {
            return check_config_with_roles(sub, wiring);
        }
    }
    match Cli::from_arg_matches(&matches) {
        Ok(cli) => run_cli(cli, wiring),
        Err(e) => clap_exit(&e),
    }
}

fn clap_exit(e: &clap::Error) -> ExitCode {
    let _ = e.print();
    if e.use_stderr() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_cli(cli: Cli, wiring: &crate::Wiring) -> ExitCode {
    crate::tooling::use_wiring(wiring);
    match cli.command {
        Command::Dataplane(args) => run_dataplane(&args, wiring),
        Command::Controller(args) => crate::controller_cmd::run_controller_wired(&args, wiring),
        Command::Feed(cli) => fastwaf_rule_feed::cli::run(cli),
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
        Command::Migrate {
            command: crate::migrate::MigrateCommand::ConfigMaps(args),
        } => crate::migrate_objects::run_config_maps(&args),
        Command::Migrate {
            command: crate::migrate::MigrateCommand::V1beta1(args),
        } => crate::migrate_v1beta1::run_v1beta1(&args),
        Command::Glue(args) => crate::compile_cmd::run_glue(&args),
        Command::CheckConfig(args) => crate::check_config::run_check_config(&args),
        Command::Explain(args) => crate::explain::run_explain(&args),
        Command::Tune(args) => crate::tune::run_tune(&args),
        Command::Watch(args) => crate::watch::run_watch(&args),
        Command::Apis(args) => crate::apis::run_apis(&args),
        Command::Scripts(args) => crate::scripts::run_scripts(&args),
        Command::Mcp(args) => crate::mcp::run_mcp(&args),
        Command::Gateway(cmd) => crate::gateway_cmd::run_gateway(cmd, wiring),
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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::check_config::{CheckConfigRequest, CheckConfigRole};

    fn code(c: ExitCode) -> String {
        format!("{c:?}")
    }

    fn names(cmd: &clap::Command) -> Vec<String> {
        cmd.get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect()
    }

    #[test]
    fn community_parser_is_unchanged() {
        let w = crate::Wiring::community();
        let mut built = command(&w);
        let mut plain = Cli::command();
        assert_eq!(names(&built), names(&plain));
        assert_eq!(
            built.render_long_help().to_string(),
            plain.render_long_help().to_string()
        );
        let mut built_cc = built.find_subcommand_mut("check-config").unwrap().clone();
        let mut plain_cc = plain.find_subcommand_mut("check-config").unwrap().clone();
        assert_eq!(
            built_cc.render_long_help().to_string(),
            plain_cc.render_long_help().to_string()
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "no-such-command"])),
            code(ExitCode::from(2))
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "--help"])),
            code(ExitCode::SUCCESS)
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "crd"])),
            code(ExitCode::SUCCESS)
        );
        assert_eq!(
            code(main_with_args(
                &w,
                ["fastwaf", "check-config", "--role", "console"]
            )),
            code(ExitCode::from(2)),
            "Community has no console role"
        );
    }

    #[test]
    fn gateway_subcommands_parse() {
        use crate::gateway_cmd::GatewaySubcommand;
        let cli = Cli::try_parse_from([
            "fastwaf",
            "gateway",
            "proxy",
            "--controller-san",
            "fastwaf-gateway-controller.fastwaf-system.svc",
            "--pod-name",
            "fwgw-0",
        ])
        .unwrap();
        let Command::Gateway(cmd) = cli.command else {
            panic!("not a gateway command");
        };
        let GatewaySubcommand::Proxy(p) = cmd.command else {
            panic!("not proxy");
        };
        assert_eq!(p.snapshot_listen, "0.0.0.0:9444".parse().unwrap());
        assert_eq!(p.admin_listen, "0.0.0.0:9090".parse().unwrap());
        assert_eq!(p.pod_name, "fwgw-0");

        let cli = Cli::try_parse_from([
            "fastwaf",
            "gateway",
            "controller",
            "--namespace",
            "fastwaf-system",
            "--gateway-namespace",
            "iot",
            "--proxy-image",
            "example.com/fastwaf:0.1.4",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Gateway(crate::gateway_cmd::GatewayCommand {
                command: GatewaySubcommand::Controller(_)
            })
        ));
        assert!(
            Cli::try_parse_from([
                "fastwaf",
                "gateway",
                "controller",
                "--namespace",
                "x",
                "--proxy-image",
                "i"
            ])
            .is_err(),
            "--gateway-namespace is required"
        );
        let w = crate::Wiring::community();
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "gateway", "--help"])),
            code(ExitCode::SUCCESS)
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "gateway"])),
            code(ExitCode::from(2))
        );
    }

    type Seen = Arc<Mutex<Vec<String>>>;

    fn edition(seen: &Seen) -> crate::Wiring {
        let mut w = crate::Wiring::community();
        let s = seen.clone();
        w.commands.push(ExtraCommand::new(
            clap::Command::new("console")
                .about("Run the console")
                .subcommand_required(false)
                .arg(clap::Arg::new("config").long("config").global(true))
                .subcommand(clap::Command::new("serve"))
                .subcommand(clap::Command::new("migrate")),
            move |m| {
                let sub = m.subcommand_name().unwrap_or("serve").to_owned();
                let cfg = m.get_one::<String>("config").cloned().unwrap_or_default();
                s.lock().unwrap().push(format!("console {sub} {cfg}"));
                ExitCode::from(7)
            },
        ));
        let s = seen.clone();
        w.check_config_roles.push(CheckConfigRole::new(
            "console",
            "`fastwaf console`",
            move |r: &CheckConfigRequest| {
                s.lock().unwrap().push(format!(
                    "check {} {} {}",
                    r.config
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    r.no_files,
                    r.print
                ));
                ExitCode::from(5)
            },
        ));
        w
    }

    #[test]
    fn extra_subcommand_joins_the_parser() {
        let seen: Seen = Arc::default();
        let w = edition(&seen);
        let mut cmd = command(&w);
        assert!(names(&cmd).contains(&"console".to_owned()));
        let help = cmd.render_help().to_string();
        assert!(
            help.contains("console") && help.contains("Run the console"),
            "{help}"
        );
        assert!(
            help.contains("dataplane") && help.contains("controller"),
            "{help}"
        );

        assert_eq!(
            code(main_with_args(
                &w,
                ["fastwaf", "console", "migrate", "--config", "/c.yaml"]
            )),
            code(ExitCode::from(7))
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "console"])),
            code(ExitCode::from(7))
        );
        assert_eq!(
            code(main_with_args(&w, ["fastwaf", "console", "bogus"])),
            code(ExitCode::from(2)),
            "the extra subcommand gets clap's errors"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            ["console migrate /c.yaml", "console serve "]
        );
    }

    #[test]
    fn extra_check_config_role() {
        let seen: Seen = Arc::default();
        let w = edition(&seen);
        assert_eq!(
            code(main_with_args(
                &w,
                [
                    "fastwaf",
                    "check-config",
                    "--role",
                    "console",
                    "--config",
                    "/c.yaml",
                    "--no-files"
                ]
            )),
            code(ExitCode::from(5))
        );
        assert_eq!(
            code(main_with_args(
                &w,
                ["fastwaf", "check-config", "--role=console", "--print"]
            )),
            code(ExitCode::from(5))
        );
        let missing = std::env::temp_dir().join(format!(
            "fastwaf-cli-missing-{}/controller.yaml",
            std::process::id()
        ));
        assert_eq!(
            code(main_with_args(
                &w,
                [
                    "fastwaf".into(),
                    "check-config".into(),
                    "--role".into(),
                    "controller".into(),
                    "--no-files".into(),
                    "--config".into(),
                    missing.into_os_string(),
                ]
            )),
            code(ExitCode::from(2)),
            "the Community roles still run their own checks"
        );
        assert_eq!(
            code(main_with_args(
                &w,
                ["fastwaf", "check-config", "--role", "bogus"]
            )),
            code(ExitCode::from(2))
        );
        let mut cmd = command(&w);
        let help = cmd
            .find_subcommand_mut("check-config")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(
            help.contains("controller") && help.contains("dataplane") && help.contains("console"),
            "{help}"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            ["check /c.yaml true false", "check  false true"]
        );
    }

    #[test]
    #[should_panic(expected = "subcommand `controller` is already defined")]
    fn extra_subcommand_cannot_shadow_a_community_one() {
        let mut w = crate::Wiring::community();
        w.commands
            .push(ExtraCommand::new(clap::Command::new("controller"), |_| {
                ExitCode::SUCCESS
            }));
        let _ = command(&w);
    }

    #[test]
    #[should_panic(expected = "check-config role `dataplane` is already defined")]
    fn extra_role_cannot_shadow_a_community_one() {
        let mut w = crate::Wiring::community();
        w.check_config_roles
            .push(CheckConfigRole::new("dataplane", "", |_| ExitCode::SUCCESS));
        let _ = command(&w);
    }
}
