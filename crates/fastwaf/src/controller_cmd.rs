//! `fastwaf controller` and `fastwaf crd` (contract §10.2, §10.4).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use fastwaf_controller::{CommunityEntitlements, ControllerConfig, ControllerPlugins};
use fastwaf_dataplane::config::LogFormat;
use tokio_util::sync::CancellationToken;

/// `fastwaf controller` flags.
#[derive(Debug, Default, Args)]
pub struct ControllerArgs {
    /// Configuration file (`FASTWAF_CONFIG`, default /etc/fastwaf/controller.yaml).
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub config: Option<PathBuf>,
}

/// Prints the FastWafPolicy CRD.
pub fn print_crd() -> ExitCode {
    print!("{}", fastwaf_controller::crd_yaml());
    ExitCode::SUCCESS
}

/// Runs the controller with the Community plugins and entitlements.
pub fn run_controller(args: &ControllerArgs) -> ExitCode {
    let cfg = match ControllerConfig::load(args.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = cfg.check_identity() {
        eprintln!("configuration error: {e}");
        return ExitCode::from(2);
    }
    let format = if cfg.log_format == "text" {
        LogFormat::Text
    } else {
        LogFormat::Json
    };
    crate::cli::init_logging(format);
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
        tokio::spawn(crate::cli::shutdown_signal(token.clone()));
        let plugins = ControllerPlugins::community(cfg.sources.file_root.clone());
        match fastwaf_controller::run_controller(
            plugins,
            Arc::new(CommunityEntitlements::new()),
            cfg,
            token,
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "controller failed");
                ExitCode::FAILURE
            }
        }
    })
}
