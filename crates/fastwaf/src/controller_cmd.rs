//! `fastwaf controller` and `fastwaf crd` (contract §10.2, §10.4).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use fastwaf_controller::{ControllerConfig, ControllerOptions};
use fastwaf_dataplane::config::LogFormat;
use tokio_util::sync::CancellationToken;

use crate::wiring::Wiring;

/// `fastwaf controller` flags.
#[derive(Debug, Default, Args)]
pub struct ControllerArgs {
    /// Configuration file (`FASTWAF_CONFIG`, default /etc/fastwaf/controller.yaml).
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub config: Option<PathBuf>,
}

/// Prints the FastWAF CRDs as a multi-document YAML stream.
pub fn print_crd() -> ExitCode {
    for (_, crd) in fastwaf_controller::crds() {
        print!("---\n{}", fastwaf_controller::crd_yaml(&crd));
    }
    ExitCode::SUCCESS
}

/// Runs the controller with the Community plugins and entitlements.
pub fn run_controller(args: &ControllerArgs) -> ExitCode {
    run_controller_wired(args, &Wiring::community())
}

/// Runs the controller with the plugins and licensing of `wiring`.
pub fn run_controller_wired(args: &ControllerArgs, wiring: &Wiring) -> ExitCode {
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
    let (rt, telemetry) =
        match crate::cli::runtime_with_telemetry(format, crate::cli::CONTROLLER_SERVICE) {
            Ok(r) => r,
            Err(code) => return code,
        };
    let code = rt.block_on(async {
        let token = CancellationToken::new();
        tokio::spawn(crate::cli::shutdown_signal(token.clone()));
        let plugins = (wiring.controller_plugins)(&cfg);
        let licensing = (wiring.licensing)(&cfg);
        let options = ControllerOptions {
            serve_admin: true,
            edition: Some(wiring.edition),
            license_state: licensing.state.clone(),
            ..ControllerOptions::default()
        };
        match fastwaf_controller::run_controller_with_options(
            plugins,
            Arc::clone(&licensing.entitlements),
            cfg,
            token,
            options,
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "controller failed");
                ExitCode::FAILURE
            }
        }
    });
    telemetry.shutdown();
    code
}
