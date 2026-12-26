//! `fastwaf controller` and `fastwaf crd` (contract §10.2, §10.4).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use fastwaf_controller::{ControllerConfig, ControllerOptions, GatewayWaf};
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
    let cfg = match load(args.config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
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
        let result = match client().await {
            Ok(client) => run(cfg, wiring, client, None, token).await,
            Err(e) => Err(e),
        };
        match result {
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

/// Loads and checks the controller configuration; a problem is printed.
pub(crate) fn load(path: Option<&Path>) -> Result<ControllerConfig, ExitCode> {
    let checked = ControllerConfig::load(path)
        .map_err(|e| e.to_string())
        .and_then(|c| match c.check_identity() {
            Ok(()) => Ok(c),
            Err(e) => Err(e.to_string()),
        });
    checked.map_err(|e| {
        eprintln!("configuration error: {e}");
        ExitCode::from(2)
    })
}

/// An API client from the in-cluster configuration or `KUBECONFIG`.
pub(crate) async fn client() -> anyhow::Result<kube::Client> {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    Ok(kube::Client::try_default().await?)
}

/// Runs the WAF controller with the plugins and licensing of `wiring`; `gateway` joins the
/// gateway controller of this process.
pub(crate) async fn run(
    cfg: ControllerConfig,
    wiring: &Wiring,
    client: kube::Client,
    gateway: Option<Arc<GatewayWaf>>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let mut plugins = (wiring.controller_plugins)(&cfg);
    plugins.inspection = (wiring.registry)();
    let licensing = (wiring.licensing)(&cfg);
    let options = ControllerOptions {
        serve_admin: true,
        edition: Some(wiring.edition),
        license_state: licensing.state.clone(),
        gateway,
        ..ControllerOptions::default()
    };
    fastwaf_controller::run_controller_with(
        client,
        plugins,
        licensing.entitlements,
        cfg,
        shutdown,
        options,
    )
    .await
}
