//! `fastwaf check-config --role controller|dataplane`: reads the configuration file, the
//! environment and (data plane) flags exactly as the role does at start-up, runs the same
//! checks, and stops before binding a port or contacting the API server.
//!
//! An edition binary adds roles of its own subcommands with [`CheckConfigRole`] in
//! [`crate::Wiring::check_config_roles`]; `--role` then accepts their names too.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, ValueEnum};
use fastwaf_controller::ControllerConfig;
use fastwaf_dataplane::{PodIdentity, SourceKind};
use fastwaf_snapshot::TlsFiles;
use fastwaf_snapshot::tls::TlsMaterial;
use serde_json::Value;

use crate::cli::{DataplaneArgs, load_dataplane_config};

/// The role whose start-up checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Role {
    /// `fastwaf controller`.
    Controller,
    /// `fastwaf dataplane`.
    Dataplane,
}

/// `fastwaf check-config` flags.
#[derive(Debug, Clone, Args)]
pub struct CheckConfigArgs {
    /// Role.
    #[arg(long, value_enum)]
    pub role: Role,
    /// Configuration file (`FASTWAF_CONFIG`; default /etc/fastwaf/controller.yaml or
    /// /etc/fastwaf/dataplane.yaml).
    #[arg(long, env = "FASTWAF_CONFIG")]
    pub config: Option<PathBuf>,
    /// Skip what exists only inside the pod: the files and directories the configuration names
    /// (TLS material, the controller's spec root) and the downward-API variables POD_NAME,
    /// POD_NAMESPACE and POD_UID. For validating a rendered configuration away from the pod.
    #[arg(long)]
    pub no_files: bool,
    /// Print the effective configuration as JSON.
    #[arg(long)]
    pub print: bool,
}

/// The flags of `fastwaf check-config` handed to a [`CheckConfigRole`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckConfigRequest {
    /// `--config` (or `FASTWAF_CONFIG`).
    pub config: Option<PathBuf>,
    /// `--no-files`.
    pub no_files: bool,
    /// `--print`.
    pub print: bool,
}

/// Runs the checks of an edition's role; returns 0 when the role would start, 2 when not.
pub type CheckConfigFn = Arc<dyn Fn(&CheckConfigRequest) -> ExitCode + Send + Sync>;

/// A `--role` value an edition binary adds to `fastwaf check-config` (for a subcommand it adds
/// with [`crate::cli::ExtraCommand`]).
#[derive(Clone)]
pub struct CheckConfigRole {
    /// The `--role` value; must differ from `controller` and `dataplane`.
    pub name: &'static str,
    /// One line for the help text.
    pub help: &'static str,
    /// Runs the checks.
    pub run: CheckConfigFn,
}

impl CheckConfigRole {
    /// A role named `name`.
    pub fn new(
        name: &'static str,
        help: &'static str,
        run: impl Fn(&CheckConfigRequest) -> ExitCode + Send + Sync + 'static,
    ) -> Self {
        CheckConfigRole {
            name,
            help,
            run: Arc::new(run),
        }
    }
}

impl std::fmt::Debug for CheckConfigRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckConfigRole")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Outcome of the checks: errors stop start-up, warnings do not.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Errors.
    pub errors: Vec<String>,
    /// Warnings.
    pub warnings: Vec<String>,
    /// The effective configuration.
    pub effective: Option<Value>,
}

fn tls(files: TlsFiles, what: &str, out: &mut CheckOutcome) {
    if let Err(e) = TlsMaterial::load(&files) {
        out.errors.push(format!("{what}: {e}"));
    }
}

/// The `OTEL_*` variables as the role reads them at start-up.
fn otel(service: &str, out: &mut CheckOutcome) {
    if let Err(e) = fastwaf_observe::OtlpConfig::from_env(service) {
        out.errors.push(e.to_string());
    }
}

/// The controller's start-up checks: file and environment (`FASTWAF_WATCH_NAMESPACES`,
/// `FASTWAF_LOG_FORMAT`), consistency, and with `in_pod` the pod identity (`POD_NAME`,
/// `POD_NAMESPACE`), the snapshot client TLS files and the spec root.
pub fn check_controller(config: Option<&std::path::Path>, in_pod: bool) -> CheckOutcome {
    let mut out = CheckOutcome::default();
    let cfg = match ControllerConfig::load(config) {
        Ok(c) => c,
        Err(e) => {
            out.errors.push(format!("{}: {}", e.path, e.message));
            return out;
        }
    };
    otel(crate::cli::CONTROLLER_SERVICE, &mut out);
    if in_pod {
        if let Err(e) = cfg.check_identity() {
            out.errors.push(format!("{}: {}", e.path, e.message));
        }
        let t = &cfg.tls.snapshot;
        tls(
            TlsFiles::new(&t.cert_file, &t.key_file, &t.ca_file),
            "tls.snapshot",
            &mut out,
        );
        if !cfg.sources.file_root.is_dir() {
            out.warnings.push(format!(
                "sources.fileRoot {} is not a directory: file sources will fail",
                cfg.sources.file_root.display()
            ));
        }
    }
    out.effective = serde_json::to_value(&cfg).ok();
    out
}

/// The data plane's start-up checks: file, environment (`FASTWAF_CONFIG`,
/// `FASTWAF_LOG_FORMAT`, `OTEL_*`), validation, the snapshot source and, with `in_pod`, the pod identity
/// (`POD_NAME`, `POD_UID`) and the TLS files of `source: sink`.
pub fn check_dataplane(args: &DataplaneArgs, in_pod: bool) -> CheckOutcome {
    let mut out = CheckOutcome::default();
    let cfg = match load_dataplane_config(args) {
        Ok(c) => c,
        Err(e) => {
            out.errors.push(format!("{}: {}", e.path, e.message));
            return out;
        }
    };
    otel(crate::cli::DATAPLANE_SERVICE, &mut out);
    match (cfg.snapshot.source(), &cfg.snapshot.dir) {
        (SourceKind::Dir, None) => out
            .errors
            .push("snapshot.dir: required with source: dir".to_owned()),
        (SourceKind::Dir, Some(d)) if !d.is_dir() => out.warnings.push(format!(
            "snapshot.dir {} does not exist yet: requests get snapshot.noSnapshotAction until it does",
            d.display()
        )),
        (SourceKind::Dir, Some(_)) => {}
        (SourceKind::Sink, _) if in_pod => {
            if PodIdentity::from_env().is_none() {
                out.errors.push(
                    "POD_NAME and POD_UID must be set for snapshot.source: sink".to_owned(),
                );
            }
            let t = &cfg.tls.snapshot;
            tls(
                TlsFiles::new(&t.cert_file, &t.key_file, &t.ca_file),
                "tls.snapshot",
                &mut out,
            );
            if let Err(e) = fastwaf_snapshot::PeerTrust::load(
                &t.ca_file,
                &t.controller_san,
                t.console.trust().as_ref(),
            ) {
                out.errors
                    .push(format!("tls.snapshot: client identities: {e}"));
            }
        }
        (SourceKind::Sink, _) => {}
    }
    out.effective = serde_json::to_value(&cfg).ok();
    out
}

/// Runs `fastwaf check-config`: 0 when the role would start, 2 when it would refuse to.
pub fn run_check_config(args: &CheckConfigArgs) -> ExitCode {
    let out = match args.role {
        Role::Controller => check_controller(args.config.as_deref(), !args.no_files),
        Role::Dataplane => {
            let dp = DataplaneArgs {
                config: args.config.clone(),
                log_format: std::env::var("FASTWAF_LOG_FORMAT").ok(),
                ..DataplaneArgs::default()
            };
            check_dataplane(&dp, !args.no_files)
        }
    };
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    for e in &out.errors {
        eprintln!("error: {e}");
    }
    if args.print
        && let Some(v) = &out.effective
    {
        println!(
            "{}",
            serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
        );
    }
    if out.errors.is_empty() {
        eprintln!(
            "{} configuration ok",
            match args.role {
                Role::Controller => "controller",
                Role::Dataplane => "data-plane",
            }
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataplane_dir_source_and_invalid_values() {
        let dir = std::env::temp_dir().join(format!("fastwaf-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dataplane.yaml");
        std::fs::write(
            &path,
            format!("snapshot: {{source: dir, dir: {}}}\n", dir.display()),
        )
        .unwrap();
        let args = DataplaneArgs {
            config: Some(path.clone()),
            ..DataplaneArgs::default()
        };
        let out = check_dataplane(&args, true);
        assert!(out.errors.is_empty(), "{out:?}");
        assert!(out.warnings.is_empty(), "{out:?}");
        assert_eq!(out.effective.as_ref().unwrap()["snapshot"]["source"], "dir");

        std::fs::write(&path, "snapshot: {source: dir}\n").unwrap();
        let out = check_dataplane(&args, true);
        assert!(
            out.errors.iter().any(|e| e.contains("snapshot.dir")),
            "{out:?}"
        );

        std::fs::write(&path, "grpc: {maxMessageBytes: 10}\n").unwrap();
        assert!(!check_dataplane(&args, true).errors.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn controller_consistency_errors() {
        let dir = std::env::temp_dir().join(format!("fastwaf-check-c-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("controller.yaml");
        std::fs::write(&path, "glueNamespaces: [shop]\n").unwrap();
        let out = check_controller(Some(&path), false);
        assert!(
            out.errors
                .iter()
                .any(|e| e.contains("needs watchNamespaces")),
            "{out:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
