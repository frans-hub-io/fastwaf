//! `fastwaf feed`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, anyhow};
use clap::{Args, Subcommand};
use fastwaf_fetch::signature::PublicKey;

use crate::config::FeedConfig;
use crate::format::Feed;

/// `fastwaf feed`.
#[derive(Debug, Args)]
pub struct FeedCli {
    /// Subcommand.
    #[command(subcommand)]
    pub command: FeedCommand,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum FeedCommand {
    /// Check the feed once and write the rule sets (the chart runs this as a CronJob)
    Sync {
        /// Configuration file
        #[arg(
            long,
            value_name = "FILE",
            default_value = "/etc/fastwaf/feed/feed.yaml"
        )]
        config: PathBuf,
    },
    /// Verify a downloaded feed and list what it holds, without a cluster
    Verify {
        /// The document; the signature is read from the same path with .sig
        file: PathBuf,
        /// PEM file with the public key
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
    },
}

/// Verifies a file and describes it.
pub fn verify(file: &Path, key: &Path) -> anyhow::Result<String> {
    let read = |p: &Path| std::fs::read(p).with_context(|| format!("reading {}", p.display()));
    let key = PublicKey::from_pem(&read(key)?).map_err(|e| anyhow!("public key: {e}"))?;
    let mut sig = file.as_os_str().to_owned();
    sig.push(".sig");
    let feed =
        Feed::verified(&read(file)?, &read(Path::new(&sig))?, &key).map_err(|e| anyhow!("{e}"))?;
    let problems = feed.problems();
    anyhow::ensure!(problems.is_empty(), "{}", problems.join("\n"));
    let mut out = format!(
        "feed {} is signed by {}\ncreated {}, expires {}\n",
        feed.sequence,
        key.id(),
        feed.created_at.to_rfc3339(),
        feed.expires_at.to_rfc3339()
    );
    for (name, versions) in feed.packs().0 {
        for p in versions {
            out += &format!("pack {name} {}: {} rules\n", p.version, p.rules.len());
        }
    }
    for l in &feed.ip_reputation {
        out += &format!("IP reputation {}: {} entries\n", l.version, l.entries.len());
    }
    Ok(out)
}

fn sync(config: &Path) -> anyhow::Result<()> {
    let text =
        std::fs::read_to_string(config).with_context(|| format!("reading {}", config.display()))?;
    let cfg = FeedConfig::parse(&text).map_err(|e| anyhow!("{}: {e}", config.display()))?;
    let state = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(crate::sync::sync(&cfg))?;
    for p in &state.problems {
        tracing::warn!(problem = %p, "the rule feed has a problem; the installed rules stay in force");
    }
    for n in &state.notes {
        tracing::info!(note = %n, "left alone");
    }
    tracing::info!(
        sequence = state.sequence,
        rule_sets = state.rule_sets.len(),
        problems = state.problems.len(),
        "rule feed checked"
    );
    Ok(())
}

/// Runs the subcommand. A check whose outcome was saved ends with success, also when the feed
/// could not be used: the state says why, and a cluster without internet does not collect failed
/// Jobs.
pub fn run(cli: FeedCli) -> ExitCode {
    let done = match cli.command {
        FeedCommand::Verify { file, key } => verify(&file, &key).map(|text| print!("{text}")),
        FeedCommand::Sync { config } => {
            let _ = fastwaf_observe::init_with(fastwaf_observe::LogFormat::Json, None);
            sync(&config)
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
