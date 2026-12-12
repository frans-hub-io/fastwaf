//! `fastwaf-crs transpile <crs-rules-dir> --out <dir>`: see the library documentation.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fastwaf_crs::emit::SetInfo;
use fastwaf_crs::{Options, stats_table, transpile};

#[derive(Parser)]
#[command(
    name = "fastwaf-crs",
    about = "OWASP CRS to FastWAF native rule transpiler (dev tool)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Translates a CRS `rules/` directory into native rule files.
    Transpile {
        /// The CRS `rules/` directory.
        rules_dir: PathBuf,
        /// Output directory, e.g. `rules/crs/v4.31.0`.
        #[arg(long)]
        out: PathBuf,
        /// CRS regression tests directory (`tests/regression/tests`); default: next to the
        /// rules directory when present.
        #[arg(long)]
        tests: Option<PathBuf>,
        /// CRS version.
        #[arg(long, default_value = "4.31.0")]
        crs_version: String,
        /// CRS git commit of the release tag.
        #[arg(long)]
        crs_commit: String,
        /// Native rule set version suffix (`<crs-version>-fw.<n>`).
        #[arg(long, default_value_t = 1)]
        fw_revision: u32,
    },
    /// Replays the CRS regression test inputs against the embedded rule set without HTTP (a
    /// rough estimate before the go-ftw run).
    Replay {
        /// CRS regression tests directory (`tests/regression/tests`).
        tests: PathBuf,
        /// Print every miss and false hit.
        #[arg(long)]
        verbose: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Replay { tests, verbose } => replay(&tests, verbose),
        Cmd::Transpile {
            rules_dir,
            out,
            tests,
            crs_version,
            crs_commit,
            fw_revision,
        } => {
            let tests = tests.or_else(|| {
                let guess = rules_dir.parent()?.join("tests/regression/tests");
                guess.is_dir().then_some(guess)
            });
            let opts = Options {
                rules_dir,
                out_dir: out,
                tests_dir: tests,
                info: SetInfo {
                    set_version: format!("{crs_version}-fw.{fw_revision}"),
                    crs_version,
                    crs_commit,
                },
            };
            match transpile(&opts) {
                Ok(summary) => {
                    print!("{}", stats_table(&summary.files));
                    println!(
                        "wrote {} files to {}; go-ftw: {} test files read, {} override entries",
                        summary.written.len(),
                        opts.out_dir.display(),
                        summary.ftw_files_read,
                        summary.ftw_overrides
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fastwaf-crs: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn replay(tests: &std::path::Path, verbose: bool) -> ExitCode {
    use fastwaf_rules::crs::{crs_v4_31_0_compile_limits, load_crs_v4_31_0};
    use fastwaf_rules::{CompiledRuleSet, builtin_detectors};
    let set = match load_crs_v4_31_0().and_then(|l| {
        CompiledRuleSet::compile(
            &l.rule_set,
            &builtin_detectors(),
            &crs_v4_31_0_compile_limits(),
        )
    }) {
        Ok(out) => out.rule_set,
        Err(e) => {
            eprintln!("fastwaf-crs: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let r = match fastwaf_crs::smoke::replay(tests, &set) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fastwaf-crs: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{:<45} {:>8} {:>6} {:>10} {:>8} {:>7}",
        "tests", "expected", "hit", "notExpect", "falseHit", "skipped"
    );
    let mut total = fastwaf_crs::smoke::Tally::default();
    for (d, t) in &r.tallies {
        println!(
            "{d:<45} {:>8} {:>6} {:>10} {:>8} {:>7}",
            t.expected, t.hit, t.not_expected, t.false_hits, t.skipped
        );
        total.expected += t.expected;
        total.hit += t.hit;
        total.not_expected += t.not_expected;
        total.false_hits += t.false_hits;
        total.skipped += t.skipped;
    }
    println!(
        "{:<45} {:>8} {:>6} {:>10} {:>8} {:>7}",
        "total", total.expected, total.hit, total.not_expected, total.false_hits, total.skipped
    );
    if verbose {
        for (rule, file, test) in &r.misses {
            println!("miss {rule} in {file}-{test}");
        }
        for (rule, file, test) in &r.false_hits {
            println!("false hit {rule} in {file}-{test}");
        }
    }
    ExitCode::SUCCESS
}
