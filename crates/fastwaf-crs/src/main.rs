//! `fastwaf-crs transpile <crs-rules-dir> --out <dir>`, `fastwaf-crs catalog`: see the library
//! documentation.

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
        #[arg(long, default_value_t = 4)]
        fw_revision: u32,
    },
    /// Generates the rule catalog (`rules/catalog.json`) from the committed rule files, packs and
    /// curated text (`rules/catalog/`); `--check` compares instead of writing.
    Catalog {
        /// The `rules/` directory.
        #[arg(long, default_value = "rules")]
        rules: PathBuf,
        /// Output file; default `<rules>/catalog.json`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Fail when the file differs from the generated catalog instead of writing it.
        #[arg(long)]
        check: bool,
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
    /// Summarizes a go-ftw run (`scripts/ftw/run.sh`): outcomes per family, expected failures
    /// from `ftw-overrides.yaml`, failure causes, and the comparison with the offline replay.
    FtwReport {
        /// CRS regression tests directory (`tests/regression/tests`).
        #[arg(long)]
        tests: PathBuf,
        /// go-ftw JSON result (`-o json -f <file> --report-triggered-rules`).
        #[arg(long)]
        results: PathBuf,
        /// `ftw-overrides.yaml` (expected failures).
        #[arg(long)]
        overrides: PathBuf,
        /// Skip the offline replay comparison.
        #[arg(long)]
        no_replay: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Replay { tests, verbose } => replay(&tests, verbose),
        Cmd::Catalog { rules, out, check } => catalog(&rules, out, check),
        Cmd::FtwReport {
            tests,
            results,
            overrides,
            no_replay,
        } => ftw_report(&tests, &results, &overrides, !no_replay),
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

fn catalog(rules: &std::path::Path, out: Option<PathBuf>, check: bool) -> ExitCode {
    let out = out.unwrap_or_else(|| rules.join("catalog.json"));
    let text = match fastwaf_crs::catalog::generate(rules) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("fastwaf-crs: catalog: {e}");
            return ExitCode::FAILURE;
        }
    };
    if check {
        return match std::fs::read_to_string(&out) {
            Ok(current) if current == text => {
                println!("{} is up to date", out.display());
                ExitCode::SUCCESS
            }
            Ok(_) => {
                eprintln!(
                    "fastwaf-crs: {} is out of date; run fastwaf-crs catalog",
                    out.display()
                );
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("fastwaf-crs: {}: {e}", out.display());
                ExitCode::FAILURE
            }
        };
    }
    match std::fs::write(&out, &text) {
        Ok(()) => {
            println!("wrote {}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("fastwaf-crs: {}: {e}", out.display());
            ExitCode::FAILURE
        }
    }
}

fn compiled_crs() -> Option<fastwaf_rules::CompiledRuleSet> {
    use fastwaf_rules::crs::{crs_v4_31_0_compile_limits, load_crs_v4_31_0};
    use fastwaf_rules::{CompiledRuleSet, builtin_detectors};
    match load_crs_v4_31_0().and_then(|l| {
        CompiledRuleSet::compile(
            &l.rule_set,
            &builtin_detectors(),
            &crs_v4_31_0_compile_limits(),
        )
    }) {
        Ok(out) => Some(out.rule_set),
        Err(e) => {
            eprintln!("fastwaf-crs: {e:?}");
            None
        }
    }
}

fn ftw_report(
    tests: &std::path::Path,
    results: &std::path::Path,
    overrides: &std::path::Path,
    with_replay: bool,
) -> ExitCode {
    use fastwaf_crs::ftw_report::{build, load_tests, parse_overrides, parse_results, render};
    use fastwaf_crs::smoke::crs_id;
    let Some(set) = compiled_crs() else {
        return ExitCode::FAILURE;
    };
    let read = |p: &std::path::Path| {
        std::fs::read_to_string(p).map_err(|e| eprintln!("fastwaf-crs: {}: {e}", p.display()))
    };
    let (Ok(results_text), Ok(overrides_text)) = (read(results), read(overrides)) else {
        return ExitCode::FAILURE;
    };
    let parsed = match parse_results(&results_text) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fastwaf-crs: {}: {e}", results.display());
            return ExitCode::FAILURE;
        }
    };
    let cases = match load_tests(tests) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fastwaf-crs: {}: {e}", tests.display());
            return ExitCode::FAILURE;
        }
    };
    let known = set.rules().map(|r| crs_id(r.id).to_owned()).collect();
    let report = build(&cases, &parsed, &parse_overrides(&overrides_text), &known);
    let replay = if with_replay {
        match fastwaf_crs::smoke::replay(tests, &set) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("fastwaf-crs: replay: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    print!("{}", render(&report, replay.as_ref()));
    ExitCode::SUCCESS
}

fn replay(tests: &std::path::Path, verbose: bool) -> ExitCode {
    let Some(set) = compiled_crs() else {
        return ExitCode::FAILURE;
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
