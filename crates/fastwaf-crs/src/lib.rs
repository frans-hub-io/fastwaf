//! `fastwaf-crs`: offline OWASP CRS → FastWAF native rule transpiler (ADR-13, FW-R41).
//!
//! The transpiler is a development tool; the binary links only the SecLang parser, for
//! `fastwaf migrate ingress-nginx`. It parses the SecLang `.conf` files of a CRS
//! release ([`seclang`]), translates every request-side rule into the native rule format or
//! records why it could not ([`translate`]), and writes the committed rule set
//! ([`emit`], [`ftw`]):
//!
//! - `rules/crs/v<ver>/<file>.yaml`: one native `RuleSet` document per CRS file family;
//! - `rules/crs/v<ver>/testoverride.yaml`: every rule not translated, translated with a
//!   semantic difference, or moved to the backtracking engine, with reason codes;
//! - `rules/crs/v<ver>/upstream.yaml`: the CRS file and line of every native rule, with notes on
//!   how the native form expresses it (input of the rule catalog, [`catalog`]);
//! - `rules/crs/v<ver>/NOTICE`: attribution, licence and the CRS commit;
//! - `rules/crs/v<ver>/ftw-overrides.yaml`: CRS regression tests expected to fail because of
//!   `testoverride.yaml` (go-ftw overrides format).
//!
//! The committed set is embedded by `fastwaf-rules` (`fastwaf_rules::crs`). [`smoke`] replays the
//! CRS regression tests offline; [`ftw_report`] summarizes a go-ftw run through a gateway and
//! compares it with the replay.

pub mod catalog;
pub mod emit;
pub mod ftw;
pub mod ftw_report;
pub mod seclang;
pub mod smoke;
pub mod translate;

use std::path::{Path, PathBuf};

use emit::SetInfo;
use translate::{FileResult, Status};

/// What [`transpile`] needs.
#[derive(Clone, Debug)]
pub struct Options {
    /// The CRS `rules/` directory.
    pub rules_dir: PathBuf,
    /// Output directory (receives the files directly, e.g. `rules/crs/v4.31.0`).
    pub out_dir: PathBuf,
    /// The CRS `tests/regression/tests` directory, for `ftw-overrides.yaml`.
    pub tests_dir: Option<PathBuf>,
    /// Version and commit metadata.
    pub info: SetInfo,
}

/// What [`transpile`] wrote.
#[derive(Debug)]
pub struct Summary {
    /// Per-file results.
    pub files: Vec<FileResult>,
    /// Files written (relative names).
    pub written: Vec<String>,
    /// Number of go-ftw test files read.
    pub ftw_files_read: usize,
    /// Number of go-ftw override entries.
    pub ftw_overrides: usize,
}

/// Runs the transpiler and writes the output directory.
pub fn transpile(opts: &Options) -> Result<Summary, Box<dyn std::error::Error>> {
    let mut t = translate::Transpiler::new(&opts.rules_dir);
    let files = t.run()?;
    std::fs::create_dir_all(&opts.out_dir)?;
    let mut written = Vec::new();
    let write = |name: &str, text: &str, written: &mut Vec<String>| -> std::io::Result<()> {
        std::fs::write(opts.out_dir.join(name), text)?;
        written.push(name.to_owned());
        Ok(())
    };
    for f in &files {
        if let Some(y) = emit::rule_file(f, &opts.info) {
            write(&emit::yaml_name(&f.file), &y, &mut written)?;
        }
    }
    write(
        "testoverride.yaml",
        &emit::testoverride(&files, &opts.info),
        &mut written,
    )?;
    write(
        "upstream.yaml",
        &emit::upstream_index(&files, &opts.info),
        &mut written,
    )?;
    let copyright = copyright_lines(&opts.rules_dir);
    write(
        "NOTICE",
        &emit::notice(&opts.info, &copyright),
        &mut written,
    )?;
    let (mut ftw_files_read, mut ftw_overrides) = (0, 0);
    if let Some(dir) = &opts.tests_dir {
        let (ov, read) = ftw::overrides(dir, &files)?;
        ftw_files_read = read;
        ftw_overrides = ov.len();
        write(
            "ftw-overrides.yaml",
            &emit::ftw_overrides(&ov, &opts.info),
            &mut written,
        )?;
    }
    Ok(Summary {
        files,
        written,
        ftw_files_read,
        ftw_overrides,
    })
}

/// The copyright lines of the CRS file headers (`# Copyright (c) ...`) that most files carry.
pub fn copyright_lines(rules_dir: &Path) -> Vec<String> {
    let Ok(files) = translate::list_rule_files(rules_dir) else {
        return Vec::new();
    };
    let mut seen: Vec<(String, usize)> = Vec::new();
    for f in &files {
        let Ok(text) = std::fs::read_to_string(rules_dir.join(f)) else {
            continue;
        };
        for line in text.lines().take(20) {
            let line = line.trim_start_matches('#').trim();
            if line.starts_with("Copyright") {
                match seen.iter_mut().find(|(l, _)| l == line) {
                    Some((_, n)) => *n += 1,
                    None => seen.push((line.to_owned(), 1)),
                }
            }
        }
    }
    seen.into_iter()
        .filter(|(_, n)| n * 2 > files.len())
        .map(|(l, _)| l)
        .collect()
}

/// A human-readable statistics table for a run.
pub fn stats_table(files: &[FileResult]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{:<45} {:>5} {:>5} {:>5} {:>5} {:>5}  top reasons",
        "file", "total", "ok", "diff", "bt", "not"
    );
    for f in files {
        let c = translate::status_counts(f.outcomes.iter());
        let get = |st: Status| c.get(&st).copied().unwrap_or(0);
        let mut reasons: Vec<(String, usize)> =
            emit::reason_counts(f.outcomes.iter()).into_iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let top: Vec<String> = reasons
            .iter()
            .take(4)
            .map(|(r, n)| format!("{r}={n}"))
            .collect();
        let _ = writeln!(
            s,
            "{:<45} {:>5} {:>5} {:>5} {:>5} {:>5}  {}",
            f.file,
            f.outcomes.len(),
            get(Status::Translated),
            get(Status::Differs),
            get(Status::Backtrack),
            get(Status::NotTranslated),
            top.join(" ")
        );
    }
    s
}
