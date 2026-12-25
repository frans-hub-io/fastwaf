//! `fastwaf snapshot inspect`: prints a snapshot directory (manifest and objects) or one object
//! file, and verifies every digest and size against the manifest, then builds the snapshot with
//! the data plane's builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use fastwaf_core::{Digest, PluginRegistry};
use fastwaf_dataplane::source::{
    MANIFEST_FILE, OBJECTS_DIR, build_engine_snapshot, object_file_name,
};
use fastwaf_engine::CompileLimits;
use fastwaf_snapshot::{MAX_OBJECT_BYTES, Manifest};
use serde::Serialize;
use serde_json::Value;

use crate::tooling::read_limited;

/// `fastwaf snapshot inspect` flags.
#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Snapshot directory, its `manifest.json`, or one object file (`objects/<digest>.json`).
    pub path: PathBuf,
    /// Also print each object's canonical JSON.
    #[arg(long)]
    pub objects: bool,
    /// Print one JSON document instead of text.
    #[arg(long)]
    pub json: bool,
}

/// One object as found on disk.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectReport {
    /// Digest listed in the manifest (or taken from the file name).
    pub digest: String,
    /// Kind (`POLICY`, `RULESET`, ...), when listed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Size listed in the manifest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Size on disk.
    pub file_size: Option<u64>,
    /// sha256 of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_digest: Option<String>,
    /// Everything matches.
    pub ok: bool,
    /// What does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Canonical JSON (with `--objects`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
}

/// The whole report.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectReport {
    /// The manifest as read (canonical JSON).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Value>,
    /// Manifest checks (digest, formats, limits).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_problem: Option<String>,
    /// Objects.
    pub objects: Vec<ObjectReport>,
    /// The data plane's builder accepted the snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builds: Option<bool>,
    /// Why it did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_problem: Option<String>,
    /// Every check passed.
    pub ok: bool,
}

fn canonical(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice(bytes).ok()
}

fn check_object(
    digest: &Digest,
    kind: Option<String>,
    size: Option<u64>,
    path: &Path,
    with_content: bool,
) -> (ObjectReport, Option<Vec<u8>>) {
    let mut r = ObjectReport {
        digest: digest.to_string(),
        kind,
        size,
        file_size: None,
        actual_digest: None,
        ok: false,
        problem: None,
        content: None,
    };
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => {
            r.problem = Some("not a regular file".to_owned());
            return (r, None);
        }
        Ok(_) => {}
        Err(e) => {
            r.problem = Some(format!("{}: {e}", path.display()));
            return (r, None);
        }
    }
    let bytes = match read_limited(path, MAX_OBJECT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            r.problem = Some(e);
            return (r, None);
        }
    };
    r.file_size = Some(bytes.len() as u64);
    let actual = Digest::sha256(&bytes);
    r.actual_digest = Some(actual.to_string());
    r.problem = if actual != *digest {
        Some("sha256 does not match".to_owned())
    } else if size.is_some_and(|s| s != bytes.len() as u64) {
        Some("size does not match the manifest".to_owned())
    } else if canonical(&bytes).is_none() {
        Some("not JSON".to_owned())
    } else {
        None
    };
    r.ok = r.problem.is_none();
    if with_content && r.ok {
        r.content = canonical(&bytes);
    }
    (r, Some(bytes))
}

/// Inspects a snapshot directory (or a manifest file inside one).
pub fn inspect_dir(dir: &Path, with_content: bool) -> InspectReport {
    let mut report = InspectReport {
        manifest: None,
        manifest_problem: None,
        objects: Vec::new(),
        builds: None,
        build_problem: None,
        ok: false,
    };
    let manifest_path = dir.join(MANIFEST_FILE);
    if std::fs::symlink_metadata(&manifest_path).is_ok_and(|m| !m.file_type().is_file()) {
        report.manifest_problem = Some(format!("{}: not a regular file", manifest_path.display()));
        return report;
    }
    let bytes = match read_limited(&manifest_path, 16 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) => {
            report.manifest_problem = Some(e);
            return report;
        }
    };
    let manifest: Manifest = match serde_json::from_slice(&bytes) {
        Ok(m) => m,
        Err(e) => {
            report.manifest_problem = Some(format!("not a manifest: {e}"));
            return report;
        }
    };
    report.manifest = canonical(&bytes);
    if let Err(e) = manifest.verify() {
        report.manifest_problem = Some(e.to_string());
    }
    let mut objects: HashMap<Digest, Vec<u8>> = HashMap::new();
    for o in &manifest.objects {
        let kind = serde_json::to_value(o.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned));
        let path = dir.join(OBJECTS_DIR).join(object_file_name(&o.digest));
        let (r, b) = check_object(&o.digest, kind, Some(o.size), &path, with_content);
        if let Some(b) = b {
            objects.insert(o.digest, b);
        }
        report.objects.push(r);
    }
    let all_ok = report.manifest_problem.is_none() && report.objects.iter().all(|o| o.ok);
    if all_ok {
        match build_engine_snapshot(
            &manifest,
            &objects,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        ) {
            Ok(_) => report.builds = Some(true),
            Err(e) => {
                report.builds = Some(false);
                report.build_problem = Some(e.to_string());
            }
        }
    }
    report.ok = all_ok && report.builds == Some(true);
    report
}

/// Inspects one object file named `<64 hex>.json`.
pub fn inspect_object(path: &Path, with_content: bool) -> InspectReport {
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".json"))
        .unwrap_or("");
    let mut report = InspectReport {
        manifest: None,
        manifest_problem: None,
        objects: Vec::new(),
        builds: None,
        build_problem: None,
        ok: false,
    };
    match format!("{}{stem}", Digest::PREFIX).parse::<Digest>().ok() {
        Some(d) => {
            let (r, _) = check_object(&d, None, None, path, with_content);
            report.ok = r.ok;
            report.objects.push(r);
        }
        None => {
            report.manifest_problem = Some(format!(
                "{}: not a snapshot directory, manifest.json or <digest>.json object",
                path.display()
            ));
        }
    }
    report
}

/// Prints the report as text.
pub fn report_text(report: &InspectReport) -> String {
    let mut out = String::new();
    if let Some(m) = &report.manifest {
        out.push_str(&format!("manifest {m}\n"));
    }
    if let Some(p) = &report.manifest_problem {
        out.push_str(&format!("manifest: FAILED {p}\n"));
    } else if report.manifest.is_some() {
        out.push_str("manifest: digest and limits ok\n");
    }
    for o in &report.objects {
        out.push_str(&format!(
            "{} {} {} bytes {}\n",
            o.digest,
            o.kind.as_deref().unwrap_or("-"),
            o.file_size
                .or(o.size)
                .map_or_else(|| "?".to_owned(), |s| s.to_string()),
            match &o.problem {
                None => "ok".to_owned(),
                Some(p) => format!("FAILED {p}"),
            }
        ));
        if let Some(c) = &o.content {
            out.push_str(&format!("  {c}\n"));
        }
    }
    match (report.builds, &report.build_problem) {
        (Some(true), _) => out.push_str("snapshot: builds\n"),
        (Some(false), Some(p)) => out.push_str(&format!("snapshot: FAILED {p}\n")),
        _ => {}
    }
    out
}

/// Runs `fastwaf snapshot inspect`: 0 when every check passes, 1 when one fails.
pub fn run_inspect(args: &InspectArgs) -> ExitCode {
    let p = &args.path;
    let report = if p.is_dir() {
        inspect_dir(p, args.objects)
    } else if p.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_FILE) {
        inspect_dir(p.parent().unwrap_or(Path::new(".")), args.objects)
    } else {
        inspect_object(p, args.objects)
    };
    if args.json {
        match serde_json::to_string(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("snapshot inspect: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", report_text(&report));
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_dataplane::SnapshotBuilder;
    use fastwaf_ir::{
        BindingTableIr, PolicyIr, RuleSet, SettingsIr, TestModeIr, UnmappedAction,
        UnmappedBindingIr,
    };

    fn write(dir: &Path) {
        let mut b = SnapshotBuilder::new();
        let rules = b
            .add_rule_set(&RuleSet {
                name: "none".into(),
                version: "0".into(),
                rules: vec![],
            })
            .unwrap();
        let baseline = b.add_policy(&PolicyIr::with_defaults(rules)).unwrap();
        b.set_bindings(&BindingTableIr {
            routes: vec![],
            glue: vec![],
            unmapped: UnmappedBindingIr {
                action: UnmappedAction::Baseline,
                policy: Some(baseline),
            },
        })
        .unwrap();
        b.set_settings(&SettingsIr {
            unmapped_action: UnmappedAction::Baseline,
            baseline_policy: baseline,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
            runtime: None,
        })
        .unwrap();
        b.write_dir(dir, 0, 1).unwrap();
    }

    #[test]
    fn verifies_digests_sizes_and_the_manifest() {
        let dir = std::env::temp_dir().join(format!("fastwaf-inspect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        write(&dir);
        let r = inspect_dir(&dir, true);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.objects.len(), 4);
        assert!(r.objects.iter().all(|o| o.content.is_some()));
        let text = report_text(&r);
        assert!(text.contains("RULESET"), "{text}");

        let policy = r
            .objects
            .iter()
            .find(|o| o.kind.as_deref() == Some("POLICY"))
            .unwrap();
        let file = dir.join(OBJECTS_DIR).join(format!(
            "{}.json",
            policy.digest.trim_start_matches("sha256:")
        ));
        assert!(inspect_object(&file, false).ok);
        std::fs::write(&file, b"{}").unwrap();
        let r = inspect_dir(&dir, false);
        assert!(!r.ok);
        assert_eq!(r.builds, None, "no build on a failed check");
        assert!(!inspect_object(&file, false).ok);

        write(&dir);
        let m = dir.join(MANIFEST_FILE);
        let text = std::fs::read_to_string(&m)
            .unwrap()
            .replace("\"sequence\":1", "\"sequence\":2");
        std::fs::write(&m, text).unwrap();
        let r = inspect_dir(&dir, false);
        assert!(!r.ok);
        assert!(r.manifest_problem.is_some());
        assert!(!inspect_object(&dir.join("other.json"), false).ok);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
