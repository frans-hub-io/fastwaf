//! Offline subcommands on input from untrusted checkouts: output files replace symbolic links
//! instead of writing through them, `snapshot inspect` shows only verified regular files, and
//! sample generation stays bounded for schemas that ask for huge values.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tooling")
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("output-safety")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the binary in `dir`, killed after `limit`; output goes through files (no pipe to
/// fill while the test waits).
fn fastwaf(args: &[&str], dir: &Path, limit: Duration) -> Output {
    let out_path = dir.join(".stdout");
    let err_path = dir.join(".stderr");
    let mut child = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(args)
        .current_dir(dir)
        .env_remove("FASTWAF_CONFIG")
        .stdout(Stdio::from(std::fs::File::create(&out_path).unwrap()))
        .stderr(Stdio::from(std::fs::File::create(&err_path).unwrap()))
        .spawn()
        .expect("run fastwaf");
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "fastwaf {args:?} ran longer than {limit:?}: {}",
                std::fs::read_to_string(&err_path).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Output {
        status,
        stdout: std::fs::read(&out_path).unwrap_or_default(),
        stderr: std::fs::read(&err_path).unwrap_or_default(),
    }
}

fn conformance(dir: &Path, spec: &Path) -> Output {
    let policy = fixtures().join("policy.yaml");
    let spec_arg = format!("orders={}", spec.display());
    fastwaf(
        &[
            "conformance",
            "--policy",
            policy.to_str().unwrap(),
            "--spec",
            &spec_arg,
            "--out",
            "ftw",
        ],
        dir,
        Duration::from_secs(120),
    )
}

#[cfg(unix)]
#[test]
fn conformance_replaces_symbolic_links_in_its_output() {
    let dir = scratch("links");
    let spec = fixtures().join("orders.yaml");
    let out = conformance(&dir, &spec);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "unchanged").unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("ftw/tests"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.push(dir.join("ftw/ftw.yaml"));
    for f in &files {
        std::fs::remove_file(f).unwrap();
        std::os::unix::fs::symlink(&victim, f).unwrap();
    }
    let out = conformance(&dir, &spec);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "unchanged");
    for f in &files {
        let m = std::fs::symlink_metadata(f).unwrap();
        assert!(m.file_type().is_file(), "{} is still a link", f.display());
    }

    let elsewhere = dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::remove_dir_all(dir.join("ftw/tests")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join("ftw/tests")).unwrap();
    let out = conformance(&dir, &spec);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn conformance_skips_schemas_that_need_huge_samples() {
    let dir = scratch("huge");
    let spec = dir.join("huge.yaml");
    std::fs::write(
        &spec,
        r#"openapi: 3.0.3
info: {title: orders, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders:
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [note, lines]
              properties:
                note: {type: string, minLength: 100000000000}
                lines: {type: array, minItems: 4000000000, items: {type: string}}
      responses: {"200": {description: ok}}
  /tags:
    get:
      operationId: listTags
      parameters:
        - {name: q, in: query, required: true, schema: {type: string, pattern: "^(a{64}){100}$"}}
      responses: {"200": {description: ok}}
"#,
    )
    .unwrap();
    let out = conformance(&dir, &spec);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("skipped"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn inspect_shows_only_verified_regular_files() {
    let dir = scratch("inspect");
    let f = fixtures();
    let out = fastwaf(
        &[
            "compile",
            "--policy",
            f.join("policy.yaml").to_str().unwrap(),
            "--spec",
            f.join("orders.yaml").to_str().unwrap(),
            "--snapshot-out",
            "snap",
        ],
        &dir,
        Duration::from_secs(120),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let secret = dir.join("secret.json");
    std::fs::write(&secret, r#"{"auths":{"marker":"not-for-logs"}}"#).unwrap();
    let objects: Vec<PathBuf> = std::fs::read_dir(dir.join("snap/objects"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let target = &objects[0];
    std::fs::remove_file(target).unwrap();
    std::os::unix::fs::symlink(&secret, target).unwrap();
    let out = fastwaf(
        &["snapshot", "inspect", "snap", "--objects", "--json"],
        &dir,
        Duration::from_secs(600),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(!stdout.contains("not-for-logs"), "{stdout}");
    assert!(stdout.contains("not a regular file"), "{stdout}");

    std::fs::remove_file(target).unwrap();
    std::fs::write(target, r#"{"auths":{"marker":"not-for-logs"}}"#).unwrap();
    let out = fastwaf(
        &["snapshot", "inspect", "snap", "--objects", "--json"],
        &dir,
        Duration::from_secs(600),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("not-for-logs"), "{stdout}");
}
