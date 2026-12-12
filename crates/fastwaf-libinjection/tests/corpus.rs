//! Upstream golden-file corpus (`tests/test-*.txt` of libinjection), run the
//! way upstream `src/testdriver.c` runs it: tokens and folding with
//! `FLAG_QUOTE_NONE | FLAG_SQL_ANSI`, SQLi detection, HTML5 tokens. Upstream
//! v4.0.3 ships no `test-xss-*.txt` golden files; XSS is covered by the
//! `data/` samples in `tests/samples.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use fastwaf_libinjection::html5::{Html5Flags, Html5State};
use fastwaf_libinjection::sqli::{Flags, SqliState, TYPE_STRING, TYPE_VARIABLE, Token};
use fastwaf_libinjection::{detect_sqli, detect_xss};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/tests")
}

/// `modp_rtrim` in `testdriver.c`.
fn rtrim(s: &[u8]) -> &[u8] {
    let end = s
        .iter()
        .rposition(|&c| !matches!(c, b' ' | b'\n' | b'\t' | b'\r'))
        .map_or(0, |i| i + 1);
    &s[..end]
}

/// `read_file` in `testdriver.c`: `--TEST--` / `--INPUT--` / `--EXPECTED--` sections.
fn parse_case(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut section = 0;
    let mut parts: [Vec<u8>; 3] = Default::default();
    for line in raw.split_inclusive(|&b| b == b'\n') {
        if section == 0 && line == b"--TEST--\n" {
            section = 1;
        } else if section == 1 && line == b"--INPUT--\n" {
            section = 2;
        } else if section == 2 && line == b"--EXPECTED--\n" {
            section = 3;
        } else if section > 0 {
            let line = line.split(|&b| b == 0).next().unwrap_or(&[]);
            parts[section - 1].extend_from_slice(line);
        } else {
            return None;
        }
    }
    if section != 3 {
        return None;
    }
    let [name, input, expected] = parts;
    Some((name, rtrim(&input).to_vec(), rtrim(&expected).to_vec()))
}

fn push_cstr(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(bytes.iter().take_while(|&&b| b != 0));
}

/// `print_token` in `testdriver.c`.
fn print_token(out: &mut Vec<u8>, t: &Token) {
    out.push(t.token_type);
    out.push(b' ');
    if t.token_type == TYPE_VARIABLE {
        for _ in 0..t.count.clamp(0, 2) {
            out.push(b'@');
        }
    }
    if t.token_type == TYPE_STRING || t.token_type == TYPE_VARIABLE {
        if t.str_open != 0 {
            out.push(t.str_open);
        }
        push_cstr(out, t.val_cstr());
        if t.str_close != 0 {
            out.push(t.str_close);
        }
    } else {
        push_cstr(out, t.val_cstr());
    }
    out.push(b'\n');
}

fn run_case(family: &str, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match family {
        "tokens" => {
            let mut st = SqliState::new(input, Flags::QUOTE_NONE | Flags::SQL_ANSI);
            while st.tokenize() {
                print_token(&mut out, st.current());
            }
        }
        "folding" => {
            let mut st = SqliState::new(input, Flags::QUOTE_NONE | Flags::SQL_ANSI);
            let n = st.fold();
            for i in 0..n {
                if let Some(t) = st.token(i) {
                    print_token(&mut out, t);
                }
            }
        }
        "sqli" => {
            if let Some(m) = detect_sqli(input) {
                out.extend_from_slice(m.as_bytes());
            }
        }
        "html5" => {
            let mut h5 = Html5State::new(input, Html5Flags::DataState);
            while h5.next_token() == Ok(true) {
                out.extend_from_slice(h5.token_type().upstream_name().as_bytes());
                out.extend_from_slice(format!(",{},", h5.token().len()).as_bytes());
                push_cstr(&mut out, h5.token());
                out.push(b'\n');
            }
        }
        "xss" => out.push(if detect_xss(input) { b'1' } else { b'0' }),
        other => panic!("unknown family {other}"),
    }
    rtrim(&out).to_vec()
}

/// Runs every `test-<family>-*.txt` file and checks the number of files.
fn run_family(family: &str, expected_count: usize) {
    let prefix = format!("test-{family}-");
    let mut files: Vec<PathBuf> = fs::read_dir(corpus_dir())
        .expect("corpus dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".txt"))
        })
        .collect();
    files.sort();

    let mut failures = Vec::new();
    for path in &files {
        let raw = fs::read(path).expect("read case");
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let Some((title, input, expected)) = parse_case(&raw) else {
            failures.push(format!("{name}: malformed test file"));
            continue;
        };
        let got = run_case(family, &input);
        if got != expected {
            failures.push(format!(
                "{name} ({}):\n  input:    {:?}\n  expected: {:?}\n  got:      {:?}",
                String::from_utf8_lossy(rtrim(&title)),
                String::from_utf8_lossy(&input),
                String::from_utf8_lossy(&expected),
                String::from_utf8_lossy(&got)
            ));
        }
    }
    let passed = files.len() - failures.len();
    println!("family {family}: {passed}/{} passed", files.len());
    for f in failures.iter().take(10) {
        println!("FAIL {f}");
    }
    assert!(
        failures.is_empty(),
        "family {family}: {} of {} cases failed; first: {}",
        failures.len(),
        files.len(),
        failures.first().map(String::as_str).unwrap_or("")
    );
    assert_eq!(
        files.len(),
        expected_count,
        "family {family}: unexpected number of corpus files"
    );
}

#[test]
fn upstream_sqli_tokens() {
    run_family("tokens", 249);
}

#[test]
fn upstream_sqli_folding() {
    run_family("folding", 119);
}

#[test]
fn upstream_sqli_fingerprints() {
    run_family("sqli", 53);
}

#[test]
fn upstream_html5_tokens() {
    run_family("html5", 167);
}
