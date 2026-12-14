//! Upstream `data/` sample corpus (SQLi and XSS attack samples, false
//! positives), read the way upstream `src/reader.c` reads it.
//!
//! Two checks per sample set:
//! * the upstream thresholds of `src/test-samples-*.sh` (at most 18 SQLi
//!   samples missed, 20 XSS samples missed, 21 false positives flagged);
//! * an exact differential against the upstream C library: for every input,
//!   the SQLi fingerprint, the XSS verdict, the fingerprints of the five SQLi
//!   contexts and a digest of the HTML5 token stream of the five HTML5 start
//!   states must equal the rows that `tools/gen_expected.py` recorded from
//!   upstream libinjection v4.0.3.
//!
//! The samples under 300 KB are vendored in `tests/data/samples`. The full
//! upstream `data/` directory (25 MB) can be checked with the ignored test
//! `external_samples` by setting `LIBINJECTION_SAMPLES_DIR` and
//! `LIBINJECTION_EXPECTED_DIR`.

use std::fs;
use std::path::{Path, PathBuf};

use fastwaf_libinjection::html5::{Html5Flags, Html5State};
use fastwaf_libinjection::sqli::{Flags, SqliState};
use fastwaf_libinjection::{detect_sqli, detect_xss};

/// `fgets(linebuf, 8192, fd)` chunks: at most 8191 bytes, ending after `\n`.
fn fgets_chunks(raw: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let limit = rest.len().min(8191);
        let end = rest[..limit]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(limit, |i| i + 1);
        out.push(&rest[..end]);
        rest = &rest[end..];
    }
    out
}

fn urlcharmap(ch: u8) -> u32 {
    match ch {
        b'0'..=b'9' => u32::from(ch - b'0'),
        b'a'..=b'f' => u32::from(ch - b'a' + 10),
        b'A'..=b'F' => u32::from(ch - b'A' + 10),
        _ => 256,
    }
}

/// `modp_url_decode` in `reader.c`.
fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() => {
                let d = (urlcharmap(s[i + 1]) << 4) | urlcharmap(s[i + 2]);
                if d < 256 {
                    out.push(d as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Inputs of a sample file as `(line number, decoded input)` (`test_positive` in `reader.c`).
fn sample_inputs(raw: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    for (idx, chunk) in fgets_chunks(raw).into_iter().enumerate() {
        let line = chunk.split(|&b| b == 0).next().unwrap_or(&[]);
        let end = line
            .iter()
            .rposition(|&c| !matches!(c, b' ' | b'\n' | b'\t' | b'\r'))
            .map_or(0, |i| i + 1);
        let line = &line[..end];
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        out.push((idx + 1, url_decode(line)));
    }
    out
}

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211);
    }
    h
}

/// The row `tools/gen_expected.py` prints for one input.
fn row(line: usize, input: &[u8]) -> String {
    let mut cols = vec![line.to_string()];
    cols.push(detect_sqli(input).map_or("-".to_string(), |m| m.as_str().to_string()));
    cols.push(u8::from(detect_xss(input)).to_string());
    for flags in [
        Flags::QUOTE_NONE | Flags::SQL_ANSI,
        Flags::QUOTE_NONE | Flags::SQL_MYSQL,
        Flags::QUOTE_SINGLE | Flags::SQL_ANSI,
        Flags::QUOTE_SINGLE | Flags::SQL_MYSQL,
        Flags::QUOTE_DOUBLE | Flags::SQL_MYSQL,
    ] {
        let mut st = SqliState::new(input, flags);
        let fp = st.fingerprint(flags);
        cols.push(if fp.is_empty() {
            "-".to_string()
        } else {
            String::from_utf8_lossy(fp).into_owned()
        });
    }
    for flags in [
        Html5Flags::DataState,
        Html5Flags::ValueNoQuote,
        Html5Flags::ValueSingleQuote,
        Html5Flags::ValueDoubleQuote,
        Html5Flags::ValueBackQuote,
    ] {
        let mut h5 = Html5State::new(input, flags);
        let mut h = 1_469_598_103_934_665_603u64;
        let mut n = 0;
        let last = loop {
            match h5.next_token() {
                Ok(true) => {
                    let token = h5.token();
                    h = fnv(h, &[h5.token_type() as u8]);
                    h = fnv(h, &(token.len() as u64).to_le_bytes());
                    h = fnv(h, token);
                    n += 1;
                }
                Ok(false) => break 0,
                Err(_) => break -1,
            }
        };
        cols.push(format!("{last}:{n}:{h:016x}"));
    }
    cols.join("\t")
}

#[derive(Default)]
struct Totals {
    files: usize,
    inputs: usize,
    mismatches: Vec<String>,
    sqli_missed: usize,
    sqli_total: usize,
    xss_missed: usize,
    xss_total: usize,
    false_positives: usize,
    fp_total: usize,
}

fn check_dir(samples: &Path, expected: &Path) -> Totals {
    let mut names: Vec<String> = fs::read_dir(samples)
        .expect("samples dir")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".txt"))
        .collect();
    names.sort();
    let mut t = Totals::default();
    for name in names {
        let raw = fs::read(samples.join(&name)).expect("read sample");
        let tsv_path = expected.join(format!("{}.tsv", name.trim_end_matches(".txt")));
        let tsv = fs::read_to_string(&tsv_path)
            .unwrap_or_else(|e| panic!("missing reference {}: {e}", tsv_path.display()));
        let want: Vec<&str> = tsv.lines().collect();
        let inputs = sample_inputs(&raw);
        t.files += 1;
        if want.len() != inputs.len() {
            t.mismatches.push(format!(
                "{name}: {} inputs, {} reference rows",
                inputs.len(),
                want.len()
            ));
            continue;
        }
        for ((line, input), want) in inputs.iter().zip(want) {
            t.inputs += 1;
            let got = row(*line, input);
            if got != want {
                t.mismatches.push(format!(
                    "{name}:{line}: input {:?}\n  expected {want}\n  got      {got}",
                    String::from_utf8_lossy(input)
                ));
            }
            if name.starts_with("sqli-") {
                t.sqli_total += 1;
                t.sqli_missed += usize::from(detect_sqli(input).is_none());
            } else if name.starts_with("xss") {
                t.xss_total += 1;
                t.xss_missed += usize::from(!detect_xss(input));
            } else if name.starts_with("false_") {
                t.fp_total += 1;
                t.false_positives += usize::from(detect_sqli(input).is_some());
            }
        }
    }
    println!(
        "samples: {} files, {} inputs, {} differential mismatches",
        t.files,
        t.inputs,
        t.mismatches.len()
    );
    println!(
        "sqli samples missed {}/{} (upstream limit 18), xss samples missed {}/{} (limit 20), \
         false positives {}/{} (limit 21)",
        t.sqli_missed, t.sqli_total, t.xss_missed, t.xss_total, t.false_positives, t.fp_total
    );
    for m in t.mismatches.iter().take(10) {
        println!("MISMATCH {m}");
    }
    t
}

fn assert_totals(t: &Totals) {
    assert!(t.inputs > 0, "no sample inputs found");
    assert!(
        t.mismatches.is_empty(),
        "{} of {} inputs differ from upstream; first: {}",
        t.mismatches.len(),
        t.inputs,
        t.mismatches[0]
    );
    assert!(
        t.sqli_missed <= 18,
        "sqli samples missed: {}",
        t.sqli_missed
    );
    assert!(t.xss_missed <= 20, "xss samples missed: {}", t.xss_missed);
    assert!(
        t.false_positives <= 21,
        "false positives: {}",
        t.false_positives
    );
}

fn data_dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(sub)
}

#[test]
fn vendored_samples_match_upstream() {
    let t = check_dir(&data_dir("samples"), &data_dir("samples-expected"));
    assert_eq!(t.files, 46, "unexpected number of vendored sample files");
    assert_totals(&t);
}

#[test]
#[ignore = "needs LIBINJECTION_SAMPLES_DIR and LIBINJECTION_EXPECTED_DIR"]
fn external_samples() {
    let samples = std::env::var_os("LIBINJECTION_SAMPLES_DIR").expect("LIBINJECTION_SAMPLES_DIR");
    let expected =
        std::env::var_os("LIBINJECTION_EXPECTED_DIR").expect("LIBINJECTION_EXPECTED_DIR");
    let t = check_dir(Path::new(&samples), Path::new(&expected));
    assert_totals(&t);
}

#[test]
fn reason_and_span_variants_agree_with_the_detectors() {
    let mut n = 0usize;
    for sub in ["samples"] {
        let dir = data_dir(sub);
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let raw = std::fs::read(entry.path()).unwrap_or_default();
            for (_, input) in sample_inputs(&raw) {
                n += 1;
                let x = fastwaf_libinjection::detect_xss_reason(&input);
                assert_eq!(x.is_some(), detect_xss(&input));
                if let Some(r) = x {
                    assert!(r.offset + r.length <= input.len());
                    assert!(!r.entry.is_empty() && r.entry.len() <= 32);
                }
                let s = fastwaf_libinjection::detect_sqli_span(&input);
                assert_eq!(s.map(|s| s.matched), detect_sqli(&input));
                if let Some(s) = s {
                    assert!(s.offset + s.length <= input.len());
                }
            }
        }
    }
    assert!(n > 1000, "{n}");
}
