//! The pre-checks of `fastwaf_libinjection::precheck` change no result: `detect_sqli` and
//! `detect_xss` (which run them) give exactly what the unfiltered detectors give, on generated
//! inputs and on the whole vendored upstream corpus (`tests/data/samples` decoded the way
//! upstream reads them, and the inputs of the golden files in `tests/data/tests`), each input
//! also split into its whitespace-separated words, which exercises the single-word filter.
//!
//! Set `LIBINJECTION_SAMPLES_DIR` to the full upstream `data/` directory to include the
//! samples over 300 KB that are not vendored.

use std::fs;
use std::path::{Path, PathBuf};

use fastwaf_libinjection::html5::Html5Flags;
use fastwaf_libinjection::precheck::{sqli_may_match, xss_may_match};
use fastwaf_libinjection::sqli::{Flags, SqliState};
use fastwaf_libinjection::xss::is_xss;
use fastwaf_libinjection::{detect_sqli, detect_xss};
use proptest::prelude::*;

fn sqli_unfiltered(input: &[u8]) -> Option<Vec<u8>> {
    let mut st = SqliState::new(input, Flags::NONE);
    st.is_sqli().then(|| st.fingerprint_bytes().to_vec())
}

fn xss_unfiltered(input: &[u8]) -> bool {
    [
        Html5Flags::DataState,
        Html5Flags::ValueNoQuote,
        Html5Flags::ValueSingleQuote,
        Html5Flags::ValueDoubleQuote,
        Html5Flags::ValueBackQuote,
    ]
    .into_iter()
    .any(|f| is_xss(input, f) != Ok(false))
}

/// Compares one input; returns a description of the difference, if any.
fn diff(input: &[u8]) -> Option<String> {
    let sqli = detect_sqli(input).map(|m| m.as_bytes().to_vec());
    let sqli_ref = sqli_unfiltered(input);
    let xss = detect_xss(input);
    let xss_ref = xss_unfiltered(input);
    (sqli != sqli_ref || xss != xss_ref).then(|| {
        format!(
            "{:?}: sqli {sqli:?} vs {sqli_ref:?}, xss {xss} vs {xss_ref}",
            String::from_utf8_lossy(input)
        )
    })
}

#[derive(Default)]
struct Tally {
    inputs: usize,
    sqli_skipped: usize,
    xss_skipped: usize,
    sqli_hits: usize,
    xss_hits: usize,
    diffs: Vec<String>,
}

impl Tally {
    fn check(&mut self, input: &[u8]) {
        self.inputs += 1;
        self.sqli_skipped += usize::from(!sqli_may_match(input));
        self.xss_skipped += usize::from(!xss_may_match(input));
        self.sqli_hits += usize::from(sqli_unfiltered(input).is_some());
        self.xss_hits += usize::from(xss_unfiltered(input));
        if let Some(d) = diff(input) {
            self.diffs.push(d);
        }
    }

    fn check_with_words(&mut self, input: &[u8]) {
        self.check(input);
        for word in input
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty() && w.len() != input.len())
        {
            self.check(word);
        }
    }

    fn assert_clean(&self, what: &str) {
        println!(
            "{what}: {} inputs ({} flagged as SQLi, {} as XSS), pre-checks skipped SQLi on {} \
             and XSS on {}, {} differences",
            self.inputs,
            self.sqli_hits,
            self.xss_hits,
            self.sqli_skipped,
            self.xss_skipped,
            self.diffs.len()
        );
        assert!(self.inputs > 0, "{what}: no inputs");
        assert!(
            self.diffs.is_empty(),
            "{what}: {} differences, first: {}",
            self.diffs.len(),
            self.diffs[0]
        );
    }
}

fn hex(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

/// Lines of an upstream sample file, URL-decoded as `src/reader.c` does (comments and blank
/// lines skipped, at most 8191 bytes per line).
fn sample_inputs(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let line = &line[..line.len().min(8191)];
        let line = line.split(|&b| b == 0).next().unwrap_or(&[]);
        let end = line
            .iter()
            .rposition(|&c| !matches!(c, b' ' | b'\t' | b'\r'))
            .map_or(0, |i| i + 1);
        let line = &line[..end];
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut decoded = Vec::with_capacity(line.len());
        let mut i = 0;
        while i < line.len() {
            match line[i] {
                b'+' => decoded.push(b' '),
                b'%' if i + 2 < line.len() => {
                    if let (Some(h), Some(l)) = (hex(line[i + 1]), hex(line[i + 2])) {
                        decoded.push((h << 4) | l);
                        i += 2;
                    } else {
                        decoded.push(b'%');
                    }
                }
                c => decoded.push(c),
            }
            i += 1;
        }
        out.push(decoded);
    }
    out
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    v.sort();
    v
}

fn data_dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(sub)
}

fn check_samples_dir(dir: &Path, t: &mut Tally) {
    for path in files(dir) {
        let raw = fs::read(&path).expect("read sample");
        for input in sample_inputs(&raw) {
            t.check_with_words(&input);
        }
        for line in raw.split(|&b| b == b'\n') {
            t.check(line);
        }
    }
}

#[test]
fn vendored_samples_give_identical_results() {
    let mut t = Tally::default();
    check_samples_dir(&data_dir("samples"), &mut t);
    t.assert_clean("tests/data/samples");
    assert!(t.sqli_hits > 1000 && t.xss_hits > 100);
}

#[test]
fn golden_file_inputs_give_identical_results() {
    let mut t = Tally::default();
    for path in files(&data_dir("tests")) {
        let raw = fs::read(&path).expect("read test");
        let Some(start) = raw.windows(10).position(|w| w == b"--INPUT--\n") else {
            continue;
        };
        let rest = &raw[start + 10..];
        let end = rest
            .windows(13)
            .position(|w| w == b"--EXPECTED--\n")
            .unwrap_or(rest.len());
        let input = &rest[..end];
        t.check_with_words(input);
        t.check_with_words(input.strip_suffix(b"\n").unwrap_or(input));
    }
    t.assert_clean("tests/data/tests");
}

#[test]
#[ignore = "needs LIBINJECTION_SAMPLES_DIR"]
fn external_samples_give_identical_results() {
    let dir = std::env::var_os("LIBINJECTION_SAMPLES_DIR").expect("LIBINJECTION_SAMPLES_DIR");
    let mut t = Tally::default();
    check_samples_dir(Path::new(&dir), &mut t);
    t.assert_clean("LIBINJECTION_SAMPLES_DIR");
}

/// Bytes around the filters' boundaries: single-word bytes, digits, the bytes that end a word
/// or start another token, quotes, comment starters, `<`, `=`, NUL and `0xA0`.
fn edge_byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        8 => prop::sample::select(
            b"abeEnNqQuUxXbBzZ_09187".to_vec()
        ),
        2 => 0x80u8..=0xff,
        3 => prop::sample::select(
            b" \t\r\n\x0b\x0c\x00\xa0'\"`-#/*<>=.@$&|!(){}[];:,?%+~^\\".to_vec()
        ),
        1 => any::<u8>(),
    ]
}

fn single_word() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(b'0'..=b'9', 1..40),
        (
            prop::sample::select(b"abeEnNqQuUxXbBzZ_\x80\xc3\xff".to_vec()),
            prop::collection::vec(
                prop::sample::select(b"abeEnNqQuUxXbBzZ_0123456789\x80\xc3\xa9\xff".to_vec()),
                0..40
            )
        )
            .prop_map(|(first, rest)| {
                let mut v = vec![first];
                v.extend(rest);
                v
            }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_bytes_give_identical_results(input in prop::collection::vec(any::<u8>(), 0..48)) {
        prop_assert_eq!(diff(&input), None);
    }

    #[test]
    fn boundary_bytes_give_identical_results(input in prop::collection::vec(edge_byte(), 0..48)) {
        prop_assert_eq!(diff(&input), None);
    }

    #[test]
    fn single_words_are_never_flagged(word in single_word()) {
        prop_assert!(!sqli_may_match(&word));
        prop_assert_eq!(sqli_unfiltered(&word), None);
        prop_assert_eq!(diff(&word), None);
    }

    #[test]
    fn keywords_with_neighbours_give_identical_results(
        a in prop::sample::select(vec![
            &b"select"[..], b"UNION", b"or", b"AND", b"sleep", b"1", b"0x", b"char", b"version",
            b"onload", b"style", b"href", b"src", b"javascript:", b"<script", b"<!--", b"x",
        ]),
        sep in prop::collection::vec(edge_byte(), 0..3),
        b in single_word(),
    ) {
        let mut input = a.to_vec();
        input.extend(&sep);
        input.extend(&b);
        prop_assert_eq!(diff(&input), None);
    }

    #[test]
    fn text_without_lt_or_eq_is_never_xss(
        input in prop::collection::vec(any::<u8>().prop_filter("no < or =", |b| *b != b'<' && *b != b'='), 0..64)
    ) {
        prop_assert!(!xss_unfiltered(&input));
    }
}
