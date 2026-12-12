//! Property tests: no panic on arbitrary bytes, deterministic results,
//! tokens always inside the input.

use fastwaf_libinjection::html5::{Html5Flags, Html5State};
use fastwaf_libinjection::sqli::{Flags, MAX_TOKENS, SqliState, TOKEN_SIZE, TYPE_EVIL};
use fastwaf_libinjection::xss::is_xss;
use fastwaf_libinjection::{detect_sqli, detect_xss, sqli};
use proptest::prelude::*;

const SQLI_FLAGS: [Flags; 6] = [
    Flags::NONE,
    Flags::QUOTE_NONE.union(Flags::SQL_ANSI),
    Flags::QUOTE_NONE.union(Flags::SQL_MYSQL),
    Flags::QUOTE_SINGLE.union(Flags::SQL_ANSI),
    Flags::QUOTE_SINGLE.union(Flags::SQL_MYSQL),
    Flags::QUOTE_DOUBLE.union(Flags::SQL_MYSQL),
];

const H5_FLAGS: [Html5Flags; 5] = [
    Html5Flags::DataState,
    Html5Flags::ValueNoQuote,
    Html5Flags::ValueSingleQuote,
    Html5Flags::ValueDoubleQuote,
    Html5Flags::ValueBackQuote,
];

/// Runs every entry point once and checks structural invariants.
fn exercise(input: &[u8]) -> (Option<Vec<u8>>, bool) {
    let sqli_result = detect_sqli(input).map(|m| {
        assert!((1..=MAX_TOKENS).contains(&m.as_bytes().len()));
        assert!(sqli::is_known_fingerprint(m.as_bytes()));
        m.as_bytes().to_vec()
    });

    for flags in SQLI_FLAGS {
        let mut st = SqliState::new(input, flags);
        let mut count = 0usize;
        while st.tokenize() {
            let t = st.current();
            assert!(t.token_type != 0);
            assert!(t.pos <= input.len());
            assert!(t.len < TOKEN_SIZE);
            count += 1;
            assert!(count <= input.len(), "tokenizer did not advance");
        }
        let mut st = SqliState::new(input, flags);
        let n = st.fold();
        assert!(n <= MAX_TOKENS + 1);
        if n == MAX_TOKENS + 1 {
            assert_eq!(st.token(MAX_TOKENS).map(|t| t.token_type), Some(TYPE_EVIL));
        }
        for i in 0..n {
            assert!(st.token(i).is_some());
        }
        let fp = st.fingerprint(flags).to_vec();
        assert!(fp.len() <= MAX_TOKENS + 1);
        let _ = st.check_fingerprint();
    }

    for flags in H5_FLAGS {
        let mut h5 = Html5State::new(input, flags);
        let mut count = 0usize;
        while h5.next_token().expect("no tokenizer error") {
            assert!(h5.token_start() + h5.token().len() <= input.len());
            count += 1;
            assert!(
                count <= 4 * input.len() + 4,
                "html5 tokenizer did not advance"
            );
        }
        let _ = is_xss(input, flags);
    }

    (sqli_result, detect_xss(input))
}

fn sqlish() -> impl Strategy<Value = Vec<u8>> {
    let atoms: Vec<&'static [u8]> = vec![
        b"'",
        b"\"",
        b"`",
        b"\\",
        b"--",
        b"-- ",
        b"#",
        b"/*",
        b"*/",
        b"/*!",
        b"(",
        b")",
        b"{",
        b"}",
        b"[",
        b"]",
        b";",
        b",",
        b".",
        b"@",
        b"@@",
        b"$",
        b"$$",
        b"$a$",
        b"0x",
        b"0b",
        b"1",
        b"1.e",
        b"1e5",
        b"\\N",
        b"N'",
        b"q'[",
        b"nq'",
        b"x'",
        b"b'",
        b"E'",
        b"U&'",
        b"union",
        b"UNION ALL",
        b"select",
        b"or",
        b"and",
        b"=",
        b"<=>",
        b"::",
        b"in",
        b"not in",
        b"like",
        b"IF",
        b"user",
        b"sleep(5)",
        b"collate",
        b"utf8_bin",
        b"sp_password",
        b" ",
        b"\t",
        b"\n",
        b"\x00",
        b"\xa0",
        b"\xff",
        b"<script>",
        b"<svg",
        b"<a href=",
        b"javascript:",
        b"&Tab;",
        b"&#x6A;",
        b"onerror=",
        b"style=",
        b"<!--",
        b"-->",
        b"<!DOCTYPE",
        b"<![CDATA[",
        b"]]>",
        b"<?",
        b"<%",
        b"%>",
        b"</",
        b"/>",
        b"[if",
        b"example.com",
    ];
    prop::collection::vec(
        prop_oneof![
            3 => prop::sample::select(atoms).prop_map(<[u8]>::to_vec),
            1 => prop::collection::vec(any::<u8>(), 1..4),
        ],
        0..64,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn arbitrary_bytes_never_panic_and_are_deterministic(input in prop::collection::vec(any::<u8>(), 0..1024)) {
        let first = exercise(&input);
        let second = exercise(&input);
        prop_assert_eq!(first, second);
    }

    #[test]
    fn sql_and_html_fragments_never_panic_and_are_deterministic(input in sqlish()) {
        let first = exercise(&input);
        let second = exercise(&input);
        prop_assert_eq!(first, second);
    }
}

#[test]
fn readme_examples() {
    assert_eq!(
        detect_sqli(b"1 UNION SELECT password FROM users").map(|m| m.as_str().to_string()),
        Some("1UEnk".to_string())
    );
    assert!(detect_sqli(b"").is_none());
    assert!(!detect_xss(b""));
    assert!(detect_xss(b"<a href=\"javascript:alert(1)\">x</a>"));
    assert!(detect_xss(b"\" onmouseover=\"alert(1)"));
    assert!(!detect_xss(b"<a href=\"https://example.com/\">example</a>"));
}

/// Folds `input` with `flags` and returns the folded token types and the fingerprint.
fn fold_types_and_fingerprint(input: &[u8], flags: Flags) -> (Vec<u8>, Vec<u8>) {
    let mut st = SqliState::new(input, flags);
    let n = st.fold();
    let types = (0..n)
        .map(|i| st.token(i).expect("folded token").token_type)
        .collect();
    let fp = st.fingerprint(flags).to_vec();
    (types, fp)
}

#[test]
fn fold_returns_six_tokens_for_brace_before_empty_backtick() {
    for input in [&b"{(<script>#{`"[..], b"1;1;{`", b"1;1;{``"] {
        let expected: &[u8] = if input[0] == b'{' {
            b"{(oo{X"
        } else {
            b"1;1;{X"
        };
        for flags in [Flags::NONE, Flags::QUOTE_NONE.union(Flags::SQL_ANSI)] {
            let (types, fp) = fold_types_and_fingerprint(input, flags);
            assert_eq!(types, expected, "{input:?} {flags:?}");
            assert_eq!(fp, b"X", "{input:?} {flags:?}");
        }
        assert_eq!(
            detect_sqli(input).map(|m| m.as_bytes().to_vec()),
            Some(b"X".to_vec())
        );
    }

    let input = b"{(<script>#{`";
    let mysql = Flags::QUOTE_NONE.union(Flags::SQL_MYSQL);
    assert_eq!(
        fold_types_and_fingerprint(input, mysql),
        (b"{(oc".to_vec(), b"{(oc".to_vec())
    );
    for flags in [
        Flags::QUOTE_SINGLE.union(Flags::SQL_ANSI),
        Flags::QUOTE_SINGLE.union(Flags::SQL_MYSQL),
        Flags::QUOTE_DOUBLE.union(Flags::SQL_MYSQL),
    ] {
        assert_eq!(
            fold_types_and_fingerprint(input, flags),
            (b"s".to_vec(), b"s".to_vec())
        );
    }
}
