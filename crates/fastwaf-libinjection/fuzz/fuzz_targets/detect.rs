//! cargo-fuzz target: `cargo fuzz run detect` from `crates/fastwaf-libinjection`.
//!
//! Feeds arbitrary bytes to every public entry point and checks the same
//! invariants as `tests/properties.rs`; any panic is a bug (FW-R92).

#![no_main]

use fastwaf_libinjection::html5::{Html5Flags, Html5State};
use fastwaf_libinjection::sqli::{self, Flags, MAX_TOKENS, SqliState, TOKEN_SIZE};
use fastwaf_libinjection::{detect_sqli, detect_xss, xss};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(m) = detect_sqli(data) {
        assert!((1..=MAX_TOKENS).contains(&m.as_bytes().len()));
        assert!(sqli::is_known_fingerprint(m.as_bytes()));
    }
    let verdict = detect_xss(data);
    assert_eq!(verdict, detect_xss(data));

    for flags in [
        Flags::NONE,
        Flags::QUOTE_NONE | Flags::SQL_MYSQL,
        Flags::QUOTE_SINGLE | Flags::SQL_ANSI,
        Flags::QUOTE_DOUBLE | Flags::SQL_MYSQL,
    ] {
        let mut st = SqliState::new(data, flags);
        let mut count = 0usize;
        while st.tokenize() {
            assert!(st.current().pos <= data.len());
            assert!(st.current().len < TOKEN_SIZE);
            count += 1;
            assert!(count <= data.len());
        }
        let mut st = SqliState::new(data, flags);
        assert!(st.fold() <= MAX_TOKENS);
        assert!(st.fingerprint(flags).len() <= MAX_TOKENS + 1);
    }

    for flags in [
        Html5Flags::DataState,
        Html5Flags::ValueNoQuote,
        Html5Flags::ValueSingleQuote,
        Html5Flags::ValueDoubleQuote,
        Html5Flags::ValueBackQuote,
    ] {
        let mut h5 = Html5State::new(data, flags);
        while let Ok(true) = h5.next_token() {
            assert!(h5.token_start() + h5.token().len() <= data.len());
        }
        let _ = xss::is_xss(data, flags);
    }
});
