//! Cheap pre-checks that prove an input cannot be flagged, run by [`crate::detect_sqli`] and
//! [`crate::detect_xss`] before the tokenizers.
//!
//! Each check is a single pass over the input with a byte table and answers "may match": when
//! it returns `false` the detector would return no detection, so skipping it changes no
//! result. The conditions are derived from the tokenizer, folder and fingerprint tables of this
//! crate (not from attack samples); the arguments are below and every premise they rely on is
//! checked by the crate's unit tests (exhaustively where the domain is finite) and by the
//! property and corpus tests in `tests/precheck.rs`, which compare pre-checked and unfiltered
//! results.
//!
//! # SQLi
//!
//! [`sqli_may_match`] is `false` for inputs shorter than [`SQLI_MIN_LEN`] bytes (every input of
//! one byte was checked; `{`` ` `` of two bytes is the shortest detection) and for a *single
//! SQL word*: either only ASCII digits, or a first byte from [`sqli_word_byte`] that is not a
//! digit followed by bytes from [`sqli_word_byte`] or ASCII digits. [`sqli_word_byte`] holds
//! the bytes whose parser in the upstream `char_parse_map` is the word parser or one of the
//! prefixed-string parsers (`b`, `e`, `n`, `q`, `u`, `x`, which fall back to the word parser
//! unless followed by `'` or `&`) and which are not word delimiters: ASCII letters, `_` and
//! the bytes `0x80`-`0xFF` except `0xA0`. For such an input:
//!
//! 1. There is no `'` or `"`, so `libinjection_is_sqli` runs only the `QUOTE_NONE | SQL_ANSI`
//!    pass, and no `-` or `#`, so the comment statistics stay 0 and no MySQL re-parse happens.
//! 2. The tokenizer produces exactly one token. Digits only: `parse_number` consumes all of
//!    them (no `0x`/`0b` prefix, `.`, exponent or suffix byte can follow) and yields a number.
//!    Otherwise the first byte selects `parse_word` (directly or through a prefixed-string
//!    parser whose `'`/`&` is absent), the word runs to the end of the input because no byte
//!    is a word delimiter, and there is no `.` or `` ` `` to split it; its type is the keyword
//!    type of the whole word or bareword.
//! 3. Folding one token gives no token (a type the folder skips at the start) or that token,
//!    so the fingerprint is empty or one token type.
//! 4. The only one-character fingerprint in the fingerprint table is `X` (`TYPE_EVIL`), which
//!    no number, bareword or keyword reaches: the blacklist rejects the input, whatever the
//!    false-positive filter would say.
//!
//! # XSS
//!
//! [`xss_may_match`] is `false` for inputs shorter than [`XSS_MIN_LEN`] bytes (every input of
//! up to two bytes was checked; `<!`` ` `` is among the shortest detections) and for inputs
//! without `<` and without `=`. The XSS check flags a `DOCTYPE`, a black tag name or a comment
//! token, which the HTML5 tokenizer produces only after entering the tag-open state, reachable
//! only through `<` in the data state; or an attribute value that follows a dangerous attribute
//! name, and an attribute value follows an attribute name only through the before-value state,
//! reachable only through `=`. The attribute value a quoted start context begins with follows
//! no attribute name. The tokenizer's error result, which the detector also counts, needs the
//! data state with the cursor past the end, and without `<` the data state is only entered
//! after consuming a byte inside the input.

use crate::sqli::{CharClass, WORD_DELIMS};
use crate::sqli_data::CHAR_PARSE_MAP;

/// Inputs shorter than this many bytes are never flagged as SQL injection.
pub const SQLI_MIN_LEN: usize = 2;

/// Inputs shorter than this many bytes are never flagged as XSS.
pub const XSS_MIN_LEN: usize = 3;

const fn word_table() -> [bool; 256] {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
        let word_parser = matches!(
            CHAR_PARSE_MAP[b],
            CharClass::Word
                | CharClass::BString
                | CharClass::EString
                | CharClass::NqString
                | CharClass::QString
                | CharClass::UString
                | CharClass::XString
        );
        table[b] = word_parser && !WORD_DELIMS.0[b];
        b += 1;
    }
    table
}

static WORD_BYTE: [bool; 256] = word_table();

/// True if `b` starts and continues a single SQL word for [`sqli_may_match`]: its upstream
/// parser is the word parser or a prefixed-string parser and it is not a word delimiter.
pub fn sqli_word_byte(b: u8) -> bool {
    WORD_BYTE[usize::from(b)]
}

/// True unless `input` provably cannot be flagged by [`crate::detect_sqli`]; see the module
/// documentation for the argument.
pub fn sqli_may_match(input: &[u8]) -> bool {
    if input.len() < SQLI_MIN_LEN {
        return false;
    }
    let single_word = if input[0].is_ascii_digit() {
        input.iter().all(u8::is_ascii_digit)
    } else {
        sqli_word_byte(input[0])
            && input
                .iter()
                .all(|&b| sqli_word_byte(b) || b.is_ascii_digit())
    };
    !single_word
}

/// True unless `input` provably cannot be flagged by [`crate::detect_xss`]; see the module
/// documentation for the argument.
pub fn xss_may_match(input: &[u8]) -> bool {
    if input.len() < XSS_MIN_LEN {
        return false;
    }
    input.chunks(32).any(|c| {
        c.iter()
            .fold(false, |found, &b| found | (b == b'<') | (b == b'='))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html5::Html5Flags;
    use crate::sqli::{Flags, SqliState, TYPE_BAREWORD, TYPE_EVIL, TYPE_FINGERPRINT, TYPE_NUMBER};
    use crate::sqli_data::SQL_KEYWORDS;
    use crate::xss::is_xss;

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

    #[test]
    fn word_bytes_are_letters_underscore_and_high_bytes_but_nbsp() {
        for b in 0..=255u8 {
            let want = b.is_ascii_alphabetic() || b == b'_' || (b >= 0x80 && b != 0xA0);
            assert_eq!(sqli_word_byte(b), want, "byte {b:#04x}");
        }
    }

    #[test]
    fn no_input_shorter_than_the_minimum_is_flagged() {
        assert!(sqli_unfiltered(b"").is_none());
        assert!(!xss_unfiltered(b""));
        for a in 0..=255u8 {
            assert!(sqli_unfiltered(&[a]).is_none(), "sqli {a:#04x}");
            assert!(!xss_unfiltered(&[a]), "xss {a:#04x}");
            for b in 0..=255u8 {
                assert!(!xss_unfiltered(&[a, b]), "xss {a:#04x} {b:#04x}");
            }
        }
        assert!(sqli_unfiltered(b"{`").is_some(), "SQLI_MIN_LEN is tight");
        assert!(xss_unfiltered(b"<!`"), "XSS_MIN_LEN is tight");
    }

    #[test]
    fn only_x_is_a_known_one_token_fingerprint() {
        for t in 0..=255u8 {
            let known = crate::sqli::is_known_fingerprint(&[t]);
            assert_eq!(known, t.eq_ignore_ascii_case(&TYPE_EVIL), "type {t:#04x}");
        }
    }

    #[test]
    fn no_word_reaches_the_evil_type() {
        for &(word, ty) in SQL_KEYWORDS {
            if ty != TYPE_FINGERPRINT {
                assert!(!ty.eq_ignore_ascii_case(&TYPE_EVIL), "{word:?}");
            }
        }
        assert!(!TYPE_NUMBER.eq_ignore_ascii_case(&TYPE_EVIL));
        assert!(!TYPE_BAREWORD.eq_ignore_ascii_case(&TYPE_EVIL));
    }

    /// Every keyword spelled with single-word bytes, in upper and lower case, as one token and
    /// not flagged; with a bareword and a number this covers every token type a single word can
    /// have.
    #[test]
    fn every_single_word_keyword_is_one_token_and_not_flagged() {
        let mut checked = 0;
        let words = SQL_KEYWORDS.iter().map(|(w, _)| w.to_vec()).chain([
            b"bareword".to_vec(),
            b"12345".to_vec(),
            b"x0".to_vec(),
        ]);
        for word in words {
            for w in [word.to_ascii_uppercase(), word.to_ascii_lowercase()] {
                if sqli_may_match(&w) {
                    continue;
                }
                let mut st = SqliState::new(&w, Flags::QUOTE_NONE | Flags::SQL_ANSI);
                let mut tokens = 0;
                while st.tokenize() {
                    tokens += 1;
                }
                assert_eq!(tokens, 1, "{:?}", String::from_utf8_lossy(&w));
                let mut st = SqliState::new(&w, Flags::QUOTE_NONE | Flags::SQL_ANSI);
                assert!(st.fold() <= 1, "{:?}", String::from_utf8_lossy(&w));
                assert_eq!(
                    sqli_unfiltered(&w),
                    None,
                    "{:?}",
                    String::from_utf8_lossy(&w)
                );
                checked += 1;
            }
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn examples() {
        for skip in [
            &b"id"[..],
            b"customer_id",
            b"Name2",
            b"12345",
            b"caf\xc3\xa9",
            b"SELECT",
        ] {
            assert!(!sqli_may_match(skip), "{skip:?}");
        }
        for scan in [
            &b"1 OR 1"[..],
            b"a b",
            b"1e5",
            b"0x1f",
            b"a.b",
            b"a-b",
            b"a'",
            b"9a",
        ] {
            assert!(sqli_may_match(scan), "{scan:?}");
        }
        assert!(!xss_may_match(b"please leave the parcel at the door"));
        assert!(xss_may_match(b"onload=alert(1)"));
        assert!(xss_may_match(b"<svg"));
    }
}
