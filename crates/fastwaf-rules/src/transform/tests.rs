use super::*;

fn run(t: Transform, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if t.apply(input, &mut out) {
        assert!(
            out.len() <= t.max_output_len(input.len()),
            "{} grew {:?} -> {:?}",
            t.name(),
            input,
            out
        );
        out
    } else {
        input.to_vec()
    }
}

fn table(t: Transform, cases: &[(&[u8], &[u8])]) {
    for (input, want) in cases {
        let got = run(t, input);
        assert_eq!(
            got,
            want.to_vec(),
            "{}({:?}) = {:?}, want {:?}",
            t.name(),
            String::from_utf8_lossy(input),
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(want)
        );
    }
}

#[test]
fn names_round_trip() {
    for t in Transform::ALL {
        assert_eq!(Transform::from_name(t.name()), Some(t));
    }
    assert_eq!(Transform::from_name("urldecode"), None);
    assert_eq!(Transform::from_name("normalisePath"), None);
}

#[test]
fn none_and_chain_reset() {
    table(Transform::None, &[(b"AbC%41", b"AbC%41")]);
    use Transform::*;
    assert_eq!(
        normalize_chain(&[Lowercase, None, UrlDecode, RemoveNulls]),
        vec![UrlDecode, RemoveNulls]
    );
    assert_eq!(normalize_chain(&[Lowercase, None]), Vec::<Transform>::new());
    assert_eq!(normalize_chain(&[Lowercase]), vec![Lowercase]);
    assert_eq!(chain_max_output_len(&[Utf8ToUnicode, UrlDecodeUni], 10), 20);
}

#[test]
fn lowercase() {
    table(
        Transform::Lowercase,
        &[
            (b"", b""),
            (b"abc", b"abc"),
            (b"SeLeCT 1", b"select 1"),
            (b"\xC3\x89T\xC9", b"\xC3\x89t\xC9"),
            (b"[@Z]", b"[@z]"),
        ],
    );
}

#[test]
fn url_decode() {
    table(
        Transform::UrlDecode,
        &[
            (b"", b""),
            (b"a+b", b"a b"),
            (b"%41%42c", b"ABc"),
            (b"%4a%4A", b"JJ"),
            (b"%", b"%"),
            (b"%4", b"%4"),
            (b"a%4", b"a%4"),
            (b"%zz", b"%zz"),
            (b"%%41", b"%A"),
            (b"%00x", b"\x00x"),
            (b"%u0041", b"%u0041"),
            (b"%2541", b"%41"),
            (b"%ff", b"\xff"),
        ],
    );
}

#[test]
fn url_decode_uni() {
    table(
        Transform::UrlDecodeUni,
        &[
            (b"%41+", b"A "),
            (b"%u0041", b"A"),
            (b"%U0041", b"A"),
            (b"%uff21", b"A"),
            (b"%uFF1C", b"<"),
            (b"%uff5e", b"\x7e"),
            (b"%uff5f", b"\x5f"),
            (b"%uff00", b"\x00"),
            (b"%u2215", b"\x15"),
            (b"%u00e9", b"e"),
            (b"%u00E9", b"e"),
            (b"%u2019", b"'"),
            (b"%u00ab%u00bb", b"<>"),
            (b"%u2039%u203a", b"<>"),
            (b"%u02dc", b"~"),
            (b"%u0391", b"\x91"),
            (b"%uff3c", b"\\"),
            (b"%u3002%uff61%uFF0E%u002e", b"...."),
            (b"%u004", b"%u004"),
            (b"%u00zz", b"%u00zz"),
            (b"%u", b"%u"),
            (b"%", b"%"),
            (b"%4", b"%4"),
            (b"x%u12%41", b"x%u12A"),
            (b"%e9", b"\xe9"),
            (b"%u1f600", b"\x600"),
        ],
    );
}

#[test]
fn html_entity_decode() {
    table(
        Transform::HtmlEntityDecode,
        &[
            (b"", b""),
            (b"&lt;script&gt;", b"<script>"),
            (b"&LT;&Gt", b"<>"),
            (b"&quot;&amp;&nbsp;", b"\"&\xa0"),
            (b"&#60;&#x3C;&#X3c;", b"<<<"),
            (b"&#60&#x3c", b"<<"),
            (b"&#0000060;", b"<"),
            (b"&#x100;", b"\x00"),
            (b"&#x141", b"\x41"),
            (b"&#99999999999999999999;", b"\xff"),
            (b"&#xFFFFFFFFFFFFFFFFFF;", b"\xff"),
            (b"&apos;", b"&apos;"),
            (b"&copy;x", b"&copy;x"),
            (b"&", b"&"),
            (b"&#", b"&#"),
            (b"&#x", b"&#x"),
            (b"&#xg", b"&#xg"),
            (b"&#;", b"&#;"),
            (b"& lt;", b"& lt;"),
            (b"a&&lt;", b"a&<"),
            (b"&lt1", b"&lt1"),
        ],
    );
}

#[test]
fn js_decode() {
    table(
        Transform::JsDecode,
        &[
            (b"", b""),
            (b"\\x3cscript\\x3e", b"<script>"),
            (b"\\u003c", b"<"),
            (b"\\uff1c", b"<"),
            (b"\\uFF41", b"a"),
            (b"\\U003c", b"U003c"),
            (b"\\X3c", b"X3c"),
            (b"\\074", b"<"),
            (b"\\74x", b"<x"),
            (b"\\0", b"\x00"),
            (b"\\477", b"'7"),
            (b"\\377", b"\xff"),
            (b"\\8", b"8"),
            (b"\\n\\t\\r\\a\\b\\f\\v", b"\n\t\r\x07\x08\x0c\x0b"),
            (b"\\'\\\"\\\\", b"'\"\\"),
            (b"a\\", b"a\\"),
            (b"\\x3", b"x3"),
            (b"\\u12", b"u12"),
        ],
    );
}

#[test]
fn css_decode() {
    table(
        Transform::CssDecode,
        &[
            (b"", b""),
            (b"\\3c", b"<"),
            (b"\\3c script", b"<script"),
            (b"\\a", b"\x0a"),
            (b"\\00003c", b"<"),
            (b"\\0003c", b"<"),
            (b"\\ff1c", b"<"),
            (b"\\0ff1c", b"<"),
            (b"\\00ff1c", b"<"),
            (b"\\1ff1c", b"\x1c"),
            (b"\\12345678", b"\x5678"),
            (b"\\\nx", b"x"),
            (b"\\g", b"g"),
            (b"\\\\", b"\\"),
            (b"a\\", b"a"),
            (b"ja\\vascript", b"javascript"),
        ],
    );
}

#[test]
fn utf8_to_unicode() {
    table(
        Transform::Utf8ToUnicode,
        &[
            (b"", b""),
            (b"abc", b"abc"),
            ("é".as_bytes(), b"%65"),
            ("ā".as_bytes(), b"%61"),
            ("«".as_bytes(), b"%3c"),
            ("Α".as_bytes(), b"%91"),
            ("€".as_bytes(), b"%u20ac"),
            ("ｓｅ".as_bytes(), b"%uff53%uff45"),
            ("😀".as_bytes(), b"%u1f600"),
            ("\u{10FFFF}".as_bytes(), b"%u10ffff"),
            (b"\xC3", b"\xC3"),
            (b"\xC3A", b"\xC3A"),
            (b"\xC0\xAF", b"\xC0\xAF"),
            (b"\xE0\x80\xAF", b"\xE0\x80\xAF"),
            (b"\xED\xA0\x80", b"\xED\xA0\x80"),
            (b"\xF4\x90\x80\x80", b"\xF4\x90\x80\x80"),
            (b"\x80\xBF", b"\x80\xBF"),
            (b"\xF0\xC3\xA9", b"\xF0%65"),
        ],
    );
    let mut out = Vec::new();
    let mut back = Vec::new();
    assert!(Transform::Utf8ToUnicode.apply("ｓｅｌｅｃｔ".as_bytes(), &mut out));
    assert!(Transform::UrlDecodeUni.apply(&out, &mut back));
    assert_eq!(back, b"select");
    for (text, want) in [
        ("«script»", &b"<script>"[..]),
        ("’ or ’a’=’a", b"' or 'a'='a"),
    ] {
        assert!(Transform::Utf8ToUnicode.apply(text.as_bytes(), &mut out));
        assert!(Transform::UrlDecodeUni.apply(&out, &mut back));
        assert_eq!(back, want, "{text}");
    }
}

#[test]
fn utf8_to_unicode_two_byte_matches_modsecurity_spelling_after_url_decode_uni() {
    let mut out = Vec::new();
    let mut ours = Vec::new();
    let mut theirs = Vec::new();
    for cp in 0x80u32..0x800 {
        let c = char::from_u32(cp).unwrap();
        let mut buf = [0u8; 4];
        let enc = c.encode_utf8(&mut buf).as_bytes();
        assert!(Transform::Utf8ToUnicode.apply(enc, &mut out));
        assert!(Transform::UrlDecodeUni.apply(&out, &mut ours));
        let modsec = format!("%u{cp:04x}");
        assert!(Transform::UrlDecodeUni.apply(modsec.as_bytes(), &mut theirs));
        assert_eq!(ours, theirs, "U+{cp:04X}");
    }
}

#[test]
fn best_fit_table_is_sorted_and_ascii() {
    let t = &super::best_fit::BEST_FIT_20127;
    assert!(t.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(t.iter().all(|(_, b)| *b < 0x80));
    assert_eq!(t.len(), 373);
}

#[test]
fn escape_seq_decode() {
    table(
        Transform::EscapeSeqDecode,
        &[
            (b"", b""),
            (b"plain", b"plain"),
            (b"\\a\\b\\f\\n\\r\\t\\v", b"\x07\x08\x0c\n\r\t\x0b"),
            (b"\\\\\\?\\'\\\"", b"\\?'\""),
            (b"\\x41\\X4a", b"AJ"),
            (b"\\x4", b"x4"),
            (b"\\xZZ", b"xZZ"),
            (b"\\X", b"X"),
            (b"\\101", b"A"),
            (b"\\0", b"\x00"),
            (b"\\08", b"\x008"),
            (b"\\1012", b"A2"),
            (b"\\777", b"\xff"),
            (b"\\400", b"\x00"),
            (b"\\8", b"8"),
            (b"\\q\\e", b"qe"),
            (b"a\\", b"a\\"),
            (b"\\", b"\\"),
            (b"\\\\x41", b"\\x41"),
            (b"c\\a\\t /e\\t\\c/pass\\wd", b"c\x07\t /e\tc/passwd"),
        ],
    );
}

#[test]
fn remove_comments_char() {
    table(
        Transform::RemoveCommentsChar,
        &[
            (b"", b""),
            (b"plain", b"plain"),
            (b"un/**/ion", b"union"),
            (b"un/*x*/ion", b"unxion"),
            (b"a*/b", b"ab"),
            (b"<!--x-->", b"x"),
            (b"1--2", b"12"),
            (b"1---2", b"1-2"),
            (b"a#b##c", b"abc"),
            (b"/**/", b""),
            (b"/*/", b"/"),
            (b"-/*-", b"--"),
            (b"<!-", b"<!-"),
            (b"<!---->", b""),
            (b"select/*!50000 1*/", b"select!50000 1"),
            (b"-", b"-"),
            (b"*", b"*"),
        ],
    );
}

#[test]
fn remove_nulls() {
    table(
        Transform::RemoveNulls,
        &[(b"", b""), (b"a\x00b\x00\x00", b"ab"), (b"ab", b"ab")],
    );
}

#[test]
fn remove_whitespace() {
    table(
        Transform::RemoveWhitespace,
        &[
            (b"", b""),
            (b" s e\tl\ne\rc\x0bt\x0c ", b"select"),
            (b"a\xa0b", b"ab"),
            (b"a\x00b", b"a\x00b"),
        ],
    );
}

#[test]
fn compress_whitespace() {
    table(
        Transform::CompressWhitespace,
        &[
            (b"", b""),
            (b"a b", b"a b"),
            (b"a  \t\n b", b"a b"),
            (b"\ta", b" a"),
            (b"a\xa0\xa0b ", b"a b "),
        ],
    );
}

#[test]
fn replace_comments() {
    table(
        Transform::ReplaceComments,
        &[
            (b"", b""),
            (b"un/**/ion", b"un ion"),
            (b"a/*x*/b/*y*/c", b"a b c"),
            (b"a/*unterminated", b"a "),
            (b"a*/b", b"a*/b"),
            (b"/*/", b" "),
            (b"/**/", b" "),
            (b"/", b"/"),
        ],
    );
}

#[test]
fn normalize_path() {
    table(
        Transform::NormalizePath,
        &[
            (b"", b""),
            (b"/", b"/"),
            (b"/a/b", b"/a/b"),
            (b"/a//b", b"/a/b"),
            (b"/a/./b", b"/a/b"),
            (b"/a/../b", b"/b"),
            (b"/../../etc/passwd", b"/etc/passwd"),
            (b"../../etc/passwd", b"../../etc/passwd"),
            (b"a/../../b", b"../b"),
            (b"/a/b/", b"/a/b/"),
            (b"/a/b/..", b"/a"),
            (b"/a/b/../", b"/a/"),
            (b".", b""),
            (b"./", b""),
            (b"a/..", b""),
            (b"a\\..\\b", b"a\\..\\b"),
            (b"//x", b"/x"),
        ],
    );
    table(
        Transform::NormalizePathWin,
        &[
            (b"a\\..\\b", b"b"),
            (b"c:\\windows\\..\\boot.ini", b"c:/boot.ini"),
            (b"\\\\server\\share", b"/server/share"),
            (b"a\\b\\", b"a/b/"),
        ],
    );
}

#[test]
fn cmd_line() {
    table(
        Transform::CmdLine,
        &[
            (b"", b""),
            (b"w\"h^o'a\\mi", b"whoami"),
            (b"cat  /etc/passwd", b"cat/etc/passwd"),
            (b"echo ( x )", b"echo( x )"),
            (b"a,b;c\td\re\nf", b"a b c d e f"),
            (b"a , ;b", b"a b"),
            (b"PING -C 1", b"ping -c 1"),
            (b"a \" /b", b"a/b"),
        ],
    );
}

#[test]
fn base64_decode() {
    table(
        Transform::Base64Decode,
        &[
            (b"", b""),
            (b"c2VsZWN0", b"select"),
            (b"c2VsZWN0IDE=", b"select 1"),
            (b"c2Vs\r\nZWN0", b"select"),
            (b"YQ", b"a"),
            (b"YWI", b"ab"),
            (b"Y", b""),
            (b"YWJj!ZGVm", b"abc"),
            (b"YWJj ZGVm", b"abc"),
            (b"YWJj\xc3ZGVm", b"abc"),
            (b"-_", b""),
        ],
    );
}

#[test]
fn chain_applies_in_order_and_borrows_when_unchanged() {
    use Transform::*;
    let mut bufs = TransformBuffers::new();
    let input = b"plain";
    let (out, read) = apply_chain(&[Lowercase, UrlDecode], input, &mut bufs);
    assert_eq!(out, b"plain");
    assert_eq!(out.as_ptr(), input.as_ptr());
    assert_eq!(read, 10);
    let (out, _) = apply_chain(
        &[UrlDecodeUni, HtmlEntityDecode, Lowercase, RemoveNulls],
        b"%3CSCRIPT%00&gt;",
        &mut bufs,
    );
    assert_eq!(out, b"<script>");
    let (out, _) = apply_chain(&[Lowercase, UrlDecode], b"%2541", &mut bufs);
    assert_eq!(out, b"%41");
}

proptest::proptest! {
    #[test]
    fn output_bounds_hold(input in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
        for t in Transform::ALL {
            let mut out = Vec::new();
            if t.apply(&input, &mut out) {
                proptest::prop_assert!(out.len() <= t.max_output_len(input.len()), "{}", t.name());
            }
        }
    }

    #[test]
    fn utf8_to_unicode_is_idempotent(input in proptest::collection::vec(proptest::num::u8::ANY, 0..128)) {
        let mut once = Vec::new();
        let first = if Transform::Utf8ToUnicode.apply(&input, &mut once) { once } else { input.clone() };
        let mut twice = Vec::new();
        let second = if Transform::Utf8ToUnicode.apply(&first, &mut twice) { twice } else { first.clone() };
        proptest::prop_assert_eq!(first, second);
    }
}

mod memo {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// The shortcuts that report "unchanged" without running a transform agree with the
        /// transform itself, and `apply` reports a change exactly when the output differs.
        #[test]
        fn unchanged_shortcuts_agree_with_transforms(
            input in prop::collection::vec(input_byte(), 0..40),
        ) {
            let mut full = Vec::new();
            crate::transform::cmd_line(&input, &mut full);
            prop_assert_eq!(crate::transform::cmd_line_is_identity(&input), full == input);
            for win in [false, true] {
                let mut want = Vec::new();
                let changed = crate::transform::normalize_path_full(&input, win, &mut want);
                let want = if changed { want } else { input.clone() };
                let mut got = Vec::new();
                let got = if crate::transform::normalize_path(&input, win, &mut got) {
                    got
                } else {
                    input.clone()
                };
                prop_assert_eq!(got, want);
            }
            for t in Transform::ALL {
                let mut raw = Vec::new();
                let raw = if t.apply_inner(&input, &mut raw) { raw } else { input.clone() };
                let mut out = Vec::new();
                let changed = t.apply(&input, &mut out);
                prop_assert_eq!(changed, raw != input, "{}", t.name());
                if changed {
                    prop_assert_eq!(out, raw, "{}", t.name());
                }
            }
        }
    }

    fn transform() -> impl Strategy<Value = Transform> {
        prop::sample::select(Transform::ALL.to_vec())
    }

    fn input_byte() -> impl Strategy<Value = u8> {
        prop_oneof![
            4 => prop::sample::select(b"aZ09 %+&#;\\/*-.<>'\"xu\t\n\x00\xa0".to_vec()),
            1 => any::<u8>(),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// Chains applied one after another to the same value with one shared memo give the
        /// output and byte count of independent `apply_chain` calls.
        #[test]
        fn memoised_chains_equal_plain_chains(
            input in prop::collection::vec(input_byte(), 0..40),
            chains in prop::collection::vec(prop::collection::vec(transform(), 0..6), 1..12),
        ) {
            let mut memo = ChainMemo::default();
            memo.start();
            let mut plain_bufs = TransformBuffers::new();
            let mut outputs: Vec<(u32, Vec<u8>)> = Vec::new();
            for chain in &chains {
                let (want, want_read) = apply_chain(chain, &input, &mut plain_bufs);
                let want = want.to_vec();
                let (state, got_read) = memo.apply(chain, &input);
                prop_assert_eq!(memo.value(state, &input), want.as_slice(), "chain {:?}", chain);
                prop_assert_eq!(got_read, want_read, "chain {:?}", chain);
                prop_assert!(state != 0 || want == input);
                for (s, v) in &outputs {
                    if *s == state {
                        prop_assert_eq!(v, &want);
                    }
                }
                outputs.push((state, want));
            }
        }
    }
}

#[test]
fn values_without_trigger_bytes_are_left_unchanged() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut out = Vec::new();
    for t in Transform::ALL {
        let trig = TRIGGERS[t as usize];
        let alphabet: Vec<u8> = (0..=255u8)
            .filter(|b| trig[usize::from(b >> 6)] & (1 << (b & 63)) == 0)
            .collect();
        if alphabet.is_empty() {
            assert!(!t.apply(b"", &mut out), "{} on the empty value", t.name());
            continue;
        }
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new()];
        for &a in &alphabet {
            inputs.push(vec![a]);
            for &b in &alphabet {
                inputs.push(vec![a, b]);
            }
        }
        for _ in 0..20_000 {
            let len = (next() % 48) as usize;
            inputs.push(
                (0..len)
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect(),
            );
        }
        for v in &inputs {
            assert!(
                untriggered(v) & (1 << (t as u32)) != 0,
                "{} {v:?}",
                t.name()
            );
            assert!(
                !t.apply(v, &mut out),
                "{} changed {v:?} without a trigger byte",
                t.name()
            );
        }
    }
}

#[test]
fn comment_char_check_matches_the_transform() {
    let mut out = Vec::new();
    let alphabet = b"#-/*<!>a ";
    let mut v = Vec::new();
    for n in 0..=5u32 {
        for i in 0..alphabet.len().pow(n) {
            v.clear();
            let mut x = i;
            for _ in 0..n {
                v.push(alphabet[x % alphabet.len()]);
                x /= alphabet.len();
            }
            super::remove_comments_char(&v, &mut out);
            assert_eq!(removes_comment_chars(&v), out != v, "{v:?}");
        }
    }
}
