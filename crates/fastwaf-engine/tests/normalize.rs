//! Normalization, query, cookie, protocol and content-type tests (contract §4.6, FW-R20..R22).

use fastwaf_core::{HeaderList, RequestHead};
use fastwaf_engine::normalize::{
    BodyKind, HeaderLimitIssue, MediaType, PathIssues, ProtocolIssue, check_header_limits,
    check_protocol, normalize_path, other_paths, parse_args, parse_cookies, split_path_query,
};
use fastwaf_ir::LimitsIr;

const NONE: PathIssues = PathIssues::MERGED_SLASHES;

#[test]
fn path_table() {
    let none = PathIssues::default();
    let cases: &[(&[u8], &str, PathIssues)] = &[
        (b"/%61ttack", "/attack", none),
        (b"/attack", "/attack", none),
        (b"/a/b/../c", "/a/c", PathIssues::DOT_SEGMENTS),
        (b"/a/./b", "/a/b", PathIssues::DOT_SEGMENTS),
        (b"/a//b", "/a/b", NONE),
        (b"////", "/", NONE),
        (b"/a/%2e%2e/b", "/b", PathIssues::DOT_SEGMENTS),
        (b"/.%2e/x", "/x", PathIssues::DOT_SEGMENTS),
        (b"/a/%2e", "/a/", PathIssues::DOT_SEGMENTS),
        (b"/a/b/..", "/a/", PathIssues::DOT_SEGMENTS),
        (
            b"/../../etc/passwd",
            "/etc/passwd",
            PathIssues::DOT_SEGMENTS,
        ),
        (b"/a/%2E%2E%2Fb", "/a/..%2Fb", PathIssues::ENCODED_SLASH),
        (b"/a%2Fb", "/a%2Fb", PathIssues::ENCODED_SLASH),
        (
            b"/a%2fb/../c",
            "/c",
            PathIssues::ENCODED_SLASH.union(PathIssues::DOT_SEGMENTS),
        ),
        (
            b"/%252e%252e/etc",
            "/%252e%252e/etc",
            PathIssues::DOUBLE_ENCODING,
        ),
        (b"/%2561ttack", "/%2561ttack", PathIssues::DOUBLE_ENCODING),
        (b"/%25zz", "/%25zz", none),
        (b"/%00", "/%00", PathIssues::NUL),
        (b"/a%00.php", "/a%00.php", PathIssues::NUL),
        (b"/a\\b", "/a\\b", PathIssues::BACKSLASH),
        (b"/%5C..%5Cwin.ini", "/\\..\\win.ini", PathIssues::BACKSLASH),
        (b"/%C0%AF", "/%C0%AF", PathIssues::OVERLONG_UTF8),
        (b"/%E0%80%AF", "/%E0%80%AF", PathIssues::OVERLONG_UTF8),
        (b"/%FF", "/%FF", PathIssues::INVALID_UTF8),
        (b"/%c3", "/%C3", PathIssues::INVALID_UTF8),
        (b"/%ED%A0%80", "/%ED%A0%80", PathIssues::INVALID_UTF8),
        (b"/%E2%82%AC", "/\u{20ac}", none),
        (b"/caf%C3%A9", "/caf\u{e9}", none),
        ("/caf\u{e9}".as_bytes(), "/caf\u{e9}", none),
        (b"/%zz", "/%25zz", PathIssues::INVALID_ESCAPE),
        (b"/%4", "/%254", PathIssues::INVALID_ESCAPE),
        (b"/%u0041", "/%25u0041", PathIssues::INVALID_ESCAPE),
        (b"/Admin/Panel", "/Admin/Panel", none),
        (b"/", "/", none),
        (b"", "/", none),
        (b"/a/", "/a/", none),
        (b"/a%3Fb", "/a?b", none),
        (b"/%0a", "/%0A", none),
    ];
    for (raw, canonical, issues) in cases {
        let n = normalize_path(raw);
        assert_eq!(
            n.canonical,
            *canonical,
            "canonical of {:?}",
            String::from_utf8_lossy(raw)
        );
        assert_eq!(
            n.issues,
            *issues,
            "issues of {:?}: {:?}",
            String::from_utf8_lossy(raw),
            n.issues.codes().map(|(_, c)| c).collect::<Vec<_>>()
        );
    }
}

#[test]
fn decoded_form_and_split() {
    let n = normalize_path(b"/a%2Fb/%61");
    assert_eq!(n.decoded, b"/a/b/a");
    assert_eq!(n.canonical, "/a%2Fb/a");
    let (p, q) = split_path_query(b"/x?a=1?b=2");
    assert_eq!(p, b"/x");
    assert_eq!(q, Some(&b"a=1?b=2"[..]));
    assert_eq!(split_path_query(b"/x"), (&b"/x"[..], None));
}

#[test]
fn issue_classes() {
    assert!(PathIssues::NUL.intersects(PathIssues::ALWAYS));
    assert!(PathIssues::DOUBLE_ENCODING.intersects(PathIssues::ALWAYS));
    assert!(PathIssues::BACKSLASH.intersects(PathIssues::STRICT_ONLY));
    assert!(PathIssues::ENCODED_SLASH.intersects(PathIssues::STRICT_ONLY));
    assert!(!PathIssues::DOT_SEGMENTS.intersects(PathIssues::ALWAYS));
    assert!(!PathIssues::MERGED_SLASHES.intersects(PathIssues::STRICT_ONLY));
}

#[test]
fn query_parsing() {
    let args = parse_args(b"a=1&b=x+y&a=2&&c&d=%41%zz&e=1;f=2&=v", 100).unwrap();
    let flat: Vec<(String, String, bool)> = args
        .iter()
        .map(|a| {
            (
                String::from_utf8_lossy(&a.name).into_owned(),
                String::from_utf8_lossy(&a.value).into_owned(),
                a.malformed,
            )
        })
        .collect();
    assert_eq!(
        flat,
        vec![
            ("a".into(), "1".into(), false),
            ("b".into(), "x y".into(), false),
            ("a".into(), "2".into(), false),
            ("c".into(), "".into(), false),
            ("d".into(), "A%zz".into(), true),
            ("e".into(), "1;f=2".into(), false),
            ("".into(), "v".into(), false),
        ]
    );
    assert!(!args[3].has_value);
    assert!(parse_args(b"a=%2541", 10).unwrap()[0].value == b"%41");
    assert!(parse_args(b"a&b&c", 2).is_err());
    assert_eq!(parse_args(b"a&b", 2).unwrap().len(), 2);
    assert!(parse_args(b"", 0).unwrap().is_empty());
}

#[test]
fn cookie_parsing() {
    let mut h = HeaderList::new();
    h.push("cookie", "sid=abc; theme=\"dark\" ;empty=; flag");
    h.push("cookie", "sid=second");
    let c = parse_cookies(&h);
    let flat: Vec<(&[u8], &[u8])> = c
        .iter()
        .map(|c| (c.name.as_slice(), c.value.as_slice()))
        .collect();
    assert_eq!(
        flat,
        vec![
            (&b"sid"[..], &b"abc"[..]),
            (b"theme", b"dark"),
            (b"empty", b""),
            (b"flag", b""),
            (b"sid", b"second"),
        ]
    );
}

fn head<'a>(headers: &'a HeaderList, path: &'a [u8]) -> RequestHead<'a> {
    RequestHead {
        method: b"POST",
        path_and_query: path,
        authority: b"api.example.com",
        scheme: b"https",
        headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    }
}

fn hl(pairs: &[(&str, &str)]) -> HeaderList {
    let mut h = HeaderList::new();
    for (n, v) in pairs {
        h.push(n.to_string(), v.to_string());
    }
    h
}

#[test]
fn protocol_checks_fw_r20() {
    let cases: &[(&[(&str, &str)], ProtocolIssue)] = &[
        (
            &[("content-length", "5"), ("content-length", "5")],
            ProtocolIssue::DuplicateContentLength,
        ),
        (
            &[("content-length", "5"), ("transfer-encoding", "chunked")],
            ProtocolIssue::ContentLengthWithTransferEncoding,
        ),
        (
            &[("host", "evil.example.com")],
            ProtocolIssue::HostAuthorityMismatch,
        ),
        (
            &[("host", "api.example.com"), ("host", "api.example.com")],
            ProtocolIssue::DuplicateHost,
        ),
        (&[("bad name", "x")], ProtocolIssue::InvalidHeaderName),
        (&[("x(y)", "x")], ProtocolIssue::InvalidHeaderName),
        (&[("", "x")], ProtocolIssue::InvalidHeaderName),
        (&[("x-a", "a\rb")], ProtocolIssue::InvalidHeaderValue),
        (&[("x-a", "a\nb")], ProtocolIssue::InvalidHeaderValue),
        (&[("x-a", "a\0b")], ProtocolIssue::InvalidHeaderValue),
        (
            &[
                ("content-type", "application/json"),
                ("content-type", "text/plain"),
            ],
            ProtocolIssue::DuplicateContentType,
        ),
        (
            &[("transfer-encoding", "gzip, chunked")],
            ProtocolIssue::UnsupportedTransferEncoding,
        ),
        (
            &[("transfer-encoding", "identity")],
            ProtocolIssue::UnsupportedTransferEncoding,
        ),
        (
            &[
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "chunked"),
            ],
            ProtocolIssue::UnsupportedTransferEncoding,
        ),
        (
            &[("content-length", "5, 5")],
            ProtocolIssue::InvalidContentLength,
        ),
        (
            &[("content-length", "-1")],
            ProtocolIssue::InvalidContentLength,
        ),
        (
            &[("content-length", "")],
            ProtocolIssue::InvalidContentLength,
        ),
    ];
    for (pairs, want) in cases {
        let h = hl(pairs);
        assert_eq!(check_protocol(&head(&h, b"/x")), Err(*want), "{pairs:?}");
    }
    let ok = hl(&[
        ("host", "API.example.com"),
        ("content-length", "12"),
        ("content-type", "application/json"),
    ]);
    let f = check_protocol(&head(&ok, b"/x")).unwrap();
    assert_eq!(f.content_length, Some(12));
    assert!(!f.no_body());
    let chunked = hl(&[("transfer-encoding", "Chunked")]);
    let f = check_protocol(&head(&chunked, b"/x")).unwrap();
    assert!(f.chunked && !f.no_body());
    let empty = hl(&[]);
    assert!(check_protocol(&head(&empty, b"/x")).unwrap().no_body());
    assert_eq!(
        check_protocol(&head(&empty, b"x")),
        Err(ProtocolIssue::InvalidTarget)
    );
    assert_eq!(
        check_protocol(&head(&empty, b"/a b")),
        Err(ProtocolIssue::InvalidTarget)
    );
    assert_eq!(
        check_protocol(&head(&empty, b"/a#b")),
        Err(ProtocolIssue::InvalidTarget)
    );
    let mut bad_method = head(&empty, b"/x");
    bad_method.method = b"GE T";
    assert_eq!(
        check_protocol(&bad_method),
        Err(ProtocolIssue::InvalidMethod)
    );
}

#[test]
fn header_limits() {
    let limits = LimitsIr {
        max_headers: 2,
        max_header_bytes: 16,
        max_total_header_bytes: 30,
        ..LimitsIr::default()
    };
    let h = hl(&[("a", "1"), ("b", "2"), ("c", "3")]);
    assert_eq!(
        check_header_limits(&head(&h, b"/"), &limits),
        Err(HeaderLimitIssue::Count)
    );
    let h = hl(&[("a", "0123456789abcdef")]);
    assert_eq!(
        check_header_limits(&head(&h, b"/"), &limits),
        Err(HeaderLimitIssue::HeaderBytes)
    );
    let h = hl(&[("a", "0123456789"), ("b", "0123456789")]);
    assert_eq!(
        check_header_limits(&head(&h, b"/"), &limits),
        Err(HeaderLimitIssue::TotalBytes)
    );
    let h = hl(&[("a", "1")]);
    assert!(check_header_limits(&head(&h, b"/"), &limits).is_ok());
    assert_eq!(
        check_header_limits(&head(&h, b"/0123456789abcdefg"), &limits),
        Err(HeaderLimitIssue::HeaderBytes)
    );
}

#[test]
fn content_type_fw_r22() {
    let cases: &[(&str, BodyKind)] = &[
        ("application/json", BodyKind::Json),
        ("Application/JSON; charset=UTF-8", BodyKind::Json),
        ("APPLICATION/PROBLEM+JSON", BodyKind::Json),
        ("application/vnd.api+json", BodyKind::Json),
        ("application/x-www-form-urlencoded", BodyKind::Form),
        (
            "Application/X-WWW-Form-Urlencoded;charset=utf-8",
            BodyKind::Form,
        ),
        ("multipart/form-data; boundary=\"a b\"", BodyKind::Multipart),
        ("text/plain", BodyKind::Other),
        ("application/jsonx", BodyKind::Other),
    ];
    for (raw, kind) in cases {
        let m = MediaType::parse(raw.as_bytes()).unwrap();
        assert_eq!(m.kind(), *kind, "{raw}");
    }
    let m = MediaType::parse(b"multipart/form-data; boundary=\"a b\"").unwrap();
    assert_eq!(m.boundary.as_deref(), Some("a b"));
    let m = MediaType::parse(b"application/json; charset=utf-7").unwrap();
    assert!(!m.charset_is_utf8());
    assert!(
        MediaType::parse(b"application/json; charset=UTF-8")
            .unwrap()
            .charset_is_utf8()
    );
    for bad in [
        "",
        "json",
        "application/",
        "/json",
        "application/json;;",
        "application/json; charset",
        "application/json; charset=\"utf-8",
        "application/json, text/plain",
        "application/json; charset=a; charset=b",
    ] {
        assert!(MediaType::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn path_parameters_and_alternate_resolution() {
    let p = normalize_path(b"/health/..;/api/items");
    assert_eq!(p.canonical, "/health/..;/api/items");
    assert!(p.issues.contains(PathIssues::DOT_PARAMETER));
    assert!(p.issues.contains(PathIssues::PATH_PARAMETER));
    assert!(PathIssues::DOT_PARAMETER.intersects(PathIssues::ALWAYS));
    assert!(!PathIssues::PATH_PARAMETER.intersects(PathIssues::ALWAYS));
    assert_eq!(other_paths(&p)[0], "/api/items");
    let p = normalize_path(b"/health/..%3Bx/api");
    assert!(p.issues.contains(PathIssues::DOT_PARAMETER));
    assert_eq!(other_paths(&p)[0], "/api");
    let p = normalize_path(b"/a;jsessionid=1/b/");
    assert!(p.issues.contains(PathIssues::PATH_PARAMETER));
    assert!(!p.issues.contains(PathIssues::DOT_PARAMETER));
    assert_eq!(other_paths(&p)[0], "/a/b/");
    let p = normalize_path(b"/static/..\\admin%2Fx");
    assert!(p.issues.intersects(PathIssues::AMBIGUOUS));
    assert_eq!(other_paths(&p)[0], "/admin/x");
    let p = normalize_path(b"/a/../b");
    assert!(other_paths(&p).is_empty());
    let p = normalize_path(b"/x/%25;");
    assert_eq!(other_paths(&p)[0], "/x/%25");
}

#[test]
fn lenient_content_type() {
    let m = MediaType::parse_lenient(b"Application/X-WWW-Form-Urlencoded; charset").unwrap();
    assert_eq!(
        (m.main.as_str(), m.sub.as_str()),
        ("application", "x-www-form-urlencoded")
    );
    assert_eq!(m.kind(), BodyKind::Form);
    let m = MediaType::parse_lenient(b"multipart/form-data; boundary=XyZ; boundary=Other").unwrap();
    assert_eq!(m.boundary.as_deref(), Some("XyZ"));
    let m = MediaType::parse_lenient(b"text/xml, charset=\"UTF-16\";x").unwrap();
    assert_eq!(m.charset.as_deref(), Some("utf-16"));
    assert!(MediaType::parse_lenient(b"garbage").is_none());
    assert!(MediaType::parse_lenient(b"/json").is_none());
    assert!(MediaType::parse(b"application/json; charset").is_err());
}

#[test]
fn servers_strip_path_parameters_before_or_after_decoding() {
    for (raw, want) in [
        (
            "/api/users;%2Falice/bob/x",
            &["/api/users/alice/bob/x", "/api/users/bob/x"][..],
        ),
        (
            "/api/users;%5Calice/bob/x",
            &["/api/users/alice/bob/x", "/api/users/bob/x"],
        ),
        ("/hooks/stripe;%2Fx", &["/hooks/stripe/x", "/hooks/stripe"]),
        ("/a%3Bb;c/d", &["/a/d", "/a;b/d"]),
        ("/a;b/d", &["/a/d"]),
    ] {
        let p = normalize_path(raw.as_bytes());
        assert_eq!(other_paths(&p), want, "{raw}");
    }
}
