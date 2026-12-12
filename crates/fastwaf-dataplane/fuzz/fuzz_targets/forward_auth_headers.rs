//! Fuzzes the forward-auth request-line reconstruction: `X-Forwarded-*` header sets
//! (`xForwardedHeaders`), the call path split, and the `pathSuffix` line. No panics; an accepted
//! forwarded line always has exactly one of each required header and an absolute path.

#![no_main]

use fastwaf_dataplane::forward_auth::{line_from_forwarded, line_from_suffix, parse_check_path};
use fastwaf_dataplane::mapping::{is_dns_label, is_dns_subdomain};
use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let path = lines.next().unwrap_or("");
    let mut headers = HeaderMap::new();
    for line in lines.take(64) {
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_bytes(v.trim().as_bytes()),
            )
        {
            headers.append(n, v);
        }
    }
    if let Some(l) = line_from_forwarded(&headers) {
        assert!(l.path_and_query.starts_with(b"/"));
        assert!(l.client_ip.is_some());
        for n in ["x-forwarded-method", "x-forwarded-uri", "x-forwarded-host", "x-forwarded-proto"] {
            assert_eq!(headers.get_all(n).iter().count(), 1);
        }
    }
    if let Some(c) = parse_check_path(path) {
        assert!(is_dns_label(c.namespace) && is_dns_subdomain(c.name));
        let (p, q) = match c.suffix.unwrap_or("/").split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (c.suffix.unwrap_or("/"), None),
        };
        let l = line_from_suffix(b"GET", Some(p), q, &headers);
        assert!(l.path_and_query.starts_with(b"/"));
    }
});
