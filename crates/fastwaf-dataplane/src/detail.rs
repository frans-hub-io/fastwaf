//! Event detail v2 in the data plane (contract §15.12): the safe request context taken from
//! the request head, and the caps applied to an event before it leaves the request.
//!
//! The head is read only for requests that may be recorded: a request decided at the headers
//! as an unsampled allow never gets here. Header values come from a fixed allowlist
//! (`user-agent`, `referer`, `content-type`, `origin`, `accept`, `content-length`, and the
//! number of `x-forwarded-for` entries), normalised, and are withheld when an injection rule
//! matched in them: there they are the attack text, available only through payload capture.

use fastwaf_core::{
    AuditEvent, Finding, Location, RequestHead, RequestSizes, SafeHeaders, Withheld,
};

/// Most header names kept.
pub const MAX_HEADER_NAMES: usize = 64;
/// Most bytes of one header name.
pub const MAX_HEADER_NAME_BYTES: usize = 64;
/// Most cookie names kept.
pub const MAX_COOKIE_NAMES: usize = 32;
/// Most bytes of one cookie name.
pub const MAX_COOKIE_NAME_BYTES: usize = 64;
/// Most body names kept.
pub const MAX_BODY_NAMES: usize = 64;
/// Most bytes of one body name.
pub const MAX_BODY_NAME_BYTES: usize = 128;
/// Most findings that carry match metadata.
pub const MAX_MATCH_FINDINGS: usize = 8;
/// Upper bound of the event JSON without the payload envelopes.
pub const MAX_EVENT_BYTES: usize = 8 * 1024;
/// Name lists kept when the event is over [`MAX_EVENT_BYTES`].
const TRIMMED_NAMES: usize = 16;

/// Families whose match in a header makes its value attack text.
const INJECTION_FAMILIES: [&str; 7] = ["sqli", "xss", "rce", "lfi", "rfi", "php", "java"];

/// Raw bytes of a header value kept for normalisation at emit time (bounded copies).
const RAW_CAP: usize = 1024;

/// What the head contributes to an event, copied while the head is available.
#[derive(Clone, Debug, Default)]
pub struct HeadDetail {
    user_agent: Option<Vec<u8>>,
    referer: Option<Vec<u8>>,
    origin: Option<Vec<u8>>,
    content_type: Option<Vec<u8>>,
    accept: Option<Vec<u8>>,
    content_length: Option<u64>,
    xff_hops: Option<u32>,
    header_names: Vec<String>,
    header_bytes: u64,
    header_count: u64,
    path_bytes: u64,
    query_bytes: u64,
}

fn bounded(v: &[u8]) -> Vec<u8> {
    v[..v.len().min(RAW_CAP)].to_vec()
}

/// Lossy UTF-8, control characters replaced, cut at `max` bytes with `…` on a character
/// boundary.
pub fn clean(v: &[u8], max: usize) -> String {
    let s: String = String::from_utf8_lossy(v)
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    cut(&s, max)
}

/// Cuts `s` to at most `max` bytes, ending with `…` when cut.
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

impl HeadDetail {
    /// Copies the allowlisted header values, the header names and the sizes of `head`.
    pub fn capture(head: &RequestHead<'_>) -> Self {
        let first = |n: &[u8]| head.headers.first(n).map(bounded);
        let mut names: Vec<String> = Vec::new();
        let mut bytes = 0u64;
        let mut xff = 0u32;
        let mut seen_xff = false;
        for p in head.headers.iter() {
            bytes = bytes.saturating_add((p.name.len() + p.value.len()) as u64);
            if p.name.eq_ignore_ascii_case(b"x-forwarded-for") {
                seen_xff = true;
                let n = p
                    .value
                    .split(|b| *b == b',')
                    .filter(|e| !e.trim_ascii().is_empty())
                    .count();
                xff = xff.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
            }
            if names.len() < MAX_HEADER_NAMES {
                let n = clean(&p.name.to_ascii_lowercase(), MAX_HEADER_NAME_BYTES);
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        let (path, query) = match head.path_and_query.iter().position(|b| *b == b'?') {
            Some(i) => (i, head.path_and_query.len() - i - 1),
            None => (head.path_and_query.len(), 0),
        };
        HeadDetail {
            user_agent: first(b"user-agent"),
            referer: first(b"referer"),
            origin: first(b"origin"),
            content_type: first(b"content-type"),
            accept: first(b"accept"),
            content_length: head
                .headers
                .first(b"content-length")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.trim().parse().ok()),
            xff_hops: seen_xff.then_some(xff),
            header_names: names,
            header_bytes: bytes,
            header_count: head.headers.len() as u64,
            path_bytes: path as u64,
            query_bytes: query as u64,
        }
    }

    /// Header names, lowercased.
    pub fn header_names(&self) -> &[String] {
        &self.header_names
    }

    /// The sizes, with the body bytes seen.
    pub fn sizes(&self, body_bytes: u64) -> RequestSizes {
        RequestSizes {
            path_bytes: self.path_bytes,
            query_bytes: self.query_bytes,
            header_bytes: self.header_bytes,
            header_count: self.header_count,
            body_bytes,
            declared_body_bytes: self.content_length,
        }
    }

    /// The allowlisted header values, normalised, with the ones an injection rule matched in
    /// withheld (`user-agent`, `referer`) or left out (`content-type`, `origin`, `accept`).
    pub fn safe_headers(&self, findings: &[Finding]) -> Option<SafeHeaders> {
        let matched = |h: &str| {
            findings.iter().any(|f| {
                f.location == Location::Header
                    && f.field
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(h))
                    && f.family
                        .as_deref()
                        .is_some_and(|fam| INJECTION_FAMILIES.contains(&fam))
            })
        };
        let mut out = SafeHeaders::default();
        if let Some(ua) = &self.user_agent {
            if matched("user-agent") {
                out.withheld.push(Withheld {
                    header: "user-agent",
                    reason: "matched",
                });
            } else {
                out.user_agent = Some(clean(ua, 256));
            }
        }
        if let Some(r) = &self.referer {
            if matched("referer") {
                out.withheld.push(Withheld {
                    header: "referer",
                    reason: "matched",
                });
            } else {
                out.referer = url_without_query(r, true);
            }
        }
        if let Some(ct) = self
            .content_type
            .as_deref()
            .filter(|_| !matched("content-type"))
        {
            out.content_type = Some(content_type(ct));
        }
        if let Some(o) = self.origin.as_deref().filter(|_| !matched("origin")) {
            out.origin = url_without_query(o, false);
        }
        if let Some(a) = self.accept.as_deref().filter(|_| !matched("accept")) {
            out.accept = Some(clean(a, 128));
        }
        out.content_length = self.content_length;
        out.xff_hops = self.xff_hops;
        (out != SafeHeaders::default()).then_some(out)
    }
}

/// `scheme://host[:port]` and, with `with_path`, the path (≤ 128 bytes): no userinfo, query
/// or fragment; only `http` and `https`.
fn url_without_query(v: &[u8], with_path: bool) -> Option<String> {
    let s = std::str::from_utf8(v).ok()?.trim();
    let s = s.split(['?', '#']).next().unwrap_or("");
    let (scheme, rest) = s.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    let mut out = format!("{scheme}://{}", cut(&host.to_ascii_lowercase(), 256));
    if with_path {
        out.push_str(&clean(path.as_bytes(), 128));
    }
    Some(out)
}

/// Media type and parameters, without the `boundary` parameter, ≤ 128 bytes.
fn content_type(v: &[u8]) -> String {
    let s = String::from_utf8_lossy(v);
    let parts: Vec<String> = s
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.to_ascii_lowercase().starts_with("boundary"))
        .enumerate()
        .map(|(i, p)| {
            if i == 0 {
                p.to_ascii_lowercase()
            } else {
                p.to_owned()
            }
        })
        .collect();
    clean(parts.join("; ").as_bytes(), 128)
}

/// Keeps match metadata on the [`MAX_MATCH_FINDINGS`] highest-scoring findings (earlier
/// findings first among equal scores) and drops it from the rest.
pub fn limit_match_metadata(findings: &mut [Finding]) {
    let mut order: Vec<usize> = (0..findings.len())
        .filter(|i| findings[*i].match_meta.is_some())
        .collect();
    if order.len() <= MAX_MATCH_FINDINGS {
        return;
    }
    order.sort_by_key(|i| (std::cmp::Reverse(findings[*i].score), *i));
    for i in order.into_iter().skip(MAX_MATCH_FINDINGS) {
        findings[i].match_meta = None;
    }
}

fn names_len(v: &[String]) -> usize {
    v.iter().map(|n| n.len() + 3).sum()
}

/// A cheap upper estimate of the event's JSON size, to skip the exact measurement for the
/// usual event.
fn estimate(e: &AuditEvent) -> usize {
    let r = &e.request;
    let base = 1536 + r.path.len() + r.host.len() + names_len(&r.query_names);
    let findings: usize = e
        .findings
        .iter()
        .map(|f| {
            320 + f.field.as_ref().map_or(0, String::len)
                + f.transforms.iter().map(|t| t.len() + 3).sum::<usize>()
                + f.excluded_by.as_ref().map_or(0, String::len)
                + f.match_meta.as_ref().map_or(0, |m| {
                    320 + m.variable.len()
                        + m.phrase.as_ref().map_or(0, String::len)
                        + m.schema.as_ref().map_or(0, |s| {
                            s.keyword.len()
                                + s.expected.as_ref().map_or(0, String::len)
                                + s.observed.as_ref().map_or(0, String::len)
                                + s.pointer.as_ref().map_or(0, String::len)
                                + s.source.as_ref().map_or(0, String::len)
                        })
                })
        })
        .sum();
    let names = names_len(&r.header_names) + names_len(&r.cookie_names) + names_len(&r.body_names);
    let notes: usize = e
        .notes
        .iter()
        .map(|n| 64 + n.rule_id.as_ref().map_or(0, String::len))
        .sum();
    base + findings + names + notes + 1024
}

fn size_without_payload(e: &AuditEvent) -> usize {
    let payload = e.payload.as_ref().map_or(0, |p| {
        p.envelopes
            .iter()
            .map(|x| x.enc.len() + x.ct.len() + x.kid.len() + 96)
            .sum::<usize>()
    });
    serde_json::to_vec(e)
        .map_or(0, |v| v.len())
        .saturating_sub(payload)
}

/// Applies the 8 KiB cap (contract §15.12.3): drops, in order, the cookie names, header names
/// beyond 16, body names beyond 16, `schema.expected` of match metadata and `rxAlternative`,
/// then the remaining name lists and match metadata, until the event JSON without the payload
/// envelopes fits; sets `detailTruncated` when anything was dropped.
pub fn cap_event(e: &mut AuditEvent) {
    if estimate(e) <= MAX_EVENT_BYTES || size_without_payload(e) <= MAX_EVENT_BYTES {
        return;
    }
    let steps: [fn(&mut AuditEvent); 8] = [
        |e| e.request.cookie_names.clear(),
        |e| e.request.header_names.truncate(TRIMMED_NAMES),
        |e| e.request.body_names.truncate(TRIMMED_NAMES),
        |e| {
            for m in e.findings.iter_mut().filter_map(|f| f.match_meta.as_mut()) {
                if let Some(s) = m.schema.as_mut() {
                    s.expected = None;
                }
            }
        },
        |e| {
            for m in e.findings.iter_mut().filter_map(|f| f.match_meta.as_mut()) {
                m.rx_alternative = None;
            }
        },
        |e| {
            e.request.header_names.clear();
            e.request.body_names.clear();
        },
        |e| {
            for f in &mut e.findings {
                f.match_meta = None;
            }
        },
        |e| {
            e.request.headers = None;
            e.trace.clear();
        },
    ];
    for step in steps {
        step(e);
        e.detail_truncated = true;
        if size_without_payload(e) <= MAX_EVENT_BYTES {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use fastwaf_core::{FindingKind, HeaderList};

    use super::*;

    fn head_with(headers: &[(&str, &str)]) -> HeadDetail {
        let mut h = HeaderList::new();
        for (n, v) in headers {
            h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        let head = RequestHead {
            method: b"POST",
            path_and_query: b"/api/orders?dryRun=1&x=2",
            authority: b"shop.example.com",
            scheme: b"https",
            headers: &h,
            client_ip: None,
            end_of_stream: false,
            trace_parent: None,
            gateway_request_id: None,
        };
        HeadDetail::capture(&head)
    }

    fn header_finding(name: &str, family: &str) -> Finding {
        let mut f = Finding::new(FindingKind::Signature, Location::Header, 5);
        f.field = Some(name.into());
        f.family = Some(family.into());
        f
    }

    #[test]
    fn allowlisted_headers_are_normalised() {
        let d = head_with(&[
            ("User-Agent", "Mozilla/5.0\u{1}x"),
            (
                "Referer",
                "https://user:pw@Shop.Example.com:8443/a/b?token=secret#frag",
            ),
            ("Origin", "https://shop.example.com"),
            (
                "Content-Type",
                "multipart/form-data; boundary=----abc; charset=utf-8",
            ),
            ("Accept", "application/json"),
            ("Content-Length", "1834"),
            ("X-Forwarded-For", "203.0.113.1, 198.51.100.2"),
            ("X-Forwarded-For", "198.51.100.3"),
            ("Authorization", "Bearer secret-token"),
            ("Cookie", "session=secret"),
            ("X-Api-Key", "secret-key"),
        ]);
        let h = d.safe_headers(&[]).unwrap();
        assert_eq!(h.user_agent.as_deref(), Some("Mozilla/5.0\u{FFFD}x"));
        assert_eq!(
            h.referer.as_deref(),
            Some("https://shop.example.com:8443/a/b")
        );
        assert_eq!(h.origin.as_deref(), Some("https://shop.example.com"));
        assert_eq!(
            h.content_type.as_deref(),
            Some("multipart/form-data; charset=utf-8")
        );
        assert_eq!(h.content_length, Some(1834));
        assert_eq!(h.xff_hops, Some(3));
        let json = serde_json::to_string(&h).unwrap();
        for secret in ["secret", "pw@", "----abc", "203.0.113.1"] {
            assert!(!json.contains(secret), "{secret} in {json}");
        }
        assert!(d.header_names().contains(&"authorization".to_owned()));
        let s = d.sizes(10);
        assert_eq!((s.path_bytes, s.query_bytes), (11, 12));
        assert_eq!(s.declared_body_bytes, Some(1834));
        assert_eq!(s.header_count, 11);
    }

    #[test]
    fn injection_matches_withhold_the_value_and_scanner_matches_keep_it() {
        let d = head_with(&[
            ("user-agent", "' or 1=1 --"),
            ("referer", "https://e.example/<script>"),
            ("accept", "../../etc/passwd"),
        ]);
        let f = [
            header_finding("User-Agent", "sqli"),
            header_finding("referer", "xss"),
            header_finding("accept", "lfi"),
        ];
        let h = d.safe_headers(&f).unwrap();
        assert!(h.user_agent.is_none() && h.referer.is_none() && h.accept.is_none());
        assert_eq!(h.withheld.len(), 2);
        assert_eq!(h.withheld[0].header, "user-agent");
        let d = head_with(&[("user-agent", "sqlmap/1.8")]);
        let h = d
            .safe_headers(&[header_finding("user-agent", "scanner")])
            .unwrap();
        assert_eq!(h.user_agent.as_deref(), Some("sqlmap/1.8"));
    }

    #[test]
    fn long_names_and_values_are_cut() {
        assert_eq!(cut("abcdef", 4), "a…");
        assert_eq!(clean(&[b'a'; 300], 256).len(), 256);
        let long = "x".repeat(200);
        let d = head_with(&[(long.as_str(), "1")]);
        assert!(d.header_names()[0].len() <= MAX_HEADER_NAME_BYTES);
        assert!(d.header_names()[0].ends_with('…'));
    }

    /// Per-event cost of the head copy, the safe headers and the cap check on a browser-like
    /// request (run in release with `--ignored --nocapture`).
    #[test]
    #[ignore]
    fn head_detail_cost() {
        let mut h = HeaderList::new();
        for (n, v) in [
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            ),
            (
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
            ("accept-language", "en-US,en;q=0.5"),
            ("accept-encoding", "gzip, deflate, br, zstd"),
            (
                "referer",
                "https://shop.example.com/catalog?page=2&sort=price-asc",
            ),
            ("cookie", "session=k3vq7m2h5xw4n6p7r2t5y7z3ab; theme=dark"),
            ("x-request-id", "4bf92f3577b34da6a3ce929d0e0e4736"),
            ("content-type", "application/json"),
            ("content-length", "4215"),
        ] {
            h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        let head = RequestHead {
            method: b"POST",
            path_and_query: b"/api/orders?dryRun=1",
            authority: b"shop.example.com",
            scheme: b"https",
            headers: &h,
            client_ip: None,
            end_of_stream: false,
            trace_parent: None,
            gateway_request_id: None,
        };
        let n = 200_000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            let d = HeadDetail::capture(std::hint::black_box(&head));
            std::hint::black_box(d.safe_headers(&[]));
            std::hint::black_box(d.sizes(4215));
        }
        let per = t.elapsed().as_secs_f64() * 1e9 / f64::from(n);
        println!("head detail capture + safe headers + sizes: {per:.0} ns per event");
    }

    #[test]
    fn only_eight_findings_keep_match_metadata() {
        let mut v: Vec<Finding> = (0..12)
            .map(|i| {
                let mut f = Finding::new(FindingKind::Signature, Location::Query, i % 5);
                f.match_meta = Some(Box::default());
                f
            })
            .collect();
        limit_match_metadata(&mut v);
        assert_eq!(v.iter().filter(|f| f.match_meta.is_some()).count(), 8);
        assert!(
            v.iter()
                .filter(|f| f.score == 4)
                .all(|f| f.match_meta.is_some())
        );
        assert!(
            v.iter()
                .filter(|f| f.score == 0)
                .all(|f| f.match_meta.is_none())
        );
    }
}
