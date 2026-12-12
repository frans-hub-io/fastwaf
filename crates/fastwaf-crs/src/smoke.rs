//! A rough offline replay of the CRS regression tests against a compiled rule set, without
//! HTTP: each go-ftw test input is split into [`RequestFields`] the way the engine is expected
//! to (path, raw request target and raw query, query decoded once, headers, cookies,
//! urlencoded fields as `/<name>`, JSON body fields, multipart bodies through the engine's
//! parser: file names, part headers, text parts as `/<name>`, JSON parts as `/<name>/...`; XML
//! bodies through the engine's XML parser: text as `/root/child`, attribute values as
//! `/root/child/@attr`, names not fed; raw body otherwise) and evaluated at paranoia level 4. It
//! estimates how many expectations about translated rules hold; it is not the go-ftw run (no
//! gateway, no engine normalization, no protocol checks). Multipart test bodies written with
//! bare `\n` line ends (YAML block scalars) get `\r\n` before parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fastwaf_core::Findings;
use fastwaf_rules::{CompiledRuleSet, Pair, RequestFields, RuleFilter, ScanBudget, ScanState};
use serde_json::Value;

/// Counts for one family (CRS file).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// `expect_ids` entries naming a rule of the set.
    pub expected: usize,
    /// Of those, rules that fired.
    pub hit: usize,
    /// `no_expect_ids` entries naming a rule of the set.
    pub not_expected: usize,
    /// Of those, rules that fired anyway.
    pub false_hits: usize,
    /// Tests skipped (raw or encoded requests).
    pub skipped: usize,
}

/// Result of a replay: tallies per CRS test directory and the misses (`dir`, rule, test).
#[derive(Clone, Debug, Default)]
pub struct Replay {
    /// Per test directory.
    pub tallies: BTreeMap<String, Tally>,
    /// Expected rules that did not fire: (rule id, test file rule id, test id).
    pub misses: Vec<(String, String, u64)>,
    /// Rules that fired although the test says they must not.
    pub false_hits: Vec<(String, String, u64)>,
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `application/x-www-form-urlencoded` decoding (`+` is a space, invalid `%` kept).
pub fn form_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() => match (hex(s[i + 1]), hex(s[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push(a << 4 | b);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// Percent-decoding without the `+` rule (paths).
pub fn pct_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%'
            && i + 2 < s.len()
            && let (Some(a), Some(b)) = (hex(s[i + 1]), hex(s[i + 2]))
        {
            out.push(a << 4 | b);
            i += 3;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn split_pairs(s: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    s.split(|b| *b == b'&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.iter().position(|b| *b == b'=') {
            Some(i) => (form_decode(&p[..i]), form_decode(&p[i + 1..])),
            None => (form_decode(p), Vec::new()),
        })
        .collect()
}

fn json_fields(
    v: &Value,
    ptr: &str,
    names: &mut Vec<(String, String)>,
    text: &mut Vec<(String, String)>,
) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = format!("{ptr}/{}", k.replace('~', "~0").replace('/', "~1"));
                names.push((p.clone(), k.clone()));
                json_fields(x, &p, names, text);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                json_fields(x, &format!("{ptr}/{i}"), names, text);
            }
        }
        Value::String(s) => text.push((ptr.to_owned(), s.clone())),
        Value::Number(n) => text.push((ptr.to_owned(), n.to_string())),
        Value::Bool(b) => text.push((ptr.to_owned(), b.to_string())),
        Value::Null => {}
    }
}

/// Owned request parts for one test stage.
#[derive(Default)]
struct Owned {
    method: Vec<u8>,
    uri: Vec<u8>,
    query_raw: Option<Vec<u8>>,
    path: Vec<u8>,
    path_decoded: Vec<u8>,
    segments: Vec<Vec<u8>>,
    query: Vec<(Vec<u8>, Vec<u8>)>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    cookies: Vec<(Vec<u8>, Vec<u8>)>,
    body_raw: Option<Vec<u8>>,
    body_names: Vec<(Vec<u8>, Vec<u8>)>,
    body_text: Vec<(Vec<u8>, Vec<u8>)>,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    part_headers: Vec<(Vec<u8>, Vec<u8>)>,
}

fn crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 16);
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' && (i == 0 || data[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// Splits a multipart body with the engine's parser; `false` when it does not parse.
fn multipart_fields(o: &mut Owned, ctype_raw: &str, data: &[u8]) -> bool {
    use fastwaf_engine::multipart::{MultipartLimits, MultipartParser, PartKind};
    use fastwaf_engine::normalize::MediaType;
    let Ok(mt) = MediaType::parse(ctype_raw.as_bytes()) else {
        return false;
    };
    let limits = MultipartLimits {
        max_parts: 100,
        max_part_header_bytes: 4 * 1024,
        max_filename_bytes: 255,
    };
    let Ok(mut parser) = MultipartParser::new(mt.boundary.as_deref(), limits) else {
        return false;
    };
    let body = crlf(data);
    if parser.feed(&body).is_err() || parser.finish().is_err() {
        return false;
    }
    for p in parser.into_parts() {
        let ptr = format!("/{}", p.name.replace('~', "~0").replace('/', "~1"));
        for f in &p.filenames {
            o.files
                .push((p.name.as_bytes().to_vec(), f.as_bytes().to_vec()));
        }
        for h in &p.headers {
            o.part_headers
                .push((p.name.as_bytes().to_vec(), h.as_bytes().to_vec()));
        }
        match p.kind {
            PartKind::Field => {
                o.body_names
                    .push((ptr.clone().into_bytes(), p.name.as_bytes().to_vec()));
                o.body_text.push((ptr.into_bytes(), p.data));
            }
            PartKind::Json => {
                o.body_names
                    .push((ptr.clone().into_bytes(), p.name.as_bytes().to_vec()));
                if let Ok(v) = serde_json::from_slice::<Value>(&p.data) {
                    let (mut names, mut text) = (Vec::new(), Vec::new());
                    json_fields(&v, &ptr, &mut names, &mut text);
                    o.body_names.extend(
                        names
                            .into_iter()
                            .map(|(a, b)| (a.into_bytes(), b.into_bytes())),
                    );
                    o.body_text.extend(
                        text.into_iter()
                            .map(|(a, b)| (a.into_bytes(), b.into_bytes())),
                    );
                }
            }
            PartKind::File => {}
        }
    }
    true
}

/// Splits an XML body with the engine's parser (text and attribute values only, as the engine
/// feeds them); `false` when the media type is not XML or the body does not parse.
fn xml_fields(o: &mut Owned, ctype_raw: &str, data: &[u8]) -> bool {
    use fastwaf_engine::normalize::MediaType;
    use fastwaf_engine::xml::{XmlLimits, is_xml_media, parse_xml};
    let Ok(mt) = MediaType::parse(ctype_raw.as_bytes()) else {
        return false;
    };
    if !is_xml_media(&mt.main, &mt.sub) || !mt.charset_is_utf8() {
        return false;
    }
    let Ok(set) = parse_xml(data, &XmlLimits::default()) else {
        return false;
    };
    for f in set.iter() {
        o.body_text
            .push((f.pointer().into_bytes(), f.value().as_bytes().to_vec()));
    }
    true
}

fn stage_request(input: &Value) -> Option<Owned> {
    if input.get("encoded_request").is_some() || input.get("raw_request").is_some() {
        return None;
    }
    let mut o = Owned {
        method: input
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .as_bytes()
            .to_vec(),
        ..Owned::default()
    };
    let uri = input.get("uri").and_then(Value::as_str).unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    };
    o.uri = uri.as_bytes().to_vec();
    o.query_raw = uri.split_once('?').map(|(_, q)| q.as_bytes().to_vec());
    o.path = path.as_bytes().to_vec();
    o.path_decoded = pct_decode(path.as_bytes());
    o.segments = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| form_decode(s.as_bytes()))
        .collect();
    o.query = split_pairs(query.as_bytes());
    let mut ctype = String::new();
    let mut ctype_raw = String::new();
    if let Some(h) = input.get("headers").and_then(Value::as_object) {
        for (k, v) in h {
            let v = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let k = k.to_ascii_lowercase();
            if k == "content-type" {
                ctype = v.to_ascii_lowercase();
                ctype_raw = v.clone();
            }
            if k == "cookie" {
                for c in v.split(';') {
                    let c = c.trim();
                    if c.is_empty() {
                        continue;
                    }
                    let (n, val) = c.split_once('=').unwrap_or((c, ""));
                    o.cookies
                        .push((n.as_bytes().to_vec(), val.as_bytes().to_vec()));
                }
            }
            o.headers.push((k.into_bytes(), v.into_bytes()));
        }
    }
    if let Some(data) = input.get("data") {
        let data = match data {
            Value::String(s) => s.clone().into_bytes(),
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\r\n")
                .into_bytes(),
            other => other.to_string().into_bytes(),
        };
        if ctype.contains("json") {
            match serde_json::from_slice::<Value>(&data) {
                Ok(v) => {
                    let (mut names, mut text) = (Vec::new(), Vec::new());
                    json_fields(&v, "", &mut names, &mut text);
                    o.body_names = names
                        .into_iter()
                        .map(|(p, n)| (p.into_bytes(), n.into_bytes()))
                        .collect();
                    o.body_text = text
                        .into_iter()
                        .map(|(p, t)| (p.into_bytes(), t.into_bytes()))
                        .collect();
                }
                Err(_) => o.body_raw = Some(data),
            }
        } else if ctype.is_empty() || ctype.contains("x-www-form-urlencoded") {
            for (n, v) in split_pairs(&data) {
                let mut p = b"/".to_vec();
                p.extend_from_slice(&n);
                o.body_names.push((p.clone(), n));
                o.body_text.push((p, v));
            }
            o.body_raw = Some(data);
        } else if ctype.starts_with("multipart/form-data") {
            if !multipart_fields(&mut o, &ctype_raw, &data) {
                o.body_raw = Some(data);
            }
        } else if ctype.contains("xml") {
            if !xml_fields(&mut o, &ctype_raw, &data) {
                o.body_raw = Some(data);
            }
        } else {
            o.body_raw = Some(data);
        }
    }
    Some(o)
}

/// The CRS rule id of a native rule id (`934100.full` → `934100`).
pub fn crs_id(id: &str) -> &str {
    id.split('.').next().unwrap_or(id)
}

fn pairs(v: &[(Vec<u8>, Vec<u8>)]) -> Vec<Pair<'_>> {
    v.iter().map(|(n, x)| Pair::new(n, x)).collect()
}

/// Rule ids of a go-ftw `expect_ids`/`no_expect_ids` list.
pub fn ids_of(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| match x {
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// Replays every test file under `tests_dir` against `set` at paranoia level 4.
pub fn replay(tests_dir: &Path, set: &CompiledRuleSet) -> std::io::Result<Replay> {
    let known: BTreeSet<String> = set.rules().map(|r| crs_id(r.id).to_owned()).collect();
    let sel = set.select(&RuleFilter::paranoia(4, 4));
    let mut out = Replay::default();
    let mut dirs: Vec<_> = std::fs::read_dir(tests_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let dname = d
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut files: Vec<_> = std::fs::read_dir(&d)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f)?;
            let Ok(doc) = serde_saphyr::from_str::<Value>(&text) else {
                continue;
            };
            let file_rule = doc
                .get("rule_id")
                .map(|v| v.to_string().trim_matches('"').to_owned())
                .unwrap_or_default();
            for t in doc
                .get("tests")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let test_id = t.get("test_id").and_then(Value::as_u64).unwrap_or(0);
                for stage in t
                    .get("stages")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let tally = out.tallies.entry(dname.clone()).or_default();
                    let Some(input) = stage.get("input") else {
                        continue;
                    };
                    let Some(req) = stage_request(input) else {
                        tally.skipped += 1;
                        continue;
                    };
                    let log = stage.get("output").and_then(|o| o.get("log"));
                    let expect: BTreeSet<String> = ids_of(log.and_then(|l| l.get("expect_ids")))
                        .into_iter()
                        .filter(|i| known.contains(i))
                        .collect();
                    let no_expect: BTreeSet<String> =
                        ids_of(log.and_then(|l| l.get("no_expect_ids")))
                            .into_iter()
                            .filter(|i| known.contains(i))
                            .collect();
                    if expect.is_empty() && no_expect.is_empty() {
                        continue;
                    }
                    let segs: Vec<&[u8]> = req.segments.iter().map(Vec::as_slice).collect();
                    let (q, h, c, bn, bt) = (
                        pairs(&req.query),
                        pairs(&req.headers),
                        pairs(&req.cookies),
                        pairs(&req.body_names),
                        pairs(&req.body_text),
                    );
                    let (mf, mh) = (pairs(&req.files), pairs(&req.part_headers));
                    let fields = RequestFields {
                        method: Some(&req.method),
                        path_raw: Some(&req.path),
                        path_normalized: Some(&req.path_decoded),
                        path_segments: &segs,
                        query: &q,
                        headers: &h,
                        cookies: &c,
                        body_raw: req.body_raw.as_deref(),
                        body_names: &bn,
                        body_free_text: &bt,
                        multipart_filenames: &mf,
                        multipart_part_headers: &mh,
                        client_ip: Some(b"198.51.100.7"),
                        query_raw: req.query_raw.as_deref(),
                        uri_raw: Some(&req.uri),
                    };
                    let mut findings = Findings::new();
                    let _ = set.evaluate(
                        &sel,
                        &fields,
                        &mut ScanState::new(),
                        &mut ScanBudget::unlimited(),
                        &mut findings,
                    );
                    let fired: BTreeSet<String> = findings
                        .iter()
                        .filter_map(|x| x.rule.as_deref().map(|r| crs_id(r).to_owned()))
                        .collect();
                    for e in &expect {
                        tally.expected += 1;
                        if fired.contains(e) {
                            tally.hit += 1;
                        } else {
                            out.misses.push((e.clone(), file_rule.clone(), test_id));
                        }
                    }
                    for n in &no_expect {
                        tally.not_expected += 1;
                        if fired.contains(n) {
                            tally.false_hits += 1;
                            out.false_hits.push((n.clone(), file_rule.clone(), test_id));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_parts_become_fields() {
        let mut o = Owned::default();
        let body = b"--b1\nContent-Disposition: form-data; name=\"note\"\n\nhello\n--b1\nContent-Disposition: form-data; name=\"up\"; filename=\"x.php\"\nContent-Type: text/plain\n\n<?php\n--b1--\n";
        assert!(multipart_fields(
            &mut o,
            "multipart/form-data; boundary=b1",
            body
        ));
        assert_eq!(o.body_text, vec![(b"/note".to_vec(), b"hello".to_vec())]);
        assert_eq!(o.files, vec![(b"up".to_vec(), b"x.php".to_vec())]);
        assert!(
            o.part_headers
                .iter()
                .any(|(n, h)| n == b"up" && h == b"content-type: text/plain")
        );
        assert!(!multipart_fields(
            &mut Owned::default(),
            "multipart/form-data",
            body
        ));
    }

    #[test]
    fn form_decoding() {
        assert_eq!(form_decode(b"a+b%20c%2"), b"a b c%2".to_vec());
        assert_eq!(form_decode(b"%zz%41"), b"%zzA".to_vec());
        assert_eq!(form_decode(b"%4"), b"%4".to_vec());
        assert_eq!(form_decode(b"%41"), b"A".to_vec());
    }
}
