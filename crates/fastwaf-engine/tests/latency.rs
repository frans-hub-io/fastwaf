//! Per-request latency of the whole pipeline by input class and rule set: p50, p99 and
//! throughput, plus a digest of the verdict and matched rules so that runs before and after a
//! change can be compared for identical detection results. Ignored by default; run in release:
//!
//! `cargo test --release -p fastwaf-engine --test latency -- --ignored --nocapture`
//!
//! `FASTWAF_LATENCY_FILTER=<substring>` limits the run to matching rows (for example `crs-pl2`
//! or `json-1m`), `FASTWAF_LATENCY_SCALE=<n>` multiplies the iteration counts and
//! `FASTWAF_LATENCY_DISABLE=<id>,<id>` switches rules off (for differential measurements). The
//! `none` rows run with signatures off: parsing, validation and the verdict only.
//! `FASTWAF_LATENCY_RATE_LIMITS=1` adds three local rate limits (`clientIP`, `route`,
//! `clientIPAndRoute`) set high enough never to refuse, to measure their per-request cost.
//!
//! With `--features profile` each row is followed by the most expensive evaluation sections
//! (transform chains, Aho-Corasick scans, regex sets, single rules, detectors) of the timed
//! iterations, from the `fastwaf-rules` timing instrumentation.
//!
//! Numbers depend on the machine and on what else runs on it; compare rows of one run, or runs
//! on the same idle machine, not absolute values across machines.
//!
//! The harness uses the shipped binary's global allocator (mimalloc), so its numbers match the
//! data plane's.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, RequestHead,
    RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::PolicyIr;
use fastwaf_rules::crs::load_crs_v4_31_0;
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const WORDS: &[&str] = &[
    "order", "delivery", "please", "leave", "the", "parcel", "at", "front", "door", "thanks",
    "customer", "notes", "weekend", "address", "second", "floor", "ring", "bell", "twice", "and",
    "or", "not", "from", "where", "select", "café", "crème", "naïve",
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize
    }

    fn words(&mut self, n: usize) -> String {
        let mut out = String::new();
        for i in 0..n {
            if i > 0 {
                out.push(if self.next().is_multiple_of(11) {
                    ','
                } else {
                    ' '
                });
                if out.ends_with(',') {
                    out.push(' ');
                }
            }
            out.push_str(WORDS[self.next() % WORDS.len()]);
        }
        out
    }
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

/// A JSON document of about `target` bytes: many objects with short scalar and string fields,
/// and a long free-text field (1-3 KiB) in about one object in fifty.
fn json_body(target: usize) -> Vec<u8> {
    let mut rng = Rng(0x5eed);
    let mut out = String::from("{\"items\":[");
    let mut i = 0usize;
    while out.len() < target {
        if i > 0 {
            out.push(',');
        }
        let note_words = 3 + rng.next() % 10;
        let note = rng.words(note_words);
        let long = if i % 50 == 7 {
            let n = 150 + rng.next() % 300;
            format!(",\"description\":{}", json_string(&rng.words(n)))
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{{\"id\":{i},\"uuid\":\"{:08x}-4e29-41d4-a716-{:012x}\",\"sku\":\"SKU-{i:06}\",\
             \"name\":{},\"email\":\"user{i}@example.com\",\"price\":{}.{:02},\"qty\":{},\
             \"gift\":{},\"created\":\"2026-12-{:02}T10:{:02}:00Z\",\"tags\":[\"red\",\"sale\"],\
             \"note\":{}{long}}}",
            rng.next(),
            rng.next(),
            json_string(&format!("item {i} {}", rng.words(2))),
            rng.next() % 500,
            rng.next() % 100,
            rng.next() % 9 + 1,
            i.is_multiple_of(2),
            i % 28 + 1,
            i % 60,
            json_string(&note),
        ));
        i += 1;
    }
    out.push_str("]}");
    out.into_bytes()
}

fn form_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// An urlencoded form of about 60 KB: 300 short fields and one long free-text field.
fn form_body() -> Vec<u8> {
    let mut rng = Rng(0xf0f0);
    let mut parts = Vec::new();
    for i in 0..300 {
        let n = 1 + rng.next() % 4;
        parts.push(format!("field{i}={}", form_value(&rng.words(n))));
    }
    let mut out = parts.join("&");
    let mut text = String::new();
    while out.len() + text.len() < 60_000 {
        text.push_str(&rng.words(20));
        text.push_str(".\n");
    }
    out.push_str("&message=");
    out.push_str(&form_value(&text));
    out.into_bytes()
}

/// A multipart body with eight text parts of 64 bytes to 8 KiB.
fn multipart_body() -> Vec<u8> {
    let mut rng = Rng(0xabcd);
    let mut out = String::new();
    for (i, size) in [64usize, 128, 256, 512, 1024, 2048, 4096, 8192]
        .into_iter()
        .enumerate()
    {
        let mut text = String::new();
        while text.len() < size {
            text.push_str(&rng.words(10));
            text.push('\n');
        }
        out.push_str(&format!(
            "--XyZbound\r\nContent-Disposition: form-data; name=\"part{i}\"\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"
        ));
    }
    out.push_str("--XyZbound--\r\n");
    out.into_bytes()
}

#[derive(Clone, Copy)]
enum Rules {
    None,
    Base,
    Crs,
}

fn policy(rules: Rules, pl: u8) -> Arc<CompiledPolicy> {
    let set = match rules {
        Rules::None | Rules::Base => {
            load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
                .unwrap()
                .rule_set
        }
        Rules::Crs => load_crs_v4_31_0().expect("crs loads").rule_set,
    };
    let mut store = ObjectStore::new();
    let digest = store.add_rule_set(set).unwrap();
    let mut ir = PolicyIr::with_defaults(digest);
    ir.signatures.detection_pl = pl;
    ir.signatures.blocking_pl = pl;
    ir.body.max_body_bytes = 2 * 1024 * 1024;
    ir.timeouts.request_cpu_budget_ms = 60_000;
    ir.signatures.enabled = !matches!(rules, Rules::None);
    ir.signatures.disabled_rules = std::env::var("FASTWAF_LATENCY_DISABLE")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if std::env::var_os("FASTWAF_LATENCY_RATE_LIMITS").is_some() {
        for (name, key) in [
            ("per-client", fastwaf_core::RateLimitKey::ClientIp),
            ("per-route", fastwaf_core::RateLimitKey::Route),
            (
                "per-client-route",
                fastwaf_core::RateLimitKey::ClientIpAndRoute,
            ),
        ] {
            ir.rate_limits.push(fastwaf_core::RateLimitIr {
                name: name.into(),
                key,
                requests: 1_000_000_000,
                period_ms: 1,
                burst: 1_000_000_000,
            });
        }
    }
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
    )
}

struct Input {
    name: &'static str,
    method: &'static [u8],
    path: &'static [u8],
    content_type: Option<&'static str>,
    body: Vec<u8>,
    iterations: usize,
}

fn browser_headers(h: &mut HeaderList) {
    h.push(
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    );
    h.push(
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    );
    h.push("accept-language", "en-US,en;q=0.5");
    h.push("accept-encoding", "gzip, deflate, br, zstd");
    h.push(
        "referer",
        "https://shop.example.com/catalog?page=2&sort=price-asc",
    );
    h.push(
        "cookie",
        "session=k3vq7m2h5xw4n6p7r2t5y7z3ab; theme=dark; consent=analytics%3D0%2Cads%3D0",
    );
    h.push("x-request-id", "4bf92f3577b34da6a3ce929d0e0e4736");
}

fn run(p: &Arc<CompiledPolicy>, input: &Input) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    browser_headers(&mut headers);
    if let Some(ct) = input.content_type {
        headers.push("content-type", ct);
        headers.push("content-length", input.body.len().to_string());
    }
    let head = RequestHead {
        method: input.method,
        path_and_query: input.path,
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.7".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: input.content_type.is_none(),
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"bench").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    tx.set_route_key(Arc::from("httproute/shop/catalog/rule/0"));
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: &input.body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict for {}", input.name);
    };
    (v, tx)
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn fnv(h: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(h, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(1_099_511_628_211)
    })
}

fn inputs(scale: usize) -> Vec<Input> {
    let n = |base: usize| (base * scale).max(5);
    vec![
        Input {
            name: "get-headers",
            method: b"GET",
            path: b"/catalog/shoes?q=running+shoes&page=2&sort=price-asc",
            content_type: None,
            body: Vec::new(),
            iterations: n(3000),
        },
        Input {
            name: "json-4k",
            method: b"POST",
            path: b"/api/orders",
            content_type: Some("application/json"),
            body: json_body(4 * 1024),
            iterations: n(1000),
        },
        Input {
            name: "json-64k",
            method: b"POST",
            path: b"/api/orders",
            content_type: Some("application/json"),
            body: json_body(64 * 1024),
            iterations: n(150),
        },
        Input {
            name: "json-1m",
            method: b"POST",
            path: b"/api/orders",
            content_type: Some("application/json"),
            body: json_body(1024 * 1024),
            iterations: n(12),
        },
        Input {
            name: "form-60k",
            method: b"POST",
            path: b"/comments",
            content_type: Some("application/x-www-form-urlencoded"),
            body: form_body(),
            iterations: n(150),
        },
        Input {
            name: "multipart-text",
            method: b"POST",
            path: b"/upload",
            content_type: Some("multipart/form-data; boundary=XyZbound"),
            body: multipart_body(),
            iterations: n(300),
        },
    ]
}

#[test]
#[ignore]
fn latency_by_input_class() {
    let filter = std::env::var("FASTWAF_LATENCY_FILTER").unwrap_or_default();
    let scale: usize = std::env::var("FASTWAF_LATENCY_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let inputs = inputs(scale);
    println!(
        "{:<10} {:<15} {:>9} {:>10} {:>10} {:>10} {:>9}  verdict / digest",
        "rules", "input", "bytes", "p50 us", "p99 us", "mean us", "MiB/s"
    );
    for (label, rules, pl) in [
        ("none", Rules::None, 1),
        ("base-pl1", Rules::Base, 1),
        ("base-pl2", Rules::Base, 2),
        ("crs-pl1", Rules::Crs, 1),
        ("crs-pl2", Rules::Crs, 2),
        ("crs-pl4", Rules::Crs, 4),
    ] {
        if !filter.is_empty()
            && !label.contains(&filter)
            && !inputs.iter().any(|i| i.name.contains(&filter))
        {
            continue;
        }
        let p = policy(rules, pl);
        for input in &inputs {
            let row = format!("{label} {}", input.name);
            if !filter.is_empty() && !row.contains(&filter) {
                continue;
            }
            let (v, tx) = run(&p, input);
            let mut ids: Vec<&str> = tx
                .findings()
                .iter()
                .filter_map(|f| f.rule.as_deref())
                .collect();
            ids.sort_unstable();
            let digest = fnv(
                fnv(
                    1_469_598_103_934_665_603,
                    format!("{:?}", v.action).as_bytes(),
                ),
                ids.join(",").as_bytes(),
            );
            for _ in 0..input.iterations.div_ceil(10) {
                run(&p, input);
            }
            #[cfg(feature = "profile")]
            fastwaf_rules::profile::take();
            let mut times = Vec::with_capacity(input.iterations);
            let total = Instant::now();
            for _ in 0..input.iterations {
                let start = Instant::now();
                std::hint::black_box(run(&p, input));
                times.push(start.elapsed());
            }
            let secs = total.elapsed().as_secs_f64();
            times.sort_unstable();
            let mean = secs / input.iterations as f64;
            let mib = (input.body.len().max(1) * input.iterations) as f64 / (1024.0 * 1024.0);
            println!(
                "{:<10} {:<15} {:>9} {:>10.1} {:>10.1} {:>10.1} {:>9.1}  {:?} {} rules {:016x}",
                label,
                input.name,
                input.body.len(),
                percentile(&times, 0.5).as_secs_f64() * 1e6,
                percentile(&times, 0.99).as_secs_f64() * 1e6,
                mean * 1e6,
                if input.body.is_empty() {
                    0.0
                } else {
                    mib / secs
                },
                v.action,
                ids.len(),
                digest,
            );
            if ids.len() <= 12 && !ids.is_empty() {
                println!("{:<27} matched: {}", "", ids.join(" "));
            }
            #[cfg(feature = "profile")]
            for (label, total, calls) in fastwaf_rules::profile::take().into_iter().take(14) {
                println!(
                    "{:<27} {:>10.1} us/req {:>9} calls/req  {label}",
                    "",
                    total.as_secs_f64() * 1e6 / input.iterations as f64,
                    calls / input.iterations as u64,
                );
            }
        }
    }
}

fn run_with(p: &Arc<CompiledPolicy>, input: &Input, meta: bool) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    browser_headers(&mut headers);
    if let Some(ct) = input.content_type {
        headers.push("content-type", ct);
        headers.push("content-length", input.body.len().to_string());
    }
    let head = RequestHead {
        method: input.method,
        path_and_query: input.path,
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.7".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: input.content_type.is_none(),
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"bench").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    tx.set_match_metadata(meta);
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: &input.body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict for {}", input.name);
    };
    (v, tx)
}

/// Cost of event detail v2 (contract §15.12) on recorded requests: match metadata on the
/// findings (on vs off, interleaved), and the post-verdict extraction (trace, hard context,
/// body names, rule sets) per event, against the request's own p50. Run in release:
///
/// `cargo test --release -p fastwaf-engine --test latency event_detail -- --ignored --nocapture`
#[test]
#[ignore]
fn event_detail_overhead() {
    let mut json = json_body(4 * 1024);
    let at = json.len() / 2;
    let attack = br#"{"comment": "great <script>alert(1)</script> 1' OR '1'='1 -- x"}, "#;
    let insert = json[at..]
        .iter()
        .position(|b| *b == b'{')
        .map_or(at, |i| at + i);
    json.splice(insert..insert, attack.iter().copied());
    let inputs = [
        Input {
            name: "get-sqli-xss",
            method: b"GET",
            path: b"/search?q=1%27%20OR%20%271%27%3D%271--&x=%3Cscript%3Ealert(1)%3C/script%3E",
            content_type: None,
            body: Vec::new(),
            iterations: 4000,
        },
        Input {
            name: "json-4k-attack",
            method: b"POST",
            path: b"/api/orders",
            content_type: Some("application/json"),
            body: json,
            iterations: 1500,
        },
        Input {
            name: "get-headers",
            method: b"GET",
            path: b"/catalog/items?page=2",
            content_type: None,
            body: Vec::new(),
            iterations: 4000,
        },
    ];
    println!(
        "{:<10} {:<16} {:>9} {:>9} {:>8} {:>10} {:>8}  findings",
        "rules", "input", "off p50", "on p50", "delta %", "extract us", "extr %"
    );
    for (label, rules, pl) in [("base-pl1", Rules::Base, 1), ("crs-pl1", Rules::Crs, 1)] {
        let p = policy(rules, pl);
        for input in &inputs {
            for _ in 0..50 {
                run_with(&p, input, true);
                run_with(&p, input, false);
            }
            let mut off = Vec::with_capacity(input.iterations);
            let mut on = Vec::with_capacity(input.iterations);
            let mut extract = Vec::with_capacity(input.iterations);
            let mut findings = 0;
            for i in 0..input.iterations {
                let order = if i % 2 == 0 {
                    [false, true]
                } else {
                    [true, false]
                };
                for meta in order {
                    let t = Instant::now();
                    let (_, tx) = std::hint::black_box(run_with(&p, input, meta));
                    let d = t.elapsed();
                    if meta {
                        on.push(d);
                        findings = tx.findings().len();
                        let t = Instant::now();
                        std::hint::black_box((
                            tx.decision_trace(),
                            tx.hard_context(),
                            tx.rule_sets(),
                        ));
                        std::hint::black_box(tx.body_names(64, 128));
                        extract.push(t.elapsed());
                    } else {
                        off.push(d);
                    }
                }
            }
            off.sort();
            on.sort();
            extract.sort();
            let (a, b, x) = (
                percentile(&off, 0.5).as_secs_f64() * 1e6,
                percentile(&on, 0.5).as_secs_f64() * 1e6,
                percentile(&extract, 0.5).as_secs_f64() * 1e6,
            );
            println!(
                "{:<10} {:<16} {:>9.1} {:>9.1} {:>8.2} {:>10.2} {:>8.2}  {}",
                label,
                input.name,
                a,
                b,
                (b - a) / a * 100.0,
                x,
                x / b * 100.0,
                findings
            );
        }
    }
}
