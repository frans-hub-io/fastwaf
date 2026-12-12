//! Throughput and linear-time sanity checks on 1 MiB inputs.
//!
//! Run with `cargo test --release --test throughput -- --nocapture` to see
//! MB/s. The bounds are generous so the tests stay stable on slow or busy
//! machines and in debug builds; they catch quadratic behaviour and stack
//! exhaustion, not small regressions.

use std::time::{Duration, Instant};

use fastwaf_libinjection::{detect_sqli, detect_xss};

const MIB: usize = 1024 * 1024;

/// Benign mixed traffic (form fields, URLs, HTML, JSON, prose, random
/// alphanumerics), so neither detector stops early on a match.
fn mixed_input(len: usize) -> Vec<u8> {
    let fragments: [&[u8]; 6] = [
        b"name=John+Smith&city=Springfield&comment=Great service, thanks! ",
        b"q=shoes size 42 and colour red ",
        b"https://example.com/search?q=rust+waf&page=2 ",
        b"<p>Hello <b>world</b>, see <a href=\"https://example.com/\">example</a></p> ",
        b"{\"id\": 42, \"tags\": [\"a\", \"b\"], \"note\": \"fine\"} ",
        b"The quick brown fox jumps over the lazy dog. ",
    ];
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ";
    let mut out = Vec::with_capacity(len + 128);
    let mut seed: u32 = 0x1234_5678;
    let mut next = || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) as usize
    };
    while out.len() < len {
        let pick = next();
        if pick % 4 == 0 {
            for _ in 0..24 {
                out.push(ALNUM[next() % ALNUM.len()]);
            }
        } else {
            out.extend_from_slice(fragments[pick % fragments.len()]);
        }
    }
    out.truncate(len);
    out
}

fn repeated(pattern: &[u8], len: usize) -> Vec<u8> {
    pattern.iter().copied().cycle().take(len).collect()
}

fn time_both(input: &[u8]) -> Duration {
    let start = Instant::now();
    let sqli = detect_sqli(input);
    let xss = detect_xss(input);
    let elapsed = start.elapsed();
    std::hint::black_box((sqli, xss));
    elapsed
}

fn limit() -> Duration {
    if cfg!(debug_assertions) {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    }
}

fn mbps(len: usize, elapsed: Duration) -> f64 {
    len as f64 / 1e6 / elapsed.as_secs_f64().max(1e-9)
}

#[test]
fn one_mib_mixed_input_throughput() {
    let input = mixed_input(MIB);
    assert!(
        detect_sqli(&input).is_none(),
        "benign input flagged as SQLi"
    );
    assert!(!detect_xss(&input), "benign input flagged as XSS");

    let start = Instant::now();
    std::hint::black_box(detect_sqli(&input));
    let t_sqli = start.elapsed();
    let start = Instant::now();
    std::hint::black_box(detect_xss(&input));
    let t_xss = start.elapsed();
    println!(
        "1 MiB benign mixed input as one value: detect_sqli {:.2} ms ({:.0} MB/s), \
         detect_xss {:.2} ms ({:.1} MB/s)",
        t_sqli.as_secs_f64() * 1e3,
        mbps(input.len(), t_sqli),
        t_xss.as_secs_f64() * 1e3,
        mbps(input.len(), t_xss)
    );

    let mut chunks = 0usize;
    let start = Instant::now();
    for chunk in input.chunks(256) {
        std::hint::black_box((detect_sqli(chunk), detect_xss(chunk)));
        chunks += 1;
    }
    let chunked = start.elapsed();
    println!(
        "1 MiB as {chunks} fields of 256 B: detect_sqli + detect_xss {:.2} ms ({:.1} MB/s)",
        chunked.as_secs_f64() * 1e3,
        mbps(input.len(), chunked)
    );
    assert!(t_sqli + t_xss < limit(), "1 MiB took {:?}", t_sqli + t_xss);
    assert!(chunked < limit(), "1 MiB in fields took {chunked:?}");
}

#[test]
fn pathological_inputs_stay_linear() {
    let patterns: [&[u8]; 14] = [
        b"</>", b"<a/", b"<!--", b"<\x00", b"'", b"\\'", b"\\\\\\'", b"$a$", b"$abc$ab", b"/*",
        b"1+", b"((((", b"&#x", b"a=\"\" ",
    ];
    for pattern in patterns {
        let small = repeated(pattern, MIB / 4);
        let large = repeated(pattern, MIB);
        let t_small = time_both(&small);
        let t_large = time_both(&large);
        println!(
            "pattern {:?}: 256 KiB {:.2} ms, 1 MiB {:.2} ms",
            String::from_utf8_lossy(pattern),
            t_small.as_secs_f64() * 1e3,
            t_large.as_secs_f64() * 1e3
        );
        assert!(t_large < limit(), "pattern {pattern:?} took {t_large:?}");
    }
}
