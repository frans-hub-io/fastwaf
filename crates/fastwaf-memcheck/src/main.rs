//! Memory per compiled policy and per in-flight request, measured with a counting allocator.
//!
//! `cargo run --release -p fastwaf-memcheck`
//!
//! The example wraps mimalloc (the shipped binary's allocator) and counts live and peak
//! allocated bytes. It reports:
//!
//! - the rule sets held by the object store and their compiled form (shared by digest);
//! - the memory of one more compiled policy over the shared rule set, with and without an
//!   OpenAPI document (the Petstore fixture, and a generated document with 200 operations);
//! - the memory a request holds while it is in flight: bytes retained and peak bytes of the
//!   engine for a headers-only request and for buffered bodies of 4 KiB to 1 MiB.
//!
//! The figures are bytes of heap allocated by the engine; resident set size is higher by the
//! allocator's own overhead and fragmentation. `FASTWAF_MEMORY_POLICIES=<n>` sets the number of
//! policies (default 100).

use std::alloc::{GlobalAlloc, Layout};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use fastwaf_core::{
    AdapterKind, BodyChunk, GatewayKind, HeaderList, Phases, PluginRegistry, RequestHead,
    RequestId, Step, TxMeta,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{ApiModel, PolicyIr};
use fastwaf_openapi::{ImportOptions, import};
use fastwaf_rules::crs::load_crs_v4_31_0;
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add(n: usize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc(layout) };
        if !p.is_null() {
            add(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) };
        if !p.is_null() {
            add(layout.size());
        }
        p
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                add(new_size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

fn reset_peak() {
    PEAK.store(live(), Ordering::Relaxed);
}

fn mib(n: usize) -> f64 {
    n as f64 / (1024.0 * 1024.0)
}

fn kib(n: usize) -> f64 {
    n as f64 / 1024.0
}

const PETSTORE: &str = include_str!("../../fastwaf-openapi/tests/fixtures/petstore-3.1.yaml");

fn generated_spec(operations: usize) -> String {
    let mut out = String::from(
        "openapi: 3.1.0\ninfo: {title: generated, version: \"1\"}\nservers: [{url: \"https://api.example.com/v1\"}]\npaths:\n",
    );
    for i in 0..operations {
        out.push_str(&format!(
            "  /resource{i}/{{id}}:\n    parameters:\n      - {{name: id, in: path, required: true, schema: {{type: string, maxLength: 36}}}}\n    post:\n      operationId: update{i}\n      parameters:\n        - {{name: q, in: query, schema: {{type: string, maxLength: 64}}}}\n      requestBody:\n        required: true\n        content:\n          application/json:\n            schema:\n              type: object\n              required: [name]\n              properties:\n                name: {{type: string, maxLength: 128}}\n                email: {{type: string, format: email}}\n                count: {{type: integer, minimum: 0, maximum: 1000}}\n                tags: {{type: array, maxItems: 16, items: {{type: string, maxLength: 32}}}}\n                address:\n                  type: object\n                  properties:\n                    street: {{type: string, maxLength: 128}}\n                    city: {{type: string, maxLength: 64}}\n                    zip: {{type: string, pattern: \"^[0-9]{{5}}$\"}}\n"
        ));
    }
    out
}

fn api_model(spec: &str, name: &str) -> ApiModel {
    let imported = import(spec.as_bytes(), &ImportOptions::new(name)).expect("spec imports");
    ApiModel {
        specs: vec![imported.spec],
    }
}

fn compile(ir: &PolicyIr, store: &ObjectStore) -> Arc<CompiledPolicy> {
    Arc::new(
        compile_policy(ir, store, &PluginRegistry::new(), &CompileLimits::default())
            .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
    )
}

fn body_json(target: usize) -> Vec<u8> {
    let mut out = String::from("{\"items\":[");
    let mut i = 0usize;
    while out.len() < target {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":{i},\"sku\":\"SKU-{i:06}\",\"name\":\"item {i} blue\",\"email\":\"user{i}@example.com\",\"note\":\"leave the parcel at the front door\"}}"
        ));
        i += 1;
    }
    out.push_str("]}");
    out.into_bytes()
}

fn body_form(target: usize) -> Vec<u8> {
    let mut out = String::new();
    let mut i = 0usize;
    while out.len() < target {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&format!("field{i}=value+{i}+blue+shoes+size+42"));
        i += 1;
    }
    out.into_bytes()
}

struct InFlight {
    retained: usize,
    peak: usize,
}

fn in_flight(policy: &Arc<CompiledPolicy>, content_type: &'static str, body: &[u8]) -> InFlight {
    let mut headers = HeaderList::new();
    headers.push(
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    );
    headers.push(
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    );
    headers.push("accept-language", "en-US,en;q=0.5");
    headers.push("accept-encoding", "gzip, deflate, br, zstd");
    headers.push(
        "referer",
        "https://shop.example.com/catalog?page=2&sort=price-asc",
    );
    headers.push("cookie", "session=k3vq7m2h5xw4n6p7r2t5y7z3ab; theme=dark");
    if !body.is_empty() {
        headers.push("content-type", content_type);
        headers.push("content-length", body.len().to_string());
    }
    let head = RequestHead {
        method: if body.is_empty() { b"GET" } else { b"POST" },
        path_and_query: if body.is_empty() {
            b"/catalog/shoes?q=running+shoes&page=2"
        } else {
            b"/api/orders"
        },
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.7".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_empty(),
    };
    let before = live();
    reset_peak();
    let mut tx = Transaction::new(
        policy.clone(),
        TxMeta {
            request_id: RequestId::parse(b"memory").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    tx.set_route_key(Arc::from("httproute/shop/catalog/rule/0"));
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    assert!(matches!(step, Step::Done(_)), "request reaches a verdict");
    let retained = live() - before;
    let peak = PEAK.load(Ordering::Relaxed) - before;
    drop(tx);
    InFlight { retained, peak }
}

fn main() {
    let policies: usize = std::env::var("FASTWAF_MEMORY_POLICIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);

    let start = live();
    let mut store = ObjectStore::new();
    let crs = load_crs_v4_31_0().expect("crs loads").rule_set;
    let crs_rules = crs.rules.len();
    let crs_digest = store.add_rule_set(crs).unwrap();
    let after_crs_ir = live();
    println!(
        "CRS rule set: {crs_rules} rules, source form {:.2} MiB",
        mib(after_crs_ir - start)
    );

    let base = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .unwrap()
        .rule_set;
    let base_digest = store.add_rule_set(base).unwrap();

    let mut ir = PolicyIr::with_defaults(crs_digest);
    ir.signatures.detection_pl = 1;
    ir.signatures.blocking_pl = 1;
    let before = live();
    let first = compile(&ir, &store);
    println!(
        "first CRS policy (compiles the shared rule set): {:.2} MiB",
        mib(live() - before)
    );

    let mut kept = vec![first.clone()];
    let before = live();
    for i in 0..policies {
        let mut p = ir.clone();
        p.body.max_body_bytes = 1024 * 1024 + 1024 * (i as u64 + 1);
        kept.push(compile(&p, &store));
    }
    println!(
        "{policies} more CRS policies, same rule set, no OpenAPI: {:.1} KiB each ({:.2} MiB total)",
        kib((live() - before) / policies),
        mib(live() - before)
    );
    kept.clear();

    let mut base_ir = PolicyIr::with_defaults(base_digest);
    base_ir.signatures.detection_pl = 1;
    base_ir.signatures.blocking_pl = 1;
    let before = live();
    let base_policy = compile(&base_ir, &store);
    println!(
        "first base-rules policy (compiles the base rule set): {:.2} MiB",
        mib(live() - before)
    );
    drop(base_policy);

    for (label, spec) in [
        ("Petstore (3.5 KB, 3 operations)", PETSTORE.to_owned()),
        (
            "generated, 200 operations (about 200 KB)",
            generated_spec(200),
        ),
    ] {
        let spec_len = spec.len();
        let before = live();
        let digest = store.add_api_model(api_model(&spec, "memory")).unwrap();
        let model_bytes = live() - before;
        let mut p = ir.clone();
        p.api = Some(digest);
        let before = live();
        let first = compile(&p, &store);
        let first_bytes = live() - before;
        let mut more = vec![first];
        let before = live();
        for i in 0..policies {
            let mut q = p.clone();
            q.body.max_body_bytes = 1024 * 1024 + 1024 * (i as u64 + 1);
            more.push(compile(&q, &store));
        }
        println!(
            "OpenAPI {label}: document {spec_len} bytes, imported model {:.1} KiB, first policy {:.1} KiB, {policies} more policies sharing the model {:.1} KiB each",
            kib(model_bytes),
            kib(first_bytes),
            kib((live() - before) / policies)
        );
        drop(more);
    }

    let policy = compile(&ir, &store);
    let fixed = std::mem::size_of::<Transaction>();
    println!("size_of::<Transaction>() = {fixed} bytes");
    println!(
        "in-flight request, CRS paranoia 1 (retained after the verdict / peak during evaluation):"
    );
    for (kind, content_type) in [
        ("headers only", ""),
        ("JSON", "application/json"),
        ("urlencoded form", "application/x-www-form-urlencoded"),
    ] {
        for size in [0usize, 4 * 1024, 64 * 1024, 256 * 1024, 1000 * 1000] {
            if (size == 0) != content_type.is_empty() {
                continue;
            }
            let body = match content_type {
                "" => Vec::new(),
                "application/json" => body_json(size),
                _ => body_form(size),
            };
            let _warm = in_flight(&policy, content_type, &body);
            let r = in_flight(&policy, content_type, &body);
            println!(
                "  {kind:>16}: body {:>8} B  retained {:>9} B  peak {:>9} B  peak/body {:.2}",
                body.len(),
                r.retained,
                r.peak,
                if body.is_empty() {
                    0.0
                } else {
                    r.peak as f64 / body.len() as f64
                }
            );
        }
    }
}
