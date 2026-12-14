//! Local rate limits through the pipeline (step 3, FW-R28): 429 with `Retry-After`, keys,
//! order before inspection, monitor and shadow modes, the hard-rule context.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BlockContentType, GatewayKind, HardContext, HeaderList, Mode, Phases,
    PluginRegistry, RateLimitIr, RateLimitKey, Reason, RequestHead, RequestId, Step, TxMeta,
    Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{PolicyIr, StaticAction, StaticMatchIr, StaticRuleIr};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

const SQLI: &str = "/search?q=1%27%20or%201%3D1--";

fn limit(name: &str, key: RateLimitKey, requests: u32, period_ms: u64, burst: u32) -> RateLimitIr {
    RateLimitIr {
        name: name.into(),
        key,
        requests,
        period_ms,
        burst,
    }
}

fn policy_with(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let set = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .unwrap()
        .rule_set;
    let mut store = ObjectStore::new();
    let digest = store.add_rule_set(set).unwrap();
    let mut ir = PolicyIr::with_defaults(digest);
    f(&mut ir);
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

fn get(
    policy: &Arc<CompiledPolicy>,
    route: Option<&str>,
    ip: Option<&str>,
    target: &str,
) -> (Verdict, Transaction) {
    let headers = HeaderList::new();
    let head = RequestHead {
        method: b"GET",
        path_and_query: target.as_bytes(),
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: ip.map(|s| s.parse::<IpAddr>().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: true,
    };
    let mut tx = Transaction::new(
        Arc::clone(policy),
        TxMeta {
            request_id: RequestId::parse(b"req-rl").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    if let Some(r) = route {
        tx.set_route_key(r.into());
    }
    let Step::Done(v) = tx.on_request_headers(&head) else {
        panic!("not decided at the headers");
    };
    v.validate().expect("verdict invariants");
    (v, tx)
}

fn header<'v>(v: &'v Verdict, name: &str) -> Option<&'v str> {
    v.block.as_ref()?.headers.iter().find_map(|h| {
        (h.name.as_ref() == name.as_bytes()).then(|| std::str::from_utf8(&h.value).unwrap())
    })
}

#[test]
fn block_with_retry_after_after_the_burst() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("per-client", RateLimitKey::ClientIp, 3, 60_000, 3));
    });
    for i in 0..3 {
        let (v, _) = get(&p, None, Some("198.51.100.1"), "/a");
        assert_eq!(v.action, Action::Allow, "request {i}");
    }
    let (v, tx) = get(&p, None, Some("198.51.100.1"), "/a");
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::RateLimited);
    assert_eq!(v.status, 429);
    let retry: u64 = header(&v, "retry-after").unwrap().parse().unwrap();
    assert!((19..=20).contains(&retry), "retry-after {retry}");
    assert_eq!(tx.detail(), Some("rateLimit.exceeded"));
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no hard context");
    };
    assert_eq!(c.name, "per-client");
    assert_eq!((c.limit, c.burst, c.window_millis), (3, 3, 60_000));
    assert_eq!(c.key, RateLimitKey::ClientIp);
    assert_eq!(c.key_value, None, "the client address is not repeated");
    assert_eq!(c.observed, 4);
    assert_eq!(c.retry_after_seconds, retry);
    assert_eq!(c.scope, "pod");

    let (v, tx) = get(&p, None, Some("198.51.100.2"), "/a");
    assert_eq!(v.action, Action::Allow, "another client is not affected");
    assert!(tx.hard_context().is_none());
}

#[test]
fn rate_limit_runs_before_route_matching_and_signatures() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("one", RateLimitKey::ClientIp, 1, 60_000, 1));
    });
    let (v, _) = get(&p, None, Some("198.51.100.3"), SQLI);
    assert_eq!(
        v.reason,
        Reason::SignatureScore,
        "inspected while under the limit"
    );
    let (v, tx) = get(&p, None, Some("198.51.100.3"), SQLI);
    assert_eq!(v.reason, Reason::RateLimited);
    assert!(tx.findings().is_empty(), "no signature work once limited");
    assert_eq!(tx.operation_id(), None);
}

#[test]
fn protocol_violations_come_first_and_are_not_counted() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("one", RateLimitKey::ClientIp, 1, 60_000, 1));
    });
    let mut headers = HeaderList::new();
    headers.push("content-length", "1");
    headers.push("content-length", "2");
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/a",
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.4".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    for _ in 0..3 {
        let mut tx = Transaction::new(
            Arc::clone(&p),
            TxMeta {
                request_id: RequestId::parse(b"req-rl").unwrap(),
                adapter: AdapterKind::ExtProc,
                gateway: GatewayKind::EnvoyGateway,
                started: Instant::now(),
            },
        );
        let Step::Done(v) = tx.on_request_headers(&head) else {
            panic!("not decided");
        };
        assert_eq!(v.reason, Reason::ProtocolViolation);
    }
    let (v, _) = get(&p, None, Some("198.51.100.4"), "/a");
    assert_eq!(v.action, Action::Allow, "the violations used no token");
}

#[test]
fn static_allow_does_not_skip_rate_limits() {
    let p = policy_with(|ir| {
        ir.static_rules.push(StaticRuleIr {
            name: "partner".into(),
            action: StaticAction::Allow,
            comment: "partner network".into(),
            tags: Vec::new(),
            r#match: StaticMatchIr {
                source_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
                ..StaticMatchIr::default()
            },
        });
        ir.rate_limits
            .push(limit("one", RateLimitKey::ClientIp, 1, 60_000, 1));
    });
    let (v, tx) = get(&p, None, Some("198.51.100.5"), SQLI);
    assert_eq!(v.action, Action::Allow);
    assert!(tx.inspection_skipped());
    let (v, _) = get(&p, None, Some("198.51.100.5"), "/a");
    assert_eq!(v.reason, Reason::RateLimited, "{v:?}");
}

#[test]
fn monitor_and_shadow_modes_only_log() {
    for shadow in [false, true] {
        let p = policy_with(|ir| {
            ir.mode = Mode::Monitor;
            ir.shadow = shadow;
            ir.rate_limits
                .push(limit("one", RateLimitKey::ClientIp, 1, 60_000, 1));
        });
        let (v, _) = get(&p, None, Some("198.51.100.6"), "/a");
        assert_eq!(v.action, Action::Allow);
        let (v, tx) = get(&p, None, Some("198.51.100.6"), "/a");
        assert_eq!(v.action, Action::Log, "shadow {shadow}");
        assert_eq!(v.would_be, Some(Action::Block));
        assert_eq!(v.reason, Reason::RateLimited);
        assert!(
            v.block.is_none(),
            "no 429 and no Retry-After outside enforcement"
        );
        assert!(matches!(tx.hard_context(), Some(HardContext::RateLimit(_))));
    }
}

#[test]
fn ipv6_clients_count_per_64_prefix() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("per-client", RateLimitKey::ClientIp, 2, 60_000, 2));
    });
    assert_eq!(
        get(&p, None, Some("2001:db8:7:1::1"), "/").0.action,
        Action::Allow
    );
    assert_eq!(
        get(&p, None, Some("2001:db8:7:1::2"), "/").0.action,
        Action::Allow
    );
    let (v, _) = get(&p, None, Some("2001:db8:7:1:abcd::3"), "/");
    assert_eq!(
        v.reason,
        Reason::RateLimited,
        "rotating inside the /64 does not escape"
    );
    assert_eq!(
        get(&p, None, Some("2001:db8:7:2::1"), "/").0.action,
        Action::Allow
    );
    get(&p, None, Some("198.51.100.20"), "/");
    get(&p, None, Some("::ffff:198.51.100.20"), "/");
    let (v, _) = get(&p, None, Some("198.51.100.20"), "/");
    assert_eq!(v.reason, Reason::RateLimited, "IPv4-mapped counts as IPv4");
}

#[test]
fn route_keys_count_per_binding() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("per-route", RateLimitKey::Route, 2, 60_000, 2));
        ir.rate_limits.push(limit(
            "per-client-route",
            RateLimitKey::ClientIpAndRoute,
            1,
            60_000,
            1,
        ));
    });
    let a = Some("httproute/shop/a/rule/0");
    let b = Some("httproute/shop/b/rule/0");
    assert_eq!(
        get(&p, a, Some("198.51.100.7"), "/").0.action,
        Action::Allow
    );
    assert_eq!(
        get(&p, b, Some("198.51.100.7"), "/").0.action,
        Action::Allow
    );
    let (v, tx) = get(&p, a, Some("198.51.100.7"), "/");
    assert_eq!(v.reason, Reason::RateLimited);
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no context")
    };
    assert_eq!(c.name, "per-client-route");
    assert_eq!(c.key_value.as_deref(), a);
    assert_eq!(
        get(&p, a, Some("198.51.100.8"), "/").0.action,
        Action::Allow
    );
    let (v, tx) = get(&p, a, Some("198.51.100.9"), "/");
    assert_eq!(v.reason, Reason::RateLimited, "route a used its 2 requests");
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no context")
    };
    assert_eq!(c.name, "per-route");
    assert_eq!(c.key, RateLimitKey::Route);
    assert_eq!(c.key_value.as_deref(), a);
    assert_eq!(
        get(&p, b, Some("198.51.100.9"), "/").0.action,
        Action::Allow
    );
}

#[test]
fn requests_without_a_client_address_share_one_client_key() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("per-client", RateLimitKey::ClientIp, 2, 60_000, 2));
        ir.rate_limits
            .push(limit("per-route", RateLimitKey::Route, 10, 60_000, 10));
    });
    let before = fastwaf_engine::ratelimit::no_client_total();
    for _ in 0..2 {
        assert_eq!(get(&p, None, None, "/").0.action, Action::Allow);
    }
    let (v, tx) = get(&p, None, None, "/");
    assert_eq!(v.reason, Reason::RateLimited);
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no context")
    };
    assert_eq!(c.name, "per-client");
    assert!(fastwaf_engine::ratelimit::no_client_total() >= before + 3);
    assert_eq!(
        get(&p, None, Some("198.51.100.4"), "/").0.action,
        Action::Allow,
        "a known client has its own key"
    );
    let both = policy_with(|ir| {
        ir.rate_limits.push(limit(
            "per-client-route",
            RateLimitKey::ClientIpAndRoute,
            1,
            60_000,
            1,
        ));
    });
    assert_eq!(get(&both, None, None, "/").0.action, Action::Allow);
    assert_eq!(get(&both, None, None, "/").0.reason, Reason::RateLimited);
}

#[test]
fn custom_block_response_keeps_status_and_retry_after() {
    let p = policy_with(|ir| {
        ir.block_response.status = 403;
        ir.block_response.content_type = Some(BlockContentType::Json);
        ir.block_response.body = Some(r#"{"id":"{requestId}","status":{status}}"#.into());
        ir.rate_limits
            .push(limit("one", RateLimitKey::ClientIp, 1, 2_500, 1));
    });
    get(&p, None, Some("2001:db8::1"), "/");
    let (v, _) = get(&p, None, Some("2001:db8::1"), "/");
    assert_eq!(v.status, 429);
    assert_eq!(header(&v, "retry-after"), Some("3"));
    let body = std::str::from_utf8(&v.block.as_ref().unwrap().body).unwrap();
    assert!(body.contains(r#""status":429"#), "{body}");
}

#[test]
fn a_new_snapshot_of_the_same_policy_keeps_counting() {
    let p = policy_with(|ir| {
        ir.rate_limits
            .push(limit("one", RateLimitKey::ClientIp, 1, 60_000, 1));
    });
    assert_eq!(p.limiters.len(), 1);
    get(&p, None, Some("198.51.100.10"), "/");
    let again = Arc::clone(&p);
    assert_eq!(
        get(&again, None, Some("198.51.100.10"), "/").0.reason,
        Reason::RateLimited,
        "state lives in the compiled policy, which an unchanged digest reuses"
    );
}

/// Cost of one limiter check (ignored; run in release):
/// `cargo test --release -p fastwaf-engine --test rate_limits -- --ignored --nocapture`
#[test]
#[ignore]
fn limiter_check_cost() {
    use fastwaf_core::{LimitKey, LimiterBackend};
    use fastwaf_engine::ratelimit::LocalLimiterBackend;
    let backend = LocalLimiterBackend::default();
    let l = backend
        .compile(&limit(
            "x",
            RateLimitKey::ClientIp,
            1_000_000_000,
            1,
            1_000_000_000,
        ))
        .unwrap();
    for keys in [1_u32, 10_000, 60_000] {
        let ips: Vec<IpAddr> = (0..keys)
            .map(|n| std::net::Ipv4Addr::from(0xc633_0000 + n).into())
            .collect();
        let n = 2_000_000_usize;
        let start = Instant::now();
        for i in 0..n {
            let key = LimitKey::client_ip(ips[i % ips.len()]);
            std::hint::black_box(l.check(&key));
        }
        let per = start.elapsed().as_nanos() as f64 / n as f64;
        println!("{keys:>6} keys: {per:.0} ns per check (key built per request)");
    }
}
