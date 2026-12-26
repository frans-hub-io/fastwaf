//! `decide` latency with 1,000 topic rules (contract §4.2 target: p99 ≤ 5 µs).
//!
//! `cargo test --release -p fastwaf-gw-model --lib -- --ignored bench_decide --nocapture`

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use super::*;
use crate::ir::{AuditIr, ClientRulesIr, MqttRateLimitIr, TopicRuleIr};

fn rules(n: usize) -> Vec<TopicRuleIr> {
    (0..n)
        .map(|i| {
            let (action, ops, topic) = match i % 4 {
                0 => (
                    PolicyAction::Allow,
                    vec![TopicOperation::Publish, TopicOperation::Subscribe],
                    format!("tenant{i}/devices/%c/#"),
                ),
                1 => (
                    PolicyAction::Allow,
                    vec![TopicOperation::Deliver, TopicOperation::Subscribe],
                    format!("tenant{i}/devices/+/telemetry"),
                ),
                2 => (
                    PolicyAction::Deny,
                    vec![
                        TopicOperation::Publish,
                        TopicOperation::Subscribe,
                        TopicOperation::Deliver,
                    ],
                    format!("tenant{i}/admin/#"),
                ),
                _ => (
                    PolicyAction::Allow,
                    vec![TopicOperation::Publish, TopicOperation::Will],
                    format!("tenant{i}/status/+"),
                ),
            };
            TopicRuleIr {
                name: format!("r{i}"),
                action,
                operations: ops,
                topics: vec![topic],
                clients: None,
            }
        })
        .collect()
}

fn percentiles(mut ns: Vec<u64>) -> (u64, u64, u64) {
    ns.sort_unstable();
    let at = |p: f64| ns[((ns.len() as f64 * p) as usize).min(ns.len() - 1)];
    (at(0.50), at(0.99), at(0.999))
}

#[test]
#[ignore = "benchmark; run in release with --ignored"]
fn bench_decide() {
    let ir = MqttPolicyIr {
        default: PolicyAction::Deny,
        clients: ClientRulesIr {
            allow_ids: vec!["dev*".into()],
            deny_ids: vec!["dev-banned".into()],
            allow_usernames: vec![],
            deny_usernames: vec![],
        },
        rules: rules(1000),
        max_qos: 2,
        allow_retain: true,
        rate_limits: vec![MqttRateLimitIr {
            name: "per-client".into(),
            key: MqttRateKey::ClientId,
            requests: 1_000_000,
            period_ms: 1000,
            burst: 1_000_000,
        }],
        audit: AuditIr::default(),
        identity: None,
    };
    let t = Instant::now();
    let policy = compile_mqtt_policy(&ir).unwrap();
    println!("compile 1000 rules: {:?}", t.elapsed());
    let clients: Vec<String> = (0..64).map(|i| format!("dev{i}")).collect();
    let topics: Vec<String> = (0..997)
        .map(|i| match i % 3 {
            0 => format!("tenant{}/devices/dev{}/x", (i * 4) % 1000, i % 64),
            1 => format!(
                "tenant{}/devices/dev{}/telemetry",
                (i * 4 + 1) % 1000,
                i % 64
            ),
            _ => format!("tenant{}/admin/cfg", (i * 4 + 2) % 1000),
        })
        .collect();
    let cases: [(&str, Operation, Option<&str>); 7] = [
        ("publish", Operation::Publish, None),
        ("deliver", Operation::Deliver, None),
        ("subscribe exact", Operation::Subscribe, None),
        (
            "subscribe tenant/#",
            Operation::Subscribe,
            Some("tenant5/#"),
        ),
        ("subscribe #", Operation::Subscribe, Some("#")),
        ("subscribe +/#", Operation::Subscribe, Some("+/#")),
        (
            "subscribe +/devices/+",
            Operation::Subscribe,
            Some("+/devices/+"),
        ),
    ];
    for (name, op, fixed) in cases {
        let n = 200_000;
        let mut ns = Vec::with_capacity(n);
        let mut allowed = 0usize;
        for i in 0..n {
            let k = i % topics.len();
            let client = clients[k % clients.len()].as_str();
            let topic = fixed.unwrap_or(topics[k].as_str());
            let conn = ConnCtx {
                listener: ListenerId(1),
                route: RouteId(1),
                source: IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 200) as u8)),
                tls_peer_sans: &[],
                client_id: Some(client),
                username: None,
                authenticated: true,
                peer_cert: None,
            };
            let msg = MessageCtx {
                op,
                topic,
                qos: 1,
                retain: false,
                payload_len: 256,
            };
            let t = Instant::now();
            let d = policy.decide(&conn, &msg, (i / 1000) as u64);
            ns.push(t.elapsed().as_nanos() as u64);
            allowed += usize::from(d == Decision::Allow);
        }
        let (p50, p99, p999) = percentiles(ns);
        println!(
            "decide {name:<20} p50 {p50:>6} ns  p99 {p99:>6} ns  p99.9 {p999:>6} ns  allowed {:.0}%",
            allowed as f64 * 100.0 / n as f64
        );
    }
}
