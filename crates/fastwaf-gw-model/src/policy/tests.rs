use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use fastwaf_snapshot::ObjectKind;

use super::*;
use crate::builder::SnapshotBuilder;
use crate::ir::*;
use crate::store::{CompiledListener, CompiledRoute, GatewayStore};

fn rule(name: &str, action: PolicyAction, ops: &[TopicOperation], topics: &[&str]) -> TopicRuleIr {
    TopicRuleIr {
        name: name.into(),
        action,
        operations: ops.to_vec(),
        topics: topics.iter().map(|t| (*t).to_owned()).collect(),
        clients: None,
    }
}

fn policy(default: PolicyAction, rules: Vec<TopicRuleIr>) -> MqttPolicyIr {
    MqttPolicyIr {
        default,
        clients: ClientRulesIr::default(),
        rules,
        max_qos: 2,
        allow_retain: true,
        rate_limits: Vec::new(),
        audit: AuditIr::default(),
        identity: None,
    }
}

const ALL: &[TopicOperation] = &[
    TopicOperation::Publish,
    TopicOperation::Subscribe,
    TopicOperation::Deliver,
    TopicOperation::Will,
];

fn conn<'a>(client: Option<&'a str>, user: Option<&'a str>) -> ConnCtx<'a> {
    ConnCtx {
        listener: ListenerId(1),
        route: RouteId(1),
        source: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        tls_peer_sans: &[],
        client_id: client,
        username: user,
        authenticated: true,
        peer_cert: None,
    }
}

fn msg(op: Operation, topic: &str) -> MessageCtx<'_> {
    MessageCtx {
        op,
        topic,
        qos: 1,
        retain: false,
        payload_len: 10,
    }
}

fn allowed(p: &CompiledMqttPolicy, op: Operation, topic: &str) -> bool {
    p.decide(&conn(Some("dev1"), Some("alice")), &msg(op, topic), 0) == Decision::Allow
}

/// MQTT §4.7.1 and [MQTT-4.7.2-1] examples for topic names, with an allow-list policy.
#[test]
fn topic_name_matching_mqtt_4_7() {
    let cases: &[(&str, &str, bool)] = &[
        ("sport/tennis/player1/#", "sport/tennis/player1", true),
        (
            "sport/tennis/player1/#",
            "sport/tennis/player1/ranking",
            true,
        ),
        (
            "sport/tennis/player1/#",
            "sport/tennis/player1/score/wimbledon",
            true,
        ),
        ("sport/#", "sport", true),
        ("#", "sport/tennis", true),
        ("#", "$SYS/broker", false),
        ("sport/tennis/+", "sport/tennis/player1", true),
        ("sport/tennis/+", "sport/tennis/player1/ranking", false),
        ("sport/+", "sport", false),
        ("sport/+", "sport/", true),
        ("+/+", "/finance", true),
        ("/+", "/finance", true),
        ("+", "/finance", false),
        ("+/monitor/Clients", "$SYS/monitor/Clients", false),
        ("$SYS/#", "$SYS/broker", true),
        ("$SYS/monitor/+", "$SYS/monitor/Clients", true),
        ("a/b", "a/b", true),
        ("a/b", "A/b", false),
        ("a//b", "a//b", true),
        ("devices/%c/#", "devices/dev1/t", true),
        ("devices/%c/#", "devices/dev2/t", false),
        ("users/%u", "users/alice", true),
        ("users/%u", "users/bob", false),
    ];
    for (filter, topic, expected) in cases {
        let p = compile_mqtt_policy(&policy(
            PolicyAction::Deny,
            vec![rule("r", PolicyAction::Allow, ALL, &[filter])],
        ))
        .unwrap();
        for op in [Operation::Publish, Operation::Deliver, Operation::Will] {
            assert_eq!(
                allowed(&p, op, topic),
                *expected,
                "{filter} vs {topic} ({op:?})"
            );
        }
    }
}

/// SUBSCRIBE: allow when the rule filter covers the subscribed filter.
#[test]
fn subscribe_allow_requires_the_rule_to_cover_the_filter() {
    let cases: &[(&str, &str, bool)] = &[
        ("a/#", "a/#", true),
        ("a/#", "a", true),
        ("a/#", "a/b/+", true),
        ("a/#", "#", false),
        ("a/+", "a/b", true),
        ("a/+", "a/+", true),
        ("a/+", "a/#", false),
        ("a/b", "a/+", false),
        ("#", "#", true),
        ("#", "+/x", true),
        ("#", "$SYS/#", false),
        ("+/x", "$SYS/x", false),
        ("$SYS/#", "$SYS/+", true),
        ("devices/%c/#", "devices/dev1/#", true),
        ("devices/%c/#", "devices/+/#", false),
    ];
    for (rule_filter, sub, expected) in cases {
        let p = compile_mqtt_policy(&policy(
            PolicyAction::Deny,
            vec![rule("r", PolicyAction::Allow, ALL, &[rule_filter])],
        ))
        .unwrap();
        assert_eq!(
            allowed(&p, Operation::Subscribe, sub),
            *expected,
            "allow {rule_filter}, subscribe {sub}"
        );
    }
}

/// SUBSCRIBE: deny when the rule filter shares any topic with the subscribed filter.
#[test]
fn subscribe_deny_applies_to_any_overlap() {
    let cases: &[(&str, &str, bool)] = &[
        ("secret/#", "#", true),
        ("secret/#", "+/x", true),
        ("secret/#", "secret", true),
        ("secret/#", "public/#", false),
        ("secret/a", "+/+", true),
        ("secret/a", "+", false),
        ("secret/a", "secret/#", true),
        ("secret/+/x", "secret/y/+", true),
        ("secret/+/x", "secret/y/z", false),
        ("$SYS/#", "#", false),
        ("$SYS/#", "+/#", false),
        ("$SYS/#", "$SYS/broker", true),
        ("#", "$SYS/broker", true),
        ("+/a", "$SYS/a", true),
        ("devices/%c/cmd", "devices/+/cmd", true),
        ("devices/%c/cmd", "devices/dev2/cmd", false),
        ("devices/%c/cmd", "devices/dev1/cmd", true),
    ];
    for (deny, sub, expected) in cases {
        let p = compile_mqtt_policy(&policy(
            PolicyAction::Allow,
            vec![rule("no", PolicyAction::Deny, ALL, &[deny])],
        ))
        .unwrap();
        assert_eq!(
            !allowed(&p, Operation::Subscribe, sub),
            *expected,
            "deny {deny}, subscribe {sub}"
        );
    }
}

#[test]
fn share_prefix_is_matched_as_the_effective_filter() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![rule("no", PolicyAction::Deny, ALL, &["secret/#"])],
    ))
    .unwrap();
    assert!(!allowed(&p, Operation::Subscribe, "secret/#"));
    let bad = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![rule("x", PolicyAction::Deny, ALL, &["$share/g/secret/#"])],
    ));
    assert!(bad.is_err(), "a $share/ rule would never match");
}

#[test]
fn deny_overrides_allow_and_reports_the_first_deny_rule() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Deny,
        vec![
            rule("all", PolicyAction::Allow, ALL, &["#"]),
            rule("no-b", PolicyAction::Deny, ALL, &["a/b"]),
            rule("no-a", PolicyAction::Deny, ALL, &["a/+"]),
        ],
    ))
    .unwrap();
    assert_eq!(
        p.decide(&conn(Some("c"), None), &msg(Operation::Publish, "a/b"), 0),
        Decision::Deny {
            rule: Some("no-b".into()),
            reason: DenyReason::TopicNotAllowed
        }
    );
    assert!(allowed(&p, Operation::Publish, "x/y"));
    let p = compile_mqtt_policy(&policy(PolicyAction::Deny, vec![])).unwrap();
    assert_eq!(
        p.decide(&conn(Some("c"), None), &msg(Operation::Publish, "x"), 0),
        Decision::Deny {
            rule: None,
            reason: DenyReason::Default
        }
    );
    let p = compile_mqtt_policy(&policy(PolicyAction::Allow, vec![])).unwrap();
    assert!(allowed(&p, Operation::Publish, "x"));
}

#[test]
fn rules_apply_to_their_operations_only() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![rule(
            "no-deliver",
            PolicyAction::Deny,
            &[TopicOperation::Deliver],
            &["x/#"],
        )],
    ))
    .unwrap();
    assert!(allowed(&p, Operation::Publish, "x/1"));
    assert!(allowed(&p, Operation::Subscribe, "x/#"));
    assert!(allowed(&p, Operation::Will, "x/1"));
    assert!(!allowed(&p, Operation::Deliver, "x/1"));
}

#[test]
fn identity_variables_fail_closed() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Deny,
        vec![
            rule("own", PolicyAction::Allow, ALL, &["devices/%c/#"]),
            rule("not-others", PolicyAction::Deny, ALL, &["inbox/%u/private"]),
            rule("inbox", PolicyAction::Allow, ALL, &["inbox/#"]),
        ],
    ))
    .unwrap();
    for bad in [None, Some(""), Some("a/b"), Some("+"), Some("#")] {
        let c = conn(bad, None);
        assert_ne!(
            p.decide(&c, &msg(Operation::Publish, "devices/+/x"), 0),
            Decision::Allow
        );
        assert_ne!(
            p.decide(&c, &msg(Operation::Publish, "devices/a/x"), 0),
            Decision::Allow
        );
    }
    let alice = conn(Some("c"), Some("alice"));
    assert!(matches!(
        p.decide(&alice, &msg(Operation::Publish, "inbox/alice/private"), 0),
        Decision::Deny { .. }
    ));
    assert_eq!(
        p.decide(&alice, &msg(Operation::Publish, "inbox/bob/private"), 0),
        Decision::Allow
    );
    let no_user = conn(Some("c"), None);
    assert!(
        matches!(
            p.decide(&no_user, &msg(Operation::Publish, "inbox/bob/private"), 0),
            Decision::Deny { .. }
        ),
        "without a username, the %u deny rule matches every level"
    );
}

#[test]
fn rule_client_patterns() {
    let mut r = rule("sensors", PolicyAction::Allow, ALL, &["telemetry/#"]);
    r.clients = Some(vec!["sensor-*".into(), "gw1".into()]);
    let mut d = rule("not-gw2", PolicyAction::Deny, ALL, &["telemetry/#"]);
    d.clients = Some(vec!["gw2".into()]);
    let p = compile_mqtt_policy(&policy(PolicyAction::Deny, vec![r, d])).unwrap();
    let m = msg(Operation::Publish, "telemetry/1");
    assert_eq!(
        p.decide(&conn(Some("sensor-9"), None), &m, 0),
        Decision::Allow
    );
    assert_eq!(p.decide(&conn(Some("gw1"), None), &m, 0), Decision::Allow);
    assert!(matches!(
        p.decide(&conn(Some("gw2"), None), &m, 0),
        Decision::Deny { rule: Some(_), .. }
    ));
    assert!(matches!(
        p.decide(&conn(Some("other"), None), &m, 0),
        Decision::Deny { rule: None, .. }
    ));
    assert!(
        matches!(
            p.decide(&conn(None, None), &m, 0),
            Decision::Deny { rule: Some(_), .. }
        ),
        "an unknown client id gets the deny rules"
    );
}

#[test]
fn client_lists_deny_connect_and_close_later() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.clients = ClientRulesIr {
        allow_ids: vec!["dev*".into()],
        deny_ids: vec!["dev-banned".into()],
        allow_usernames: vec![],
        deny_usernames: vec!["mallory".into()],
    };
    let p = compile_mqtt_policy(&ir).unwrap();
    let connect = msg(Operation::Connect, "");
    assert_eq!(
        p.decide(&conn(Some("dev1"), None), &connect, 0),
        Decision::Allow
    );
    for c in [
        conn(Some("other"), None),
        conn(Some("dev-banned"), None),
        conn(Some("dev1"), Some("mallory")),
        conn(None, None),
    ] {
        assert_eq!(
            p.decide(&c, &connect, 0),
            Decision::Deny {
                rule: None,
                reason: DenyReason::ClientNotAllowed
            }
        );
        assert_eq!(
            p.decide(&c, &msg(Operation::Publish, "t"), 0),
            Decision::CloseSession {
                reason: DenyReason::ClientNotAllowed
            }
        );
    }
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.clients.allow_usernames = vec!["*".into()];
    let p = compile_mqtt_policy(&ir).unwrap();
    assert_eq!(
        p.decide(&conn(Some("x"), Some("anyone")), &connect, 0),
        Decision::Allow
    );
    assert!(matches!(
        p.decide(&conn(Some("x"), None), &connect, 0),
        Decision::Deny { .. }
    ));
}

#[test]
fn max_qos_and_retain() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.max_qos = 1;
    ir.allow_retain = false;
    let p = compile_mqtt_policy(&ir).unwrap();
    let c = conn(Some("c"), None);
    for op in [
        Operation::Publish,
        Operation::Deliver,
        Operation::Subscribe,
        Operation::Will,
    ] {
        let mut m = msg(op, "t");
        m.qos = 2;
        assert_eq!(
            p.decide(&c, &m, 0),
            Decision::Deny {
                rule: None,
                reason: DenyReason::QosTooHigh
            }
        );
    }
    for (op, denied) in [
        (Operation::Publish, true),
        (Operation::Will, true),
        (Operation::Deliver, false),
    ] {
        let mut m = msg(op, "t");
        m.retain = true;
        assert_eq!(
            p.decide(&c, &m, 0) != Decision::Allow,
            denied,
            "{op:?}: a retained delivery is the broker's, not the client's"
        );
    }
}

#[test]
fn publish_rate_limit_per_client_and_per_source() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.rate_limits = vec![MqttRateLimitIr {
        name: "per-client".into(),
        key: MqttRateKey::ClientId,
        requests: 10,
        period_ms: 1000,
        burst: 2,
    }];
    let p = compile_mqtt_policy(&ir).unwrap();
    let a = conn(Some("a"), None);
    let b = conn(Some("b"), None);
    let m = msg(Operation::Publish, "t");
    assert_eq!(p.decide(&a, &m, 1_000), Decision::Allow);
    assert_eq!(p.decide(&a, &m, 1_000), Decision::Allow);
    assert_eq!(
        p.decide(&a, &m, 1_000),
        Decision::RateLimited {
            retry_after_ms: 100
        }
    );
    assert_eq!(
        p.decide(&b, &m, 1_000),
        Decision::Allow,
        "another client id"
    );
    assert_eq!(
        p.decide(&a, &msg(Operation::Deliver, "t"), 1_000),
        Decision::Allow,
        "deliveries are not counted"
    );
    assert_eq!(p.decide(&a, &m, 1_100), Decision::Allow);

    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.rate_limits = vec![MqttRateLimitIr {
        name: "per-source".into(),
        key: MqttRateKey::SourceIp,
        requests: 1,
        period_ms: 60_000,
        burst: 1,
    }];
    let p = compile_mqtt_policy(&ir).unwrap();
    let mut x = conn(Some("x"), None);
    x.source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
    let mut y = conn(Some("y"), None);
    y.source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9));
    assert_eq!(p.decide(&x, &m, 0), Decision::Allow);
    assert!(
        matches!(p.decide(&y, &m, 0), Decision::RateLimited { .. }),
        "same IPv6 /64"
    );
}

#[test]
fn compile_diagnostics() {
    let mut ir = policy(
        PolicyAction::Deny,
        vec![
            rule("", PolicyAction::Allow, ALL, &["a"]),
            rule("dup", PolicyAction::Allow, &[], &["a#"]),
            rule(
                "dup",
                PolicyAction::Allow,
                ALL,
                &["a/#/b", "x%c", "a/+b", ""],
            ),
            rule("none", PolicyAction::Allow, ALL, &[]),
        ],
    );
    ir.max_qos = 3;
    ir.audit.sample_permille = 1001;
    ir.clients.allow_ids = vec!["a*b".into()];
    ir.rate_limits = vec![MqttRateLimitIr {
        name: "zero".into(),
        key: MqttRateKey::ClientId,
        requests: 0,
        period_ms: 1000,
        burst: 1,
    }];
    let d = compile_mqtt_policy(&ir).unwrap_err();
    let pointers: Vec<_> = d
        .iter()
        .map(|d| d.pointer.clone().unwrap_or_default())
        .collect();
    for p in [
        "/maxQos",
        "/audit/samplePermille",
        "/rules/0/name",
        "/rules/1/operations",
        "/rules/1/topics/0",
        "/rules/2/name",
        "/rules/2/topics/0",
        "/rules/2/topics/1",
        "/rules/2/topics/2",
        "/rules/2/topics/3",
        "/rules/3/topics",
        "/rateLimits/0",
        "/clients/allowIds/0",
    ] {
        assert!(pointers.iter().any(|x| x == p), "{p} in {pointers:?}");
    }
    assert!(d.iter().all(|d| d.code == MQTT_POLICY_CODE && d.is_error()));
}

#[test]
fn audit_sampling_of_allows() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.audit = AuditIr {
        allows: true,
        sample_permille: 250,
    };
    let p = compile_mqtt_policy(&ir).unwrap();
    let n = (0..1000).filter(|_| p.sample_allow()).count();
    assert_eq!(n, 250);
}

fn snapshot(policy_ir: &MqttPolicyIr, mode: ListenerMode) -> GatewaySnapshot {
    let mut b = SnapshotBuilder::new();
    let settings = GwSettingsIr::new(GatewayRefIr {
        namespace: "iot".into(),
        name: "edge".into(),
        uid: "u".into(),
        generation: 1,
    });
    let s = b.add(ObjectKind::GwSettings, &settings).unwrap();
    let pd = b
        .add(ObjectKind::GwPolicy, &GwPolicyIr::Mqtt(policy_ir.clone()))
        .unwrap();
    let listener = ListenerIr {
        id: ListenerId(1),
        name: "mqtt".into(),
        port: 1883,
        protocol: L4Protocol::Tcp,
        hostname: None,
        tls: None,
        mode,
        override_until: None,
        limits: ListenerLimitsIr::default(),
        http: None,
    };
    let route = |id: u32, protocol: Option<ProtocolIr>| RouteIr {
        id: RouteId(id),
        kind: RouteKindIr::Tcp,
        namespace: "iot".into(),
        name: format!("r{id}"),
        listeners: vec![ListenerId(1)],
        hostnames: vec![],
        backends: vec![],
        protocol,
    };
    let mqtt = Some(ProtocolIr::Mqtt {
        policy: pd,
        limits: MqttLimitsIr::default(),
    });
    let topology = GwTopologyIr {
        http_routes: vec![],
        listeners: vec![listener.clone()],
        routes: vec![route(1, mqtt.clone()), route(2, None), route(3, mqtt)],
    };
    let t = b.add(ObjectKind::GwTopology, &topology).unwrap();
    let (manifest, _) = b.seal(s, t, 1, 1, "test").unwrap();
    let compiled = Arc::new(compile_mqtt_policy(policy_ir).unwrap());
    let routes = topology
        .routes
        .into_iter()
        .map(|ir| CompiledRoute {
            policy: (ir.id == RouteId(1)).then(|| Arc::clone(&compiled)),
            ir,
            backends: vec![],
            backend_tls: vec![],
        })
        .collect();
    GatewaySnapshot {
        manifest,
        settings: Arc::new(settings),
        listeners: vec![CompiledListener {
            ir: listener,
            tls: None,
            client_verifier: None,
        }],
        routes,
        http_routes: vec![],
        http_endpoints: Default::default(),
        backend_cas: Default::default(),
        oidc_credentials: Default::default(),
        basic_users: Default::default(),
        waf: None,
    }
}

#[test]
fn snapshot_decide_route_gone_and_modes() {
    let deny_all = policy(PolicyAction::Deny, vec![]);
    let snap = snapshot(&deny_all, ListenerMode::Enforce);
    let m = msg(Operation::Publish, "t");
    let out = snap.decide(&conn(Some("c"), None), &m, 0);
    assert_eq!(
        out,
        Outcome {
            decision: Decision::Deny {
                rule: None,
                reason: DenyReason::Default
            },
            enforced: true,
            audit: true
        }
    );
    let mut gone = conn(Some("c"), None);
    gone.route = RouteId(9);
    assert_eq!(
        snap.decide(&gone, &m, 0).decision,
        Decision::CloseSession {
            reason: DenyReason::RouteGone
        }
    );
    let mut other_listener = conn(Some("c"), None);
    other_listener.listener = ListenerId(2);
    assert_eq!(
        snap.decide(&other_listener, &m, 0).decision,
        Decision::CloseSession {
            reason: DenyReason::RouteGone
        }
    );
    let mut raw = conn(Some("c"), None);
    raw.route = RouteId(2);
    assert_eq!(snap.decide(&raw, &m, 0).decision, Decision::Allow);
    let mut no_policy = conn(Some("c"), None);
    no_policy.route = RouteId(3);
    assert!(matches!(
        snap.decide(&no_policy, &m, 0).decision,
        Decision::Deny { .. }
    ));

    let observed = snapshot(&deny_all, ListenerMode::Observe);
    let out = observed.decide(&conn(Some("c"), None), &m, 0);
    assert!(!out.enforced && out.audit);
    assert!(matches!(out.decision, Decision::Deny { .. }));
    assert!(
        observed.decide(&gone, &m, 0).enforced,
        "RouteGone is enforced in every mode"
    );
    let mut expired = snapshot(&deny_all, ListenerMode::Observe);
    expired.listeners[0].ir.override_until = Some(crate::ir::unix_now() - 1);
    let out = expired.decide(&conn(Some("c"), None), &m, 0);
    assert!(
        out.enforced,
        "an observe override past its overrideUntil is enforced"
    );
    let mut running = snapshot(&deny_all, ListenerMode::Observe);
    running.listeners[0].ir.override_until = Some(crate::ir::unix_now() + 3600);
    assert!(!running.decide(&conn(Some("c"), None), &m, 0).enforced);

    let allow_all = policy(PolicyAction::Allow, vec![]);
    let out = snapshot(&allow_all, ListenerMode::Enforce).decide(&conn(Some("c"), None), &m, 0);
    assert_eq!(
        out,
        Outcome {
            decision: Decision::Allow,
            enforced: true,
            audit: false
        }
    );
}

/// GW-1: one session, a swap between two PUBLISHes; the second is judged by the new policy,
/// because each decision loads the store.
#[test]
fn gw1_each_decision_loads_the_current_snapshot() {
    let store = GatewayStore::new();
    let allow = policy(PolicyAction::Allow, vec![]);
    let deny = policy(
        PolicyAction::Allow,
        vec![rule("block-t", PolicyAction::Deny, ALL, &["t/a"])],
    );
    store
        .apply(|_| Ok(snapshot(&allow, ListenerMode::Enforce)))
        .unwrap();
    let c = conn(Some("c"), None);
    let m = msg(Operation::Publish, "t/a");
    let decide = |store: &GatewayStore| store.load().map(|s| s.decide(&c, &m, 0).decision);
    assert_eq!(decide(&store), Some(Decision::Allow));
    store
        .apply(|_| Ok(snapshot(&deny, ListenerMode::Enforce)))
        .unwrap();
    assert_eq!(
        decide(&store),
        Some(Decision::Deny {
            rule: Some("block-t".into()),
            reason: DenyReason::TopicNotAllowed
        })
    );
}

/// Many rules in the trie: the decision is the same as a linear scan over the rules.
#[test]
fn trie_agrees_with_a_linear_scan() {
    let filters = [
        "a/#", "a/+/c", "+/b/#", "#", "$SYS/#", "a/b", "x/+", "+", "+/+/+", "a/%c/#", "%u/x",
    ];
    let topics = [
        "a", "a/b", "a/b/c", "x/y", "$SYS/a", "q", "dev1/x", "alice/x", "a/dev1/z", "/", "a//c",
    ];
    for (i, deny) in filters.iter().enumerate() {
        for allow in &filters[i..] {
            let p = compile_mqtt_policy(&policy(
                PolicyAction::Deny,
                vec![
                    rule("allow", PolicyAction::Allow, ALL, &[allow]),
                    rule("deny", PolicyAction::Deny, ALL, &[deny]),
                ],
            ))
            .unwrap();
            for topic in topics {
                let expected = matches(allow, topic) && !matches(deny, topic);
                assert_eq!(
                    allowed(&p, Operation::Publish, topic),
                    expected,
                    "allow {allow} deny {deny} topic {topic}"
                );
            }
        }
    }
}

/// Reference matcher (MQTT §4.7) with `%c` = dev1 and `%u` = alice.
fn matches(filter: &str, topic: &str) -> bool {
    let f: Vec<&str> = filter.split('/').collect();
    let t: Vec<&str> = topic.split('/').collect();
    if topic.starts_with('$') && (f[0] == "#" || f[0] == "+") {
        return false;
    }
    for (i, level) in f.iter().enumerate() {
        match *level {
            "#" => return true,
            _ if i >= t.len() => return false,
            "+" => {}
            "%c" if t[i] == "dev1" => {}
            "%u" if t[i] == "alice" => {}
            l if l == t[i] => {}
            _ => return false,
        }
    }
    f.len() == t.len()
}

/// Exhaustive check of SUBSCRIBE subset (allow) and overlap (deny) against a brute force over
/// every topic of up to four levels from {a, b, $s}: all valid filters of up to three levels
/// from {a, b, $s, +, #}.
#[test]
fn subscribe_matching_agrees_with_brute_force() {
    let alphabet = ["a", "b", "$s"];
    let mut universe: Vec<String> = alphabet.iter().map(|s| (*s).to_owned()).collect();
    let mut frontier = universe.clone();
    for _ in 1..4 {
        let next: Vec<String> = frontier
            .iter()
            .flat_map(|t| alphabet.iter().map(move |l| format!("{t}/{l}")))
            .collect();
        universe.extend(next.iter().cloned());
        frontier = next;
    }
    let levels = ["a", "b", "$s", "+", "#"];
    let mut filters: Vec<String> = Vec::new();
    let mut partial: Vec<Vec<&str>> = vec![vec![]];
    for _ in 0..3 {
        let mut next = Vec::new();
        for p in &partial {
            if p.last() == Some(&"#") {
                continue;
            }
            for l in levels {
                let mut q = p.clone();
                q.push(l);
                filters.push(q.join("/"));
                next.push(q);
            }
        }
        partial = next;
    }
    let ok = |s: &str| {
        !s.split('/')
            .enumerate()
            .any(|(i, l)| i > 0 && l.starts_with('$'))
    };
    let filters: Vec<String> = filters.into_iter().filter(|f| ok(f)).collect();
    let universe: Vec<String> = universe.into_iter().filter(|t| ok(t)).collect();
    let c = conn(Some("dev1"), Some("alice"));
    for rule_filter in &filters {
        let allow = compile_mqtt_policy(&policy(
            PolicyAction::Deny,
            vec![rule("r", PolicyAction::Allow, ALL, &[rule_filter])],
        ))
        .unwrap();
        let deny = compile_mqtt_policy(&policy(
            PolicyAction::Allow,
            vec![rule("r", PolicyAction::Deny, ALL, &[rule_filter])],
        ))
        .unwrap();
        for sub in &filters {
            let m = msg(Operation::Subscribe, sub);
            let subset = universe
                .iter()
                .all(|t| !matches(sub, t) || matches(rule_filter, t));
            let unnamed_dollar =
                sub.starts_with('$') && rule_filter.split('/').next() != sub.split('/').next();
            let overlap = unnamed_dollar
                || universe
                    .iter()
                    .any(|t| matches(sub, t) && matches(rule_filter, t));
            assert_eq!(
                allow.decide(&c, &m, 0) == Decision::Allow,
                subset,
                "allow {rule_filter} subscribe {sub}"
            );
            assert_eq!(
                deny.decide(&c, &m, 0) != Decision::Allow,
                overlap,
                "deny {rule_filter} subscribe {sub}"
            );
        }
    }
}

fn peer(cns: &[&str], dns: &[&str], uris: &[&str]) -> PeerCert {
    let v = |l: &[&str]| l.iter().map(|x| (*x).to_owned()).collect();
    PeerCert {
        common_names: v(cns),
        dns: v(dns),
        uris: v(uris),
    }
}

fn identity(source: CertField, bind_client_id: bool, bind_username: bool) -> IdentityIr {
    IdentityIr {
        source,
        bind_client_id,
        bind_username,
        allow: Vec::new(),
        deny: Vec::new(),
    }
}

#[test]
fn identity_binding_ties_the_client_id_to_the_certificate() {
    let mut ir = policy(
        PolicyAction::Deny,
        vec![rule(
            "own",
            PolicyAction::Allow,
            &[TopicOperation::Publish],
            &["sensors/%cn/#"],
        )],
    );
    ir.identity = Some(identity(CertField::Dns, true, false));
    let p = compile_mqtt_policy(&ir).unwrap();
    let cert = peer(&["Device 1"], &["dev-1", "dev-1.example.com"], &[]);
    let connect = msg(Operation::Connect, "");
    let mut c = conn(Some("dev-1"), None);
    c.peer_cert = Some(&cert);
    assert_eq!(p.decide(&c, &connect, 0), Decision::Allow);
    assert_eq!(
        p.decide(&c, &msg(Operation::Publish, "sensors/dev-1/t"), 0),
        Decision::Allow
    );
    assert!(p.decide(&c, &msg(Operation::Publish, "sensors/dev-2/t"), 0) != Decision::Allow);
    let mut second = conn(Some("dev-1.example.com"), None);
    second.peer_cert = Some(&cert);
    assert_eq!(
        p.decide(
            &second,
            &msg(Operation::Publish, "sensors/dev-1.example.com/t"),
            0
        ),
        Decision::Allow,
        "any DNS name of the certificate can be the bound client id"
    );
    let mut other = conn(Some("dev-2"), None);
    other.peer_cert = Some(&cert);
    let refused = Decision::Deny {
        rule: None,
        reason: DenyReason::ClientNotAllowed,
    };
    assert_eq!(
        p.decide(&other, &connect, 0),
        refused,
        "client id not in the certificate"
    );
    assert_eq!(
        p.decide(&other, &msg(Operation::Publish, "sensors/dev-2/t"), 0),
        Decision::CloseSession {
            reason: DenyReason::ClientNotAllowed
        }
    );
    let anonymous = conn(Some("dev-1"), None);
    assert_eq!(p.decide(&anonymous, &connect, 0), refused, "no certificate");
    let mut no_dns = conn(Some("dev-1"), None);
    let cn_only = peer(&["dev-1"], &[], &[]);
    no_dns.peer_cert = Some(&cn_only);
    assert_eq!(
        p.decide(&no_dns, &connect, 0),
        refused,
        "no value in the chosen field"
    );

    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.identity = Some(identity(CertField::Cn, false, true));
    let p = compile_mqtt_policy(&ir).unwrap();
    let cert = peer(&["alice"], &[], &[]);
    let mut c = conn(Some("anything"), Some("alice"));
    c.peer_cert = Some(&cert);
    assert_eq!(p.decide(&c, &connect, 0), Decision::Allow);
    let mut c = conn(Some("anything"), Some("bob"));
    c.peer_cert = Some(&cert);
    assert_eq!(
        p.decide(&c, &connect, 0),
        refused,
        "username bound to the CN"
    );
}

#[test]
fn revocation_by_certificate_identity_follows_the_certificate() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    let mut id = identity(CertField::Uri, false, false);
    id.deny = vec!["spiffe://example.com/device/7".into()];
    id.allow = vec!["spiffe://example.com/*".into()];
    ir.identity = Some(id);
    let p = compile_mqtt_policy(&ir).unwrap();
    let revoked = peer(&[], &[], &["spiffe://example.com/device/7"]);
    let fine = peer(&[], &[], &["spiffe://example.com/device/8"]);
    let foreign = peer(&[], &[], &["spiffe://example.org/device/1"]);
    let connect = msg(Operation::Connect, "");
    for client_id in ["dev-7", "renamed", "dev-8"] {
        let mut c = conn(Some(client_id), None);
        c.peer_cert = Some(&revoked);
        assert!(
            p.decide(&c, &connect, 0) != Decision::Allow,
            "revoked under client id {client_id}"
        );
        c.peer_cert = Some(&fine);
        assert_eq!(p.decide(&c, &connect, 0), Decision::Allow);
        c.peer_cert = Some(&foreign);
        assert!(
            p.decide(&c, &connect, 0) != Decision::Allow,
            "not in the allow list"
        );
    }
    let mut bad = policy(PolicyAction::Allow, vec![]);
    let mut id = identity(CertField::Cn, false, false);
    id.deny = vec!["a*b".into()];
    bad.identity = Some(id);
    assert!(compile_mqtt_policy(&bad).is_err());
}

#[test]
fn client_id_rate_limits_count_per_certificate_identity_when_bound() {
    let mut ir = policy(PolicyAction::Allow, vec![]);
    ir.rate_limits = vec![MqttRateLimitIr {
        name: "per-client".into(),
        key: MqttRateKey::ClientId,
        requests: 1,
        period_ms: 60_000,
        burst: 1,
    }];
    ir.identity = Some(identity(CertField::Cn, false, false));
    let p = compile_mqtt_policy(&ir).unwrap();
    let cert = peer(&["device-9"], &[], &[]);
    let m = msg(Operation::Publish, "t");
    let mut first = conn(Some("id-1"), None);
    first.peer_cert = Some(&cert);
    assert_eq!(p.decide(&first, &m, 0), Decision::Allow);
    let mut renamed = conn(Some("id-2"), None);
    renamed.peer_cert = Some(&cert);
    assert!(
        matches!(p.decide(&renamed, &m, 0), Decision::RateLimited { .. }),
        "a new client id with the same certificate shares the bucket"
    );
    let other_cert = peer(&["device-10"], &[], &[]);
    let mut other = conn(Some("id-1"), None);
    other.peer_cert = Some(&other_cert);
    assert_eq!(p.decide(&other, &m, 0), Decision::Allow);
}

#[test]
fn dollar_topics_need_a_rule_that_names_their_first_level() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![rule("no", PolicyAction::Deny, ALL, &["secret/#"])],
    ))
    .unwrap();
    for (op, topic) in [
        (Operation::Publish, "$SYS/broker/x"),
        (Operation::Subscribe, "$SYS/#"),
        (Operation::Deliver, "$SYS/broker/uptime"),
        (Operation::Will, "$events/x"),
        (Operation::Publish, "$delayed/10/$SYS/x"),
        (Operation::Subscribe, "$exclusive/$SYS/#"),
    ] {
        assert_eq!(
            p.decide(&conn(Some("dev1"), None), &msg(op, topic), 0),
            Decision::Deny {
                rule: None,
                reason: DenyReason::TopicNotAllowed
            },
            "{op:?} {topic}"
        );
    }
    assert!(allowed(&p, Operation::Publish, "public/x"));
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![
            rule("no", PolicyAction::Deny, ALL, &["secret/#"]),
            rule(
                "sys",
                PolicyAction::Allow,
                &[TopicOperation::Subscribe],
                &["$SYS/broker/#"],
            ),
        ],
    ))
    .unwrap();
    assert!(allowed(&p, Operation::Subscribe, "$SYS/broker/#"));
    assert!(allowed(&p, Operation::Deliver, "$SYS/broker/uptime"));
    assert!(
        allowed(&p, Operation::Subscribe, "$SYS/other"),
        "named: the default applies"
    );
    assert!(!allowed(&p, Operation::Publish, "$events/x"));
}

#[test]
fn emqx_delayed_and_exclusive_prefixes_are_judged_on_their_topic() {
    let p = compile_mqtt_policy(&policy(
        PolicyAction::Allow,
        vec![rule("no", PolicyAction::Deny, ALL, &["secret/#"])],
    ))
    .unwrap();
    assert!(!allowed(&p, Operation::Publish, "$delayed/1/secret/x"));
    assert!(!allowed(&p, Operation::Will, "$delayed/30/secret/x"));
    assert!(!allowed(&p, Operation::Subscribe, "$exclusive/secret/#"));
    assert!(!allowed(&p, Operation::Subscribe, "$exclusive/#"));
    assert!(allowed(&p, Operation::Publish, "$delayed/1/public/x"));
    assert!(allowed(&p, Operation::Subscribe, "$exclusive/public/#"));
    assert!(!allowed(&p, Operation::Publish, "$delayed/1"));
    assert!(!allowed(&p, Operation::Publish, "$delayed//x"));
    assert_eq!(
        effective_topic(Operation::Deliver, "$delayed/1/x"),
        "$delayed/1/x"
    );
    for prefix in ["$delayed/1/secret/#", "$exclusive/secret/#"] {
        assert!(
            compile_mqtt_policy(&policy(
                PolicyAction::Allow,
                vec![rule("x", PolicyAction::Deny, ALL, &[prefix])],
            ))
            .is_err(),
            "{prefix}"
        );
    }
}

#[test]
fn certificate_identity_variable_fails_closed() {
    let mut ir = policy(
        PolicyAction::Deny,
        vec![
            rule("own", PolicyAction::Allow, ALL, &["devices/%cn/#"]),
            rule(
                "not-others",
                PolicyAction::Deny,
                ALL,
                &["inbox/%cn/private"],
            ),
            rule("inbox", PolicyAction::Allow, ALL, &["inbox/#"]),
        ],
    );
    ir.identity = Some(identity(CertField::Uri, false, false));
    let p = compile_mqtt_policy(&ir).unwrap();
    let slashed = peer(&[], &[], &["spiffe://example.com/d/1"]);
    let mut c = conn(Some("c"), None);
    c.peer_cert = Some(&slashed);
    assert!(p.decide(&c, &msg(Operation::Publish, "devices/x/t"), 0) != Decision::Allow);
    assert!(matches!(
        p.decide(&c, &msg(Operation::Publish, "inbox/anyone/private"), 0),
        Decision::Deny { .. }
    ));
    let plain = peer(&[], &[], &["urn:device:1"]);
    c.peer_cert = Some(&plain);
    assert_eq!(
        p.decide(&c, &msg(Operation::Publish, "devices/urn:device:1/t"), 0),
        Decision::Allow
    );
    assert!(p.decide(&c, &msg(Operation::Publish, "devices/c/t"), 0) != Decision::Allow);
    assert!(matches!(
        p.decide(
            &c,
            &msg(Operation::Publish, "inbox/urn:device:1/private"),
            0
        ),
        Decision::Deny { .. }
    ));
    assert_eq!(
        p.decide(&c, &msg(Operation::Publish, "inbox/other/private"), 0),
        Decision::Allow
    );
    assert!(
        compile_mqtt_policy(&policy(
            PolicyAction::Allow,
            vec![rule("x", PolicyAction::Deny, ALL, &["a/x%cn"])],
        ))
        .is_err()
    );
}
