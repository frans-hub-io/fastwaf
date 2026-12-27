//! IP reputation through the engine, and the stages of adaptive protection on a scripted clock.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use fastwaf_core::{Action, ClientGeo, PluginRegistry, Reason, Step};
use fastwaf_inspect::guard::adaptive::{Outcome, Protection, Stage};
use fastwaf_inspect::guard::reputation::pack;
use fastwaf_ir::plugins::{AdaptiveIr, IpReputationIr, ReputationActionIr, ids};
use fastwaf_testkit::{begin_from, object, policy, request, respond, rules, try_policy};

fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::guard::register(&mut r);
    r
}

fn reputation(actions: &[(&str, ReputationActionIr)]) -> IpReputationIr {
    IpReputationIr {
        categories: actions
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect::<BTreeMap<_, _>>(),
    }
}

#[test]
fn each_category_has_its_action() {
    let set = pack([
        (
            "scanners",
            "# list\n203.0.113.0/29\n203.0.113.8 ; next\n2001:db8::/32",
        ),
        ("proxies", "203.0.113.5"),
        ("elsewhere", "198.51.100.0/24"),
    ])
    .expect("set");
    let set = object(ids::IP_REPUTATION_SET, &set);
    let ask = |actions: &[(&str, ReputationActionIr)]| {
        let own = object(ids::IP_REPUTATION, &reputation(actions));
        let p = policy(&registry(), vec![own, set.clone()], |_| {});
        let (tx, v) = request(&p, "GET", "/", &[], None);
        (v, rules(&tx))
    };
    let (v, _) = ask(&[("elsewhere", ReputationActionIr::Block)]);
    assert_eq!(v.action, Action::Allow);
    let (v, found) = ask(&[
        ("proxies", ReputationActionIr::Log),
        ("scanners", ReputationActionIr::Block),
    ]);
    assert_eq!((v.reason, v.status), (Reason::IpReputation, 403));
    assert_eq!(found, ["ip-reputation.scanners"]);
    let (v, found) = ask(&[
        ("proxies", ReputationActionIr::Tag("proxy".into())),
        ("scanners", ReputationActionIr::Score(2)),
    ]);
    assert_eq!((v.action, v.score), (Action::Tag, 2));
    assert_eq!(v.tags, ["proxy"]);
    assert_eq!(found.len(), 2);
    let (v, _) = ask(&[("scanners", ReputationActionIr::Score(50))]);
    assert_eq!(v.action, Action::Block);
}

#[test]
fn a_set_must_be_there_and_in_order() {
    let own = object(
        ids::IP_REPUTATION,
        &reputation(&[("a", ReputationActionIr::Block)]),
    );
    assert!(try_policy(&registry(), vec![own.clone()], |_| {}).is_err());
    let mut set = pack([("a", "192.0.2.1\n192.0.2.9")]).expect("set");
    let good = object(ids::IP_REPUTATION_SET, &set);
    assert!(try_policy(&registry(), vec![own.clone(), good], |_| {}).is_ok());
    set.categories.get_mut("a").expect("a").v4 = "wAACCcAAAgnAAAIBwAACAQ==".into();
    let bad = object(ids::IP_REPUTATION_SET, &set);
    assert!(try_policy(&registry(), vec![own, bad], |_| {}).is_err());
    assert!(pack([("a", "192.0.2.1\nnonsense")]).is_err());
}

#[test]
fn a_rule_names_countries_and_networks() {
    let ask = |rules_json: serde_json::Value, country: &str, asn: Option<u32>| {
        let own = object(ids::GEO, &serde_json::json!({"rules": rules_json}));
        let p = policy(&registry(), vec![own], |_| {});
        let geo = ClientGeo {
            country: country.parse().ok(),
            asn,
        };
        let (tx, Step::Done(v)) = begin_from((geo, None), &p, "GET", "/", &[], true) else {
            panic!("not decided");
        };
        (v, rules(&tx))
    };
    let only =
        serde_json::json!([{"name": "only-here", "notCountries": ["UA", "PL"], "action": "block"}]);
    assert_eq!(ask(only.clone(), "UA", None).0.action, Action::Allow);
    let (v, found) = ask(only.clone(), "FR", None);
    assert_eq!((v.reason, v.status), (Reason::Geo, 403));
    assert_eq!(found, ["geo.only-here"]);
    let (v, _) = ask(only, "", None);
    assert_eq!(
        v.action,
        Action::Block,
        "an unknown country is not on the list"
    );
    let known = serde_json::json!([{"name": "a", "notCountries": ["UA", "ZZ"], "action": "block"}]);
    assert_eq!(ask(known, "", None).0.action, Action::Allow);

    let both = serde_json::json!([
        {"name": "hosting", "asns": [64500, 64496], "notCountries": ["UA"], "action": {"score": 2}},
        {"name": "partner", "asns": [64496], "action": {"tag": "partner"}}
    ]);
    let (v, found) = ask(both.clone(), "PL", Some(64496));
    assert_eq!((v.score, v.tags.clone()), (2, vec!["partner".to_owned()]));
    assert_eq!(found, ["geo.hosting", "geo.partner"]);
    assert_eq!(ask(both.clone(), "UA", Some(64500)).0.action, Action::Allow);
    assert_eq!(ask(both, "PL", None).1.len(), 0);

    for bad in [
        serde_json::json!([{"name": "a", "action": "block"}]),
        serde_json::json!([{"name": "a", "countries": ["ua"], "action": "block"}]),
        serde_json::json!([{"name": "a", "asns": [1], "action": {"tag": "a b"}}]),
    ] {
        let own = object(ids::GEO, &serde_json::json!({"rules": bad}));
        assert!(try_policy(&registry(), vec![own], |_| {}).is_err(), "{bad}");
    }
}

#[test]
fn a_rule_names_tls_fingerprints() {
    let ask = |rules_json: serde_json::Value, ja4: &str| {
        let own = object(
            ids::TLS_FINGERPRINT,
            &serde_json::json!({"rules": rules_json}),
        );
        let p = policy(&registry(), vec![own], |_| {});
        let client = (ClientGeo::default(), ja4.parse().ok());
        let (tx, Step::Done(v)) = begin_from(client, &p, "GET", "/", &[], true) else {
            panic!("not decided");
        };
        (v, rules(&tx))
    };
    let (a, b) = (
        "t13d1516h2_8daaf6152771_e5627efa2ab1",
        "t13i0305h1_8daaf6152771_000000000000",
    );
    let deny = serde_json::json!([{"name": "tools", "ja4": [a, "t13i*"], "action": "block"}]);
    for bad in [a, b] {
        let (v, found) = ask(deny.clone(), bad);
        assert_eq!((v.reason, v.status), (Reason::TlsFingerprint, 403));
        assert_eq!(found, ["tls-fingerprint.tools"]);
    }
    let other = "t12d1516h2_8daaf6152771_e5627efa2ab1";
    for good in [other, ""] {
        assert_eq!(ask(deny.clone(), good).0.action, Action::Allow, "{good:?}");
    }
    let only = serde_json::json!([{"name": "app", "notJa4": [a], "action": {"score": 2}}]);
    assert_eq!(ask(only.clone(), a).0.score, 0);
    assert_eq!(ask(only.clone(), b).0.score, 2);
    assert_eq!(
        ask(only, "").0.score,
        2,
        "no fingerprint is not on the list"
    );
    let known = serde_json::json!([{"name": "app", "notJa4": [a, "none"], "action": "block"}]);
    assert_eq!(ask(known, "").0.action, Action::Allow);

    for bad in [
        serde_json::json!([{"name": "a", "action": "block"}]),
        serde_json::json!([{"name": "a", "ja4": ["t13"], "action": "block"}]),
        serde_json::json!([{"name": "a", "ja4": ["*"], "action": "block"}]),
        serde_json::json!([{"name": "a", "notJa4": ["none"], "action": {"tag": "a b"}}]),
    ] {
        let own = object(ids::TLS_FINGERPRINT, &serde_json::json!({"rules": bad}));
        assert!(try_policy(&registry(), vec![own], |_| {}).is_err(), "{bad}");
    }
}

/// One login: the action, the status and the rules; the backend answers with `answer`.
fn login(
    p: &std::sync::Arc<fastwaf_engine::CompiledPolicy>,
    body: (&str, &str),
    answer: Option<(u16, &[(&str, &str)])>,
) -> (Action, Option<u16>, Vec<String>) {
    let (mut tx, v) = request(
        p,
        "POST",
        "/login",
        &[("content-type", body.0)],
        Some(body.1.as_bytes()),
    );
    let found = rules(&tx);
    if let (true, Some((status, head))) = (tx.wants_response(), answer) {
        respond(&mut tx, status, head, &[b""]);
    }
    (
        v.action,
        (v.action == Action::Block).then_some(v.status),
        found,
    )
}

fn login_policy(extra: serde_json::Value) -> std::sync::Arc<fastwaf_engine::CompiledPolicy> {
    let mut ir = serde_json::json!({"endpoints": [{
        "name": "web", "path": "/login", "methods": ["POST"], "accountField": "/user",
        "failureStatuses": [401, 403], "failureLocations": ["/login?error*"]
    }]});
    ir.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    policy(
        &registry(),
        vec![object(ids::LOGIN_PROTECTION, &ir)],
        |_| {},
    )
}

const FORM: &str = "application/x-www-form-urlencoded";
const FAILED: Option<(u16, &[(&str, &str)])> = Some((401, &[]));

#[test]
fn failed_logins_of_a_client_are_limited() {
    // The counters are the process's: every test has limits with a name of its own.
    let p = login_policy(serde_json::json!({
        "perClient": {"failures": 3, "periodMs": 600_000, "action": "block"}
    }));
    let body = (FORM, "user=jane&password=x");
    for _ in 0..20 {
        assert_eq!(login(&p, body, Some((200, &[]))).0, Action::Allow);
        let redirect: &[(&str, &str)] = &[("location", "/home")];
        assert_eq!(login(&p, body, Some((302, redirect))).0, Action::Allow);
    }
    let back: &[(&str, &str)] = &[("location", "/login?error=1")];
    assert_eq!(login(&p, body, Some((302, back))).0, Action::Allow);
    assert_eq!(login(&p, body, FAILED).0, Action::Allow);
    // No answer counts as a failure.
    assert_eq!(login(&p, body, None).0, Action::Allow);
    let (action, status, found) = login(&p, body, FAILED);
    assert_eq!((action, status), (Action::Block, Some(429)));
    assert_eq!(found, ["login-protection.web.client"]);
    let (tx, v) = request(&p, "GET", "/login", &[], None);
    assert_eq!(v.action, Action::Allow);
    assert!(!tx.wants_response(), "only logins need their response");
}

#[test]
fn failed_logins_for_an_account_are_limited() {
    let p = login_policy(serde_json::json!({
        "perAccount": {"failures": 2, "periodMs": 600_000, "action": "block"}
    }));
    let json = "application/json";
    assert_eq!(
        login(&p, (json, r#"{"user": "Bob "}"#), FAILED).0,
        Action::Allow
    );
    assert_eq!(login(&p, (FORM, "user=bob"), FAILED).0, Action::Allow);
    let (action, status, found) = login(&p, (json, r#"{"user": "BOB"}"#), FAILED);
    assert_eq!((action, status), (Action::Block, Some(429)));
    assert_eq!(found, ["login-protection.web.account"]);
    assert_eq!(
        login(&p, (json, r#"{"user": "eve"}"#), FAILED).0,
        Action::Allow
    );
    assert_eq!(login(&p, (json, "{}"), FAILED).0, Action::Allow);
}

#[test]
fn an_endpoint_under_attack_tags_its_logins() {
    let p = login_policy(serde_json::json!({
        "perEndpoint": {"failures": 1, "periodMs": 600_000, "action": {"tag": "stuffing"}}
    }));
    assert_eq!(login(&p, (FORM, "user=a"), FAILED).0, Action::Allow);
    let (action, _, found) = login(&p, (FORM, "user=b"), FAILED);
    assert_eq!(action, Action::Tag);
    assert_eq!(found, ["login-protection.web.endpoint"]);
}

const ROUTE: &str = "httproute/demo/orders/rule/0";

struct Load {
    p: Protection,
    now: u64,
}

impl Load {
    fn new(enforce: bool) -> Self {
        Load {
            p: Protection::new(AdaptiveIr {
                enforce,
                learning_seconds: 30,
                ..AdaptiveIr::default()
            }),
            now: 1,
        }
    }

    /// One second: `n` requests from `clients` addresses, answered after `ms`. Returns how many
    /// were shed.
    fn second(&mut self, n: u32, clients: u32, ms: u64) -> usize {
        self.now += 1;
        let mut shed = 0;
        for i in 0..n {
            let ip = IpAddr::V4(Ipv4Addr::from(0xc633_6400 + i % clients));
            if let Outcome::Shed(_) = self.p.request(ROUTE, Some(ip), self.now) {
                shed += 1;
            } else {
                self.p
                    .response(ROUTE, 200, Duration::from_millis(ms), self.now);
            }
        }
        shed
    }

    fn learn(&mut self) {
        for _ in 0..40 {
            assert_eq!(self.second(60, 30, 20), 0);
        }
        assert_eq!(self.p.stage(ROUTE), Stage::Normal);
    }
}

#[test]
fn a_fast_backend_is_left_alone() {
    let mut l = Load::new(true);
    l.learn();
    for _ in 0..20 {
        assert_eq!(l.second(600, 200, 20), 0);
    }
    assert_eq!(l.p.stage(ROUTE), Stage::Watch);
}

#[test]
fn stages_go_up_with_distress_and_come_down_when_it_ends() {
    let mut l = Load::new(true);
    l.learn();
    let mut stages = Vec::new();
    let mut shed = 0;
    for _ in 0..12 {
        shed = l.second(1000, 10, 500);
        stages.push(l.p.stage(ROUTE));
    }
    stages.dedup();
    assert_eq!(
        stages,
        [Stage::Normal, Stage::Watch, Stage::Clients, Stage::Route]
    );
    assert!(shed >= 900, "ten clients send a hundred each: {shed}");
    let spread = l.second(1000, 250, 500);
    assert!((780..=830).contains(&spread), "the route budget: {spread}");
    for _ in 0..40 {
        l.second(60, 30, 20);
    }
    assert_eq!(l.p.stage(ROUTE), Stage::Normal);
    assert_eq!(l.second(60, 30, 20), 0);
}

#[test]
fn without_enforcement_only_a_few_findings_are_left() {
    let mut l = Load::new(false);
    l.learn();
    for _ in 0..12 {
        assert_eq!(l.second(1000, 10, 500), 0);
    }
    l.now += 1;
    let notes = (0..1000)
        .filter(|_| {
            let ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
            matches!(l.p.request(ROUTE, ip, l.now), Outcome::Note(_))
        })
        .count();
    assert_eq!(notes, 5);
}

#[test]
fn a_new_route_learns_first() {
    let mut l = Load::new(true);
    for _ in 0..20 {
        assert_eq!(l.second(2000, 5, 900), 0);
    }
    assert_eq!(l.p.stage(ROUTE), Stage::Normal);
}

#[test]
fn the_guard_sees_responses_through_the_engine() {
    let own = object(ids::ADAPTIVE, &AdaptiveIr::default());
    let p = policy(&registry(), vec![own], |_| {});
    let (mut tx, v) = request(&p, "GET", "/", &[], None);
    assert_eq!(v.action, Action::Allow);
    assert!(tx.wants_response() && !tx.wants_response_body());
    let a = respond(&mut tx, 503, &[], &[b"busy"]);
    assert_eq!((a.refused, a.body), (None, b"busy".to_vec()));
}

#[test]
fn requests_that_never_reached_the_backend_are_no_distress() {
    let mut l = Load::new(true);
    l.learn();
    for _ in 0..20 {
        l.now += 1;
        for i in 0..600_u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xc633_6400 + i % 200));
            assert!(!matches!(
                l.p.request(ROUTE, Some(ip), l.now),
                Outcome::Shed(_)
            ));
            if i % 6 == 0 {
                l.p.response(ROUTE, 200, Duration::from_millis(20), l.now);
            } else {
                l.p.refused(ROUTE, l.now);
            }
        }
    }
    assert_eq!(l.p.stage(ROUTE), Stage::Watch);
}
