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
fn an_account_counts_however_it_is_sent() {
    let limit = serde_json::json!({
        "perAccount": {"failures": 9, "periodMs": 600_000, "action": "block"}
    });
    let p = login_policy(limit);
    let json = "application/json";
    for (kind, body) in [
        (FORM, "user=ann&user=x1"),
        (FORM, "user=x2&user=ann"),
        (json, r#"{"user": ["ann"]}"#),
        (json, r#"{"User": "ann"}"#),
        ("text/plain", r#"{"user": "ann"}"#),
        ("text/plain", "user=ann"),
        ("text/plain", "{\"user\": \"ann\", \"p\": \"a=b\",}"),
        ("application/octet-stream", r#"{"user": "ann"}"#),
        (
            "multipart/form-data; boundary=b",
            "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nann\r\n--b--\r\n",
        ),
    ] {
        assert_ne!(login(&p, (kind, body), FAILED).0, Action::Block, "{body}");
    }
    let (action, status, _) = login(&p, (json, r#"{"user": "ann"}"#), FAILED);
    assert_eq!((action, status), (Action::Block, Some(429)));
    for _ in 0..9 {
        assert_eq!(
            login(&p, (json, r#"{"user": 380501}"#), FAILED).0,
            Action::Allow
        );
    }
    let number = login(&p, (json, r#"{"user": "380501"}"#), FAILED);
    assert_eq!(number.0, Action::Block);
    let many: Vec<String> = (0..9).map(|i| format!("user=m{i}")).collect();
    assert_eq!(login(&p, (FORM, &many.join("&")), FAILED).0, Action::Block);
}

#[test]
fn a_login_path_counts_in_every_reading() {
    let p = login_policy(serde_json::json!({
        "endpoints": [{
            "name": "readings", "path": "/login", "methods": ["POST"],
            "failureStatuses": [401], "failureLocations": []
        }],
        "perClient": {"failures": 3, "periodMs": 600_000, "action": "block"}
    }));
    let send = |path: &str| {
        let (mut tx, v) = request(&p, "POST", path, &[("content-type", FORM)], Some(b"user=a"));
        if tx.wants_response() {
            respond(&mut tx, 401, &[], &[b""]);
        }
        v
    };
    for path in ["/login;a=1", "/LOGIN", "/login/"] {
        assert_ne!(send(path).action, Action::Block, "{path}");
    }
    assert_eq!(send("/login").status, 429);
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

const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";

fn bot_policy(rules_json: serde_json::Value) -> std::sync::Arc<fastwaf_engine::CompiledPolicy> {
    let ir = serde_json::json!({"rules": rules_json, "difficulty": 8, "validSeconds": 3600});
    policy(&registry(), vec![object(ids::BOT_PROTECTION, &ir)], |_| {})
}

/// The cookie a browser would set after `page`.
fn solve(page: &str) -> String {
    let token = page
        .split("T=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let n = (0_u32..)
        .find(|n| {
            fastwaf_core::Digest::sha256(format!("{token}.{n}").as_bytes())
                .to_string()
                .starts_with("sha256:00")
        })
        .unwrap();
    format!("fw_ch={token}.{n}")
}

#[test]
fn a_browser_passes_the_challenge_and_its_cookie_is_its_own() {
    let p = bot_policy(serde_json::json!([{"name": "all", "action": "challenge"}]));
    let ask = |head: &[(&str, &str)], method: &str| request(&p, method, "/", head, None).1;
    let browser = [("user-agent", CHROME), ("accept", "text/html,*/*")];
    let v = ask(&browser, "GET");
    assert_eq!((v.reason, v.status), (Reason::BotProtection, 403));
    let page = String::from_utf8(v.block.unwrap().body.to_vec()).unwrap();
    assert!(page.contains("<script>") && !page.contains("{token}") && !page.contains("{bits}"));
    let cookie = solve(&page);
    let with = |cookie: &str, agent: &str| {
        let cookies = format!("a=b; {cookie}");
        ask(&[("user-agent", agent), ("cookie", &cookies)], "POST").action
    };
    assert_eq!(with(&cookie, CHROME), Action::Allow);
    assert_eq!(with(&cookie, "other"), Action::Block, "another client");
    let (signed, _) = cookie.rsplit_once('.').unwrap();
    let wrong = (0_u32..)
        .map(|n| format!("{signed}.{n}"))
        .find(|c| {
            let text = c.trim_start_matches("fw_ch=");
            !fastwaf_core::Digest::sha256(text.as_bytes())
                .to_string()
                .starts_with("sha256:00")
        })
        .unwrap();
    assert_eq!(with(&wrong, CHROME), Action::Block, "not solved");
    let end: u64 = cookie[6..].split('.').next().unwrap().parse().unwrap();
    let later = cookie.replacen(&end.to_string(), &(end - 5).to_string(), 1);
    assert_eq!(with(&later, CHROME), Action::Block, "not signed");
    for bad in [
        "fw_ch=",
        "fw_ch=1.2.3.4",
        "fw_ch=...",
        "fw_ch=1.99.\u{e9}.1",
    ] {
        assert_eq!(with(bad, CHROME), Action::Block, "{bad}");
    }
    // A program that takes no pages gets the plain refusal.
    let v = ask(
        &[("user-agent", CHROME), ("accept", "application/json")],
        "GET",
    );
    let body = String::from_utf8(v.block.unwrap().body.to_vec()).unwrap();
    assert!(!body.contains("script"), "{body}");
}

#[test]
fn the_first_rule_for_a_bot_acts() {
    let p = bot_policy(serde_json::json!([
        {"name": "ours", "userAgents": ["OurMonitor/"], "action": "allow"},
        {"name": "api", "paths": ["/api/*"], "signs": ["tool"], "action": {"tag": "tool"}},
        {"name": "tools", "signs": ["tool", "noUserAgent"], "action": "block"},
        {"name": "fakes", "signs": ["fakeBrowser"], "action": {"score": 2}},
        {"name": "crawlers", "signs": ["crawler"], "methods": ["POST"], "action": "block"}
    ]));
    let ask = |path: &str, head: &[(&str, &str)]| {
        let (tx, v) = request(&p, "GET", path, head, None);
        (v.action, rules(&tx))
    };
    let named = |n: &str| vec![format!("bot-protection.{n}")];
    let curl = [("user-agent", "curl/8.17.0")];
    assert_eq!(
        ask("/", &[("user-agent", "curl/8 ourmonitor/1")]).0,
        Action::Allow
    );
    assert_eq!(ask("/api/a", &curl), (Action::Tag, named("api")));
    assert_eq!(ask("/", &curl), (Action::Block, named("tools")));
    assert_eq!(ask("/", &[]), (Action::Block, named("tools")));
    assert_eq!(ask("/", &[("user-agent", CHROME)]).1, named("fakes"));
    let real = [
        ("user-agent", CHROME),
        ("accept-language", "uk"),
        ("accept-encoding", "gzip, br"),
    ];
    assert_eq!(ask("/", &real), (Action::Allow, vec![]));
    let bot = [(
        "user-agent",
        "Mozilla/5.0 (compatible; Examplebot/2.1) Chrome/146.0 Safari/537.36",
    )];
    assert_eq!(ask("/", &bot), (Action::Allow, vec![]));
    // Every reading of the path restricts, only a certain one exempts.
    let p = bot_policy(serde_json::json!([
        {"name": "open", "paths": ["/health/*"], "action": "allow"},
        {"name": "shut", "paths": ["/login"], "signs": ["tool"], "action": "block"}
    ]));
    for path in ["/login", "/login;a", "/Login/"] {
        let v = request(&p, "GET", path, &curl, None).1;
        assert_eq!(v.reason, Reason::BotProtection, "{path}");
    }
    let v = request(&p, "GET", "/health/..;/login", &curl, None).1;
    assert_eq!(v.action, Action::Block);
}

#[test]
fn discovery_records_what_the_backend_accepts() {
    let p = policy(
        &registry(),
        vec![object(ids::API_DISCOVERY, &serde_json::json!({}))],
        |_| {},
    );
    let ask = |path: &str, head: &[(&str, &str)], body: &str, status: u16| {
        let method = if body.is_empty() { "GET" } else { "POST" };
        let body = (!body.is_empty()).then_some(body.as_bytes());
        let (mut tx, v) = request(&p, method, path, head, body);
        assert_eq!(v.action, Action::Allow);
        respond(
            &mut tx,
            status,
            &[("content-type", "application/json; charset=utf-8")],
            &[b"{}"],
        );
    };
    let json = [
        ("content-type", "application/json"),
        ("authorization", "Bearer secret-token"),
    ];
    ask(
        "/disco/7/items?page=2&q=secret-word",
        &[("cookie", "a=b")],
        "",
        200,
    );
    ask(
        "/disco/8/items",
        &json,
        r#"{"name": "secret-name", "price": 1.5, "tags": ["x"]}"#,
        201,
    );
    ask(
        "/disco/9/items",
        &json,
        r#"{"name": "secret-name", "count": 3}"#,
        201,
    );
    ask("/disco/9/items", &json, r#"{"wrong": 1}"#, 422);
    let form = [("content-type", "application/x-www-form-urlencoded")];
    ask("/disco/form", &form, "user=secret-user&age=33", 200);
    ask("/disco/none", &[], "", 404);

    let l = fastwaf_core::inventory::listing();
    let seen: Vec<_> = l
        .endpoints
        .iter()
        .filter(|e| e.path.starts_with("/disco"))
        .collect();
    let names: Vec<_> = seen
        .iter()
        .map(|e| (e.method.as_str(), e.path.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("POST", "/disco/form"),
            ("GET", "/disco/{id}/items"),
            ("POST", "/disco/{id}/items")
        ]
    );
    let e = &seen[1].endpoint;
    assert_eq!((e.query["page"].integers, e.query["q"].strings), (1, 1));
    assert_eq!(e.credentials["cookie"], 1);
    assert!(e.answers.contains("application/json"));
    let e = &seen[2].endpoint;
    assert_eq!(
        (e.requests, e.credentials["bearer"], e.undocumented),
        (3, 3, None)
    );
    let body = &e.bodies["application/json"];
    assert_eq!(
        (
            body.objects,
            body.members["name"].strings,
            body.members["price"].numbers
        ),
        (2, 2, 1)
    );
    assert!(!body.members.contains_key("wrong"));
    let form = &seen[0].endpoint.bodies["application/x-www-form-urlencoded"];
    assert_eq!(
        (form.members["user"].strings, form.members["age"].integers),
        (1, 1)
    );
    assert!(!serde_json::to_string(&l).unwrap().contains("secret"));
}

/// Finds `virus`, fails on `broken` and keeps what it was given.
#[derive(Debug, Default)]
struct FakeScanner(std::sync::Mutex<Vec<Vec<u8>>>);

impl fastwaf_core::FileScanner for FakeScanner {
    fn scan(
        &self,
        _client: Option<std::net::IpAddr>,
        files: Vec<bytes::Bytes>,
    ) -> fastwaf_core::BoxFut<'static, fastwaf_core::ScanOutcome> {
        use fastwaf_core::ScanOutcome as O;
        let has = |t: &[u8]| files.iter().any(|f| f.windows(t.len()).any(|w| w == t));
        let out = if has(b"virus") {
            O::Found("Eicar Test/1".into())
        } else if has(b"broken") {
            O::Failed
        } else {
            O::Clean
        };
        self.0
            .lock()
            .unwrap()
            .extend(files.iter().map(|f| f.to_vec()));
        Box::pin(async move { out })
    }
}

#[tokio::test]
async fn uploaded_files_are_scanned_before_the_request_goes_on() {
    use fastwaf_testkit::upload;
    let with = |block: bool| {
        let ir = serde_json::json!({ "block": block });
        policy(&registry(), vec![object(ids::FILE_SCAN, &ir)], |_| {})
    };
    let form = |file: &str| {
        format!(
            "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nvirus in a field\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\n\r\n{file}\r\n--b--\r\n"
        )
    };
    let multipart = "multipart/form-data; boundary=b";
    let scanner = std::sync::Arc::new(FakeScanner::default());
    let p = with(true);
    let send = |kind: &'static str, body: String| {
        let (p, s) = (p.clone(), scanner.clone());
        async move { upload(&p, s, kind, body.as_bytes()).await }
    };
    assert_eq!(send(multipart, form("fine")).await.1.action, Action::Allow);
    assert_eq!(*scanner.0.lock().unwrap(), [b"fine"]);
    let (tx, v) = send(multipart, form("a virus")).await;
    assert_eq!((v.action, v.reason), (Action::Block, Reason::FileScan));
    assert!(rules(&tx).contains(&"file-scan.Eicar-Test-1".to_owned()));
    for kind in ["application/pdf", "image/svg+xml", "text/plain"] {
        let v = send(kind, "a virus".into()).await.1;
        assert_eq!(v.reason, Reason::FileScan, "{kind}");
    }
    scanner.0.lock().unwrap().clear();
    for (kind, body) in [
        ("application/json", r#"{"a": "virus"}"#),
        ("application/x-www-form-urlencoded", "a=virus"),
        ("application/x-ndjson", "{\"a\": \"virus\"}\n"),
    ] {
        assert_eq!(
            send(kind, body.into()).await.1.action,
            Action::Allow,
            "{kind}"
        );
    }
    assert!(scanner.0.lock().unwrap().is_empty(), "data is no file");
    for (kind, body) in [
        ("application/x-www-form-urlencoded", "<?php virus ?>"),
        ("application/xml", "\u{1}a virus"),
        ("application/xml", "<a>virus</a>"),
        ("application/x-ndjson", "a virus without a line end"),
    ] {
        let v = send(kind, body.into()).await.1;
        assert_eq!(v.action, Action::Block, "{kind}: {:?}", v.reason);
    }
    let outside = "a virus\r\n--b--\r\n";
    let v = send(multipart, outside.into()).await.1;
    assert_ne!(v.action, Action::Allow);
    let unnamed = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: application/pdf\r\n\r\na virus\r\n--b--\r\n";
    let v = send(multipart, unnamed.into()).await.1;
    assert_eq!(v.reason, Reason::FileScan);
    let v = send("application/pdf", "broken".into()).await.1;
    assert_eq!((v.action, v.reason), (Action::Block, Reason::InternalError));
    let (tx, v) = upload(&with(false), scanner, "application/pdf", b"a virus").await;
    assert_eq!(v.action, Action::Log);
    assert!(rules(&tx).contains(&"file-scan.Eicar-Test-1".to_owned()));
}

#[test]
fn requests_of_other_sites_are_refused() {
    let ir = serde_json::json!({"trustedOrigins": ["https://app.example.net", "https://*.example.org"],
        "exemptPaths": ["/pay/*"], "block": true});
    let p = policy(&registry(), vec![object(ids::CSRF, &ir)], |_| {});
    let ask = |method: &str, path: &str, head: &[(&str, &str)]| {
        request(&p, method, path, head, None).1.reason
    };
    let site = |s: &'static str| ("sec-fetch-site", s);
    let origin = |o: &'static str| ("origin", o);
    let ok: &[&[(&str, &str)]] = &[
        &[],
        &[site("same-origin")],
        &[site("none")],
        &[site("same-origin"), origin("null")],
        &[origin("https://www.example.com")],
        &[origin("https://WWW.example.com:443")],
        &[site("cross-site"), origin("https://app.example.net")],
        &[site("cross-site"), origin("https://a.b.example.org")],
    ];
    for h in ok {
        assert_eq!(ask("POST", "/", h), Reason::Allowed, "{h:?}");
    }
    let foreign: &[&[(&str, &str)]] = &[
        &[site("cross-site")],
        &[site("same-site"), origin("https://shop.example.com")],
        &[site("cross-site"), origin("https://www.example.com")],
        &[site("")],
        &[origin("null")],
        &[origin("https://evil.example")],
        &[origin("https://www.example.com.evil.example")],
        &[origin("https://www.example.com:8443")],
        &[origin("http://app.example.net")],
        &[origin("https://example.org")],
        &[origin("https://.example.org")],
        &[origin("https://notexample.org")],
    ];
    for h in foreign {
        assert_eq!(ask("DELETE", "/", h), Reason::Csrf, "{h:?}");
        assert_eq!(ask("GET", "/", h), Reason::Allowed, "{h:?}");
        assert_eq!(ask("POST", "/pay/return", h), Reason::Allowed, "{h:?}");
        assert_ne!(ask("POST", "/pay/..;/orders", h), Reason::Allowed);
    }
}

#[test]
fn security_headers_fill_in_what_the_backend_lacks() {
    let mut r = registry();
    fastwaf_inspect::response::register(&mut r);
    let answer = |replace: bool| {
        let ir = serde_json::json!({"set": {"x-frame-options": "DENY", "referrer-policy": "origin"},
            "remove": ["server", "x-powered-by"], "replace": replace});
        let p = policy(&r, vec![object(ids::SECURITY_HEADERS, &ir)], |_| {});
        let (mut tx, _) = request(&p, "GET", "/", &[], None);
        assert!(tx.wants_response() && !tx.wants_response_body());
        let head = [("server", "x/1"), ("x-frame-options", "SAMEORIGIN")];
        let a = respond(&mut tx, 200, &head, &[]);
        let set: Vec<String> = a
            .changes
            .iter()
            .flat_map(|c| &c.set_headers)
            .map(|h| {
                format!(
                    "{}={}",
                    String::from_utf8_lossy(&h.name),
                    String::from_utf8_lossy(&h.value)
                )
            })
            .collect();
        let removed: Vec<String> = a
            .changes
            .iter()
            .flat_map(|c| c.remove_headers.clone())
            .collect();
        assert_eq!(removed, ["server"]);
        set
    };
    assert_eq!(answer(false), ["referrer-policy=origin"]);
    assert_eq!(
        answer(true),
        ["referrer-policy=origin", "x-frame-options=DENY"]
    );
}
