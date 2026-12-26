//! IP reputation through the engine, and the stages of adaptive protection on a scripted clock.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use fastwaf_core::{Action, PluginRegistry, Reason};
use fastwaf_inspect::guard::adaptive::{Outcome, Protection, Stage};
use fastwaf_inspect::guard::reputation::pack;
use fastwaf_ir::plugins::{AdaptiveIr, IpReputationIr, ReputationActionIr, ids};
use fastwaf_testkit::{object, policy, request, respond, rules, try_policy};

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
