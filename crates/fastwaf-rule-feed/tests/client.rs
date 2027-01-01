//! The client against a cluster in memory: what it takes from a feed and what it refuses.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use aws_lc_rs::signature::Ed25519KeyPair;
use chrono::{DateTime, Utc};
use common::{key, public_pem, sign};
use fastwaf_fetch::signature::PublicKey;
use fastwaf_rule_feed::config::FeedConfig;
use fastwaf_rule_feed::format::{Feed, IpList};
use fastwaf_rule_feed::sync::{Cluster, DEFAULT_PACK, MANAGED_BY, SEQUENCE, State, apply};
use serde_json::{Value, json};

#[derive(Default)]
struct Memory {
    objects: Mutex<BTreeMap<String, Value>>,
    state: Mutex<State>,
    writes: Mutex<usize>,
}

#[async_trait::async_trait]
impl Cluster for Memory {
    async fn rule_sets(&self) -> anyhow::Result<BTreeMap<String, Value>> {
        Ok(self.objects.lock().unwrap().clone())
    }
    async fn write(&self, o: Value) -> anyhow::Result<()> {
        let name = o["metadata"]["name"].as_str().unwrap().to_owned();
        self.objects.lock().unwrap().insert(name, o);
        *self.writes.lock().unwrap() += 1;
        Ok(())
    }
    async fn state(&self) -> anyhow::Result<State> {
        Ok(self.state.lock().unwrap().clone())
    }
    async fn save(&self, s: &State) -> anyhow::Result<()> {
        *self.state.lock().unwrap() = serde_json::from_str(&serde_json::to_string(s)?)?;
        Ok(())
    }
}

impl Memory {
    fn get(&self, name: &str) -> Value {
        self.objects.lock().unwrap()[name].clone()
    }
    fn rules(&self, name: &str) -> Vec<String> {
        self.get(name)["spec"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {} {}",
                    r["id"].as_str().unwrap(),
                    r["stage"].as_str().unwrap_or("block"),
                    r["match"]["contains"].as_str().unwrap_or("-")
                )
            })
            .collect()
    }
}

fn at(h: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + h * 3600, 0).unwrap()
}

fn pack(name: &str, version: &str, needle: &str) -> Value {
    json!({
        "apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack",
        "metadata": {"name": name, "version": version, "product": "Demo"},
        "rules": [{
            "id": format!("{name}-1"), "advisories": ["CVE-2027-0001"], "reviewBy": "2027-12-31",
            "severity": "critical", "targets": ["path.normalized"], "match": {"contains": needle},
        }],
    })
}

fn feed(sequence: u64, packs: Vec<Value>) -> Feed {
    Feed {
        format: 1,
        kind: "FastWafFeed".into(),
        sequence,
        created_at: at(0),
        expires_at: at(24 * 30),
        packs,
        ip_reputation: vec![IpList {
            version: format!("1.{sequence}"),
            review_by: "2027-12-31".into(),
            entries: vec!["203.0.113.7".into(), "198.51.100.0/24".into()],
        }],
    }
}

fn config(extra: &str) -> FeedConfig {
    FeedConfig::parse(&format!(
        "namespace: fastwaf-system\nsource: {{url: https://rules.example.com/feed.json}}\npublicKeyFile: /none\n{extra}"
    ))
    .unwrap()
}

async fn go(c: &Memory, cfg: &FeedConfig, f: &Feed, now: DateTime<Utc>) -> State {
    signed(c, cfg, f, &key(1), now).await
}

async fn signed(
    c: &Memory,
    cfg: &FeedConfig,
    f: &Feed,
    with: &Ed25519KeyPair,
    now: DateTime<Utc>,
) -> State {
    let pinned = PublicKey::from_pem(public_pem(&key(1)).as_bytes()).unwrap();
    let all = ["feeds.ipReputation".to_owned()];
    apply(cfg, c, &all, &pinned, &Ok(sign(f, with)), now)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_new_pack_counts_first_then_blocks_and_can_go_back() {
    let c = Memory::default();
    let cfg = config("");
    let v1 = pack("demo", "1.0", "/a");
    let v2 = pack("demo", "1.1", "/b");
    let f1 = feed(1, vec![v1.clone()]);
    let s = go(&c, &cfg, &f1, at(0)).await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(c.rules("demo"), ["demo-1 count /a"]);
    let o = c.get("demo");
    assert_eq!(o["metadata"]["labels"][DEFAULT_PACK], "true");
    assert_eq!(o["metadata"]["labels"][MANAGED_BY], "fastwaf-feed");
    assert_eq!(o["metadata"]["annotations"][SEQUENCE], "1");
    assert_eq!(o["spec"]["type"], "VirtualPatches");

    go(&c, &cfg, &f1, at(1)).await;
    assert_eq!(
        *c.writes.lock().unwrap(),
        1,
        "nothing to change, nothing written"
    );
    go(&c, &cfg, &f1, at(24)).await;
    assert_eq!(c.rules("demo"), ["demo-1 block /a"]);

    let f2 = feed(2, vec![v1, v2]);
    let s = go(&c, &cfg, &f2, at(30)).await;
    assert_eq!(c.rules("demo"), ["demo-1 block /a", "demo-1.next count /b"]);
    assert_eq!(s.rule_sets["demo"].next_at, Some(at(54)));
    go(&c, &cfg, &f2, at(54)).await;
    assert_eq!(c.rules("demo"), ["demo-1 block /b"]);

    let pinned = config("virtualPatches: {packs: {demo: {version: '1.0'}}}\n");
    let s = go(&c, &pinned, &f2, at(55)).await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(c.rules("demo"), ["demo-1 block /a"]);
    assert!(s.rule_sets["demo"].pinned);
    let f3 = feed(3, vec![pack("demo", "1.2", "/c")]);
    let s = go(&c, &pinned, &f3, at(56)).await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(
        c.rules("demo"),
        ["demo-1 block /a"],
        "the pinned version stays"
    );
}

#[tokio::test]
async fn wrong_old_changed_and_expired_feeds_are_refused() {
    let c = Memory::default();
    let cfg = config("");
    let good = feed(5, vec![pack("demo", "1.5", "/a")]);
    let s = signed(&c, &cfg, &good, &key(2), at(0)).await;
    assert!(
        s.problems[0].contains("does not verify"),
        "{:?}",
        s.problems
    );
    assert!(c.objects.lock().unwrap().is_empty());
    go(&c, &cfg, &good, at(0)).await;

    let refused = async |f: Feed, now, why: &str| {
        let before = c.objects.lock().unwrap().clone();
        let s = go(&c, &cfg, &f, now).await;
        assert!(
            s.problems.iter().any(|p| p.contains(why)),
            "{why}: {:?}",
            s.problems
        );
        assert_eq!(s.sequence, 5, "{why}");
        assert_eq!(*c.objects.lock().unwrap(), before, "{why}");
    };
    refused(feed(4, vec![pack("demo", "1.6", "/x")]), at(1), "is older").await;
    refused(
        feed(5, vec![pack("demo", "1.6", "/x")]),
        at(1),
        "other content",
    )
    .await;
    refused(
        feed(6, vec![pack("demo", "1.6", "/x")]),
        at(24 * 30),
        "expired",
    )
    .await;

    c.state.lock().unwrap().sequence = 0;
    let s = go(&c, &cfg, &feed(4, vec![pack("demo", "1.6", "/x")]), at(1)).await;
    assert!(
        s.problems[0].contains("is older"),
        "a lost state does not allow a downgrade"
    );

    let older = feed(6, vec![pack("demo", "1.4", "/x")]);
    let s = go(&c, &cfg, &older, at(1)).await;
    assert!(
        s.problems
            .iter()
            .any(|p| p.contains("older than the installed"))
    );
    let same = feed(7, vec![pack("demo", "1.5", "/x")]);
    let s = go(&c, &cfg, &same, at(1)).await;
    assert!(
        s.problems.iter().any(|p| p.contains("other content")),
        "{:?}",
        s.problems
    );
    assert_eq!(c.rules("demo"), ["demo-1 count /a"]);
}

#[tokio::test]
async fn one_bad_pack_and_foreign_objects_do_not_stop_the_others() {
    let c = Memory::default();
    let theirs = json!({"metadata": {"name": "mine"}, "spec": {"version": "1.0", "rules": []}});
    c.objects
        .lock()
        .unwrap()
        .insert("mine".into(), theirs.clone());
    let mut bad = pack("bad", "1.0", "/a");
    bad["rules"][0]["action"] = json!("allow");
    let f = feed(
        1,
        vec![bad, pack("mine", "2.0", "/a"), pack("demo", "1.0", "/a")],
    );
    let s = go(&c, &config(""), &f, at(0)).await;
    assert_eq!(s.problems.len(), 1, "{:?}", s.problems);
    assert_eq!(s.notes.len(), 1, "{:?}", s.notes);
    assert_eq!(c.get("mine"), theirs);
    assert_eq!(c.rules("demo"), ["demo-1 count /a"]);
    assert!(s.succeeded_at.is_none());
}

#[tokio::test]
async fn the_reputation_list_needs_its_feature_and_honours_exceptions() {
    let c = Memory::default();
    let cfg = config("ipReputation: {enabled: true, except: [198.51.100.9/32]}\n");
    let f = feed(1, vec![pack("demo", "1.0", "/a")]);
    let pinned = PublicKey::from_pem(public_pem(&key(1)).as_bytes()).unwrap();
    let document = Ok(sign(&f, &key(1)));
    let s = apply(&cfg, &c, &[], &pinned, &document, at(0))
        .await
        .unwrap();
    assert_eq!(s.problems.len(), 1, "{:?}", s.problems);
    assert!(s.problems[0].contains("feeds.ipReputation"));
    assert_eq!(
        c.rules("demo"),
        ["demo-1 count /a"],
        "packs need no license"
    );
    assert!(!c.objects.lock().unwrap().contains_key("ip-reputation"));
    let s = go(&c, &cfg, &f, at(0)).await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    let r = c.get("ip-reputation")["spec"]["rules"][0].clone();
    assert_eq!(r["match"]["ipMatch"], json!(["203.0.113.7/32"]));
    assert_eq!(r["stage"], "count");

    let s = apply(&cfg, &c, &[], &pinned, &document, at(1))
        .await
        .unwrap();
    assert_eq!(s.problems.len(), 1, "{:?}", s.problems);
    assert!(c.objects.lock().unwrap().contains_key("ip-reputation"));
}

#[tokio::test]
async fn an_unreachable_feed_is_recorded_and_changes_nothing() {
    let c = Memory::default();
    let cfg = config("");
    let good = go(&c, &cfg, &feed(1, vec![pack("demo", "1.0", "/a")]), at(0)).await;
    let before = c.objects.lock().unwrap().clone();
    let pinned = PublicKey::from_pem(public_pem(&key(1)).as_bytes()).unwrap();
    let down = Err("rules.example.com: connection refused".to_owned());
    let s = apply(&cfg, &c, &[], &pinned, &down, at(6)).await.unwrap();
    assert!(
        s.problems[0].contains("connection refused") && s.problems[0].contains("stay in force"),
        "{:?}",
        s.problems
    );
    assert_eq!(*c.objects.lock().unwrap(), before);
    assert_eq!(
        (s.sequence, s.succeeded_at, s.checked_at),
        (1, good.succeeded_at, Some(at(6)))
    );
    assert_eq!(c.state().await.unwrap().problems, s.problems);
}

#[tokio::test]
async fn a_pack_the_feed_does_not_have_is_a_problem_only_when_it_is_pinned() {
    let c = Memory::default();
    let f = feed(1, vec![pack("demo", "1.0", "/a")]);
    let cfg = config("virtualPatches: {packs: {other: {action: Log}, off: {enabled: false}}}\n");
    let s = go(&c, &cfg, &f, at(0)).await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(s.notes, ["pack other: not in the feed"]);
    let cfg = config("virtualPatches: {packs: {other: {version: '1.0'}}}\n");
    let s = go(&c, &cfg, &f, at(0)).await;
    assert_eq!(s.problems, ["pack other: not in the feed"]);
}
