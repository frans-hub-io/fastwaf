//! The controller and the client on one cluster in memory: which of them writes a pack, and that
//! they come to rest.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use common::{key, public_pem, sign};
use fastwaf_controller::config::{CvePackSettings, FeedClient, OnOff, PackSettings, PackSource};
use fastwaf_controller::ruleset::{FastWafRuleSet, PackStep, builtin_packs, plan_packs};
use fastwaf_fetch::signature::PublicKey;
use fastwaf_rule_feed::config::FeedConfig;
use fastwaf_rule_feed::format::Feed;
use fastwaf_rule_feed::sync::{Cluster, State, apply};
use serde_json::{Value, json};

const PACK: &str = "strapi";

/// Objects with resource versions, as the API server keeps them.
#[derive(Default)]
struct Api {
    objects: Mutex<BTreeMap<String, Value>>,
    state: Mutex<State>,
    writes: Mutex<u64>,
    /// Written by somebody else between the next read and write of the client.
    between: Mutex<Option<Value>>,
}

fn conflict() -> anyhow::Error {
    let status = kube::core::Status::failure("the object changed", "Conflict").with_code(409);
    kube::Error::Api(Box::new(status)).into()
}

impl Api {
    fn put(&self, mut o: Value) -> anyhow::Result<()> {
        let mut objects = self.objects.lock().unwrap();
        let name = o["metadata"]["name"].as_str().unwrap().to_owned();
        let have = objects
            .get(&name)
            .map(|h| &h["metadata"]["resourceVersion"]);
        if have.unwrap_or(&Value::Null) != &o["metadata"]["resourceVersion"] {
            return Err(conflict());
        }
        let mut n = self.writes.lock().unwrap();
        *n += 1;
        o["metadata"]["resourceVersion"] = json!(n.to_string());
        objects.insert(name, o);
        Ok(())
    }

    fn user_writes(&self, o: Value) {
        self.objects
            .lock()
            .unwrap()
            .remove(o["metadata"]["name"].as_str().unwrap());
        self.put(o).unwrap();
    }

    fn writes(&self) -> u64 {
        *self.writes.lock().unwrap()
    }

    fn get(&self, name: &str) -> Value {
        self.objects.lock().unwrap()[name].clone()
    }

    /// Owner and version of the pack.
    fn pack(&self) -> (String, String) {
        let o = self.get(PACK);
        let text = |v: &Value| v.as_str().unwrap_or("-").to_owned();
        (
            text(&o["metadata"]["labels"]["app.kubernetes.io/managed-by"]),
            text(&o["spec"]["version"]),
        )
    }
}

#[async_trait::async_trait]
impl Cluster for Api {
    async fn rule_sets(&self) -> anyhow::Result<BTreeMap<String, Value>> {
        let read = self.objects.lock().unwrap().clone();
        if let Some(o) = self.between.lock().unwrap().take() {
            self.user_writes(o);
        }
        Ok(read)
    }
    async fn write(&self, o: Value) -> anyhow::Result<()> {
        self.put(o)
    }
    async fn state(&self) -> anyhow::Result<State> {
        Ok(self.state.lock().unwrap().clone())
    }
    async fn save(&self, s: &State) -> anyhow::Result<()> {
        *self.state.lock().unwrap() = serde_json::from_value(serde_json::to_value(s)?)?;
        Ok(())
    }
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

/// One installation: an image with built-in packs of `image`, and a feed with packs of `feed`.
struct Installation {
    api: Api,
    image: &'static str,
    feed: &'static str,
    on: bool,
    pin: Option<&'static str>,
    settings: BTreeMap<String, PackSettings>,
    source: PackSource,
}

impl Installation {
    fn new(image: &'static str, feed: &'static str) -> Self {
        Installation {
            api: Api::default(),
            image,
            feed,
            on: true,
            pin: None,
            settings: BTreeMap::new(),
            source: PackSource::Builtin,
        }
    }

    /// One pass of the controller.
    fn controller(&self) {
        let feed = FeedClient {
            enabled: self.on,
            virtual_patches: self.on,
            without: self
                .settings
                .iter()
                .filter(|(_, s)| !s.enabled)
                .map(|(n, _)| n.clone())
                .collect(),
            pinned: self
                .pin
                .iter()
                .map(|v| (PACK.to_owned(), (*v).to_owned()))
                .collect(),
        };
        let settings = CvePackSettings {
            default: OnOff::On,
            source: self.source,
            packs: self.settings.clone(),
            feed,
        };
        let mut wanted = builtin_packs(&self.settings);
        for o in &mut wanted {
            o.spec.version = Some(self.image.to_owned());
        }
        let objects: BTreeMap<String, FastWafRuleSet> = self
            .api
            .objects
            .lock()
            .unwrap()
            .iter()
            .map(|(n, o)| (n.clone(), serde_json::from_value(o.clone()).unwrap()))
            .collect();
        let have = objects.iter().map(|(n, o)| (n.as_str(), o)).collect();
        for step in plan_packs(&settings, &wanted, &have) {
            match step {
                PackStep::Create(o) | PackStep::Replace(o) => {
                    self.api.put(serde_json::to_value(*o).unwrap()).unwrap();
                }
                PackStep::Delete(name) => {
                    self.api.objects.lock().unwrap().remove(&name);
                }
            }
        }
    }

    /// One check of the client.
    async fn client(&self) -> State {
        if !self.on {
            return State::default();
        }
        let mut packs: Vec<Value> = fastwaf_rules::CVE_PACKS
            .iter()
            .map(|(_, text)| serde_saphyr::from_str(text).unwrap())
            .collect();
        for p in &mut packs {
            p["metadata"]["version"] = json!(self.feed);
        }
        let f = Feed {
            format: 1,
            kind: "FastWafFeed".into(),
            sequence: self.feed.rsplit('.').next().unwrap().parse().unwrap(),
            created_at: now(),
            expires_at: now() + chrono::Duration::days(30),
            packs,
            ip_reputation: Vec::new(),
        };
        let pin = self.pin.map_or(String::new(), |v| {
            format!(", packs: {{{PACK}: {{version: '{v}'}}}}")
        });
        let first = self.source == PackSource::Builtin;
        let cfg = FeedConfig::parse(&format!(
            "namespace: fastwaf-system\nsource: {{oci: 'registry.example.com/feed:stable'}}\npublicKeyFile: /none\nvirtualPatches: {{builtinFirst: {first}{pin}}}\n"
        ))
        .unwrap();
        let k = PublicKey::from_pem(public_pem(&key(1)).as_bytes()).unwrap();
        apply(&cfg, &self.api, &[], &k, &Ok(sign(&f, &key(1))), now())
            .await
            .unwrap()
    }

    /// Both run, in both orders, until nobody has anything to write; the owner and the version.
    async fn settle(&self) -> (String, String) {
        self.controller();
        self.client().await;
        self.controller();
        let quiet = self.api.writes();
        for _ in 0..3 {
            let s = self.client().await;
            assert!(s.problems.is_empty(), "{:?}", s.problems);
            self.controller();
        }
        assert_eq!(self.api.writes(), quiet, "the two write in turns");
        self.api.pack()
    }
}

fn is(owner: &str, version: &str) -> (String, String) {
    (owner.to_owned(), version.to_owned())
}

const CONTROLLER: &str = "fastwaf-controller";
const FEED: &str = "fastwaf-feed";

#[tokio::test]
async fn built_in_packs_come_first_and_the_feed_takes_over() {
    let i = Installation::new("2027.1.1", "2027.1.1");
    i.controller();
    assert_eq!(i.api.pack(), is(CONTROLLER, "2027.1.1"));
    let before = i.api.get(PACK)["spec"]["rules"].clone();
    assert_eq!(i.settle().await, is(FEED, "2027.1.1"));
    assert_eq!(
        i.api.get(PACK)["spec"]["rules"],
        before,
        "the same version keeps blocking"
    );
    assert_eq!(
        i.api.objects.lock().unwrap().len(),
        fastwaf_rules::CVE_PACKS.len()
    );
}

#[tokio::test]
async fn a_check_before_the_controller_runs_waits_for_it() {
    let i = Installation::new("2027.1.1", "2027.1.1");
    let s = i.client().await;
    assert!(s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(s.notes.len(), fastwaf_rules::CVE_PACKS.len());
    assert_eq!(i.api.writes(), 0);
    assert_eq!(i.settle().await, is(FEED, "2027.1.1"));
    let rules = &i.api.get(PACK)["spec"]["rules"];
    assert!(
        rules
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["stage"] != "count")
    );
}

#[tokio::test]
async fn an_image_upgrade_and_a_downgrade() {
    let mut i = Installation::new("2027.1.1", "2027.1.5");
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
    i.image = "2027.1.4";
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
    i.image = "2027.1.9";
    assert_eq!(i.settle().await, is(CONTROLLER, "2027.1.9"));
    i.feed = "2027.1.12";
    assert_eq!(i.settle().await, is(FEED, "2027.1.12"));
    i.image = "2027.1.1";
    assert_eq!(i.settle().await, is(FEED, "2027.1.12"));
}

#[tokio::test]
async fn a_downgrade_of_a_built_in_pack_follows_the_image() {
    let mut i = Installation::new("2027.1.9", "2027.1.5");
    assert_eq!(i.settle().await, is(CONTROLLER, "2027.1.9"));
    i.image = "2027.1.4";
    i.controller();
    assert_eq!(i.api.pack(), is(CONTROLLER, "2027.1.4"));
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
}

#[tokio::test]
async fn turning_the_feed_off_keeps_the_newer_pack_until_the_image_has_it() {
    let mut i = Installation::new("2027.1.1", "2027.1.5");
    i.settle().await;
    i.on = false;
    i.settings.insert(
        PACK.into(),
        PackSettings {
            action: fastwaf_controller::crd::PatchActionSpec::Log,
            ..PackSettings::default()
        },
    );
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
    assert_eq!(i.api.get(PACK)["spec"]["action"], "Log");
    i.image = "2027.1.5";
    assert_eq!(i.settle().await, is(CONTROLLER, "2027.1.5"));
    let annotations = &i.api.get(PACK)["metadata"]["annotations"];
    assert!(
        annotations
            .get("fastwaf.franshub.io/feed-sequence")
            .is_none()
    );
    i.on = true;
    i.settings.clear();
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
}

#[tokio::test]
async fn a_rule_set_of_the_user_with_the_same_name_is_left_alone() {
    let theirs = json!({
        "apiVersion": "fastwaf.franshub.io/v1beta1", "kind": "FastWafRuleSet",
        "metadata": {"name": PACK, "namespace": "fastwaf-system"},
        "spec": {"type": "VirtualPatches", "version": "0.1", "rules": []},
    });
    let mut i = Installation::new("2027.1.1", "2027.1.5");
    i.api.user_writes(theirs);
    let before = i.api.get(PACK);
    i.settle().await;
    let s = i.client().await;
    assert!(s.notes.iter().any(|n| n.starts_with(PACK)), "{:?}", s.notes);
    i.on = false;
    i.settle().await;
    assert_eq!(i.api.get(PACK), before);
}

#[tokio::test]
async fn a_pin_wins_over_the_image() {
    let mut i = Installation::new("2027.1.9", "2027.1.5");
    i.pin = Some("2027.1.5");
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
    i.image = "2027.1.12";
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
    i.pin = None;
    assert_eq!(i.settle().await, is(CONTROLLER, "2027.1.12"));
}

#[tokio::test]
async fn a_pack_that_is_turned_off_or_deleted() {
    let mut i = Installation::new("2027.1.1", "2027.1.5");
    i.settle().await;
    i.api.objects.lock().unwrap().remove(PACK);
    i.controller();
    assert_eq!(i.api.pack(), is(CONTROLLER, "2027.1.1"), "back at once");
    i.on = false;
    i.settings.insert(
        PACK.into(),
        PackSettings {
            enabled: false,
            ..PackSettings::default()
        },
    );
    i.controller();
    assert!(!i.api.objects.lock().unwrap().contains_key(PACK));
}

#[tokio::test]
async fn with_an_external_source_only_the_feed_writes() {
    let mut i = Installation::new("2027.1.9", "2027.1.5");
    i.source = PackSource::External;
    i.controller();
    assert_eq!(i.api.writes(), 0);
    assert_eq!(i.settle().await, is(FEED, "2027.1.5"));
}

#[tokio::test]
async fn a_write_in_between_is_not_overwritten() {
    let i = Installation::new("2027.1.1", "2027.1.5");
    i.controller();
    let mut newer = i.api.get(PACK);
    newer["spec"]["version"] = json!("2027.1.9");
    newer["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    *i.api.between.lock().unwrap() = Some(newer);
    let s = i.client().await;
    assert!(s.conflict);
    assert_eq!(i.api.pack(), is(CONTROLLER, "2027.1.9"));
    let s = i.client().await;
    assert!(!s.conflict && s.problems.is_empty(), "{:?}", s.problems);
    assert_eq!(i.api.pack(), is(CONTROLLER, "2027.1.9"));
}
