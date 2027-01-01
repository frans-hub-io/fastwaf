//! Staging: which rules of a new version count and which block.
//!
//! A rule is known by the digest of its content. It counts until it was installed for the
//! staging window. When it changes a rule that blocks today, the old rule keeps blocking under
//! its id and the new one counts as `<id>.next`; both are visible in the object.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use serde_json::{Value, json};

use crate::format::{IP_RULE_SET, MAX_OBJECT_RULES, NEXT_SUFFIX, Pack, digest};

/// Networks in one IP reputation rule.
const CHUNK: usize = 1000;

/// When each rule (by digest) was first installed.
pub type FirstSeen = BTreeMap<String, DateTime<Utc>>;

/// Rules to write.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Staged {
    /// The rules of the object.
    pub rules: Vec<Value>,
    /// Rules (or networks) that count until their window ends.
    pub counting: usize,
    /// When the next one may block.
    pub next_at: Option<DateTime<Utc>>,
    /// Digests of the rules that count only until their window ends. A rule the pack itself ships
    /// with `stage: count` is not among them.
    pub waiting: BTreeSet<String>,
}

impl Staged {
    fn counts_until(&mut self, at: DateTime<Utc>, n: usize) {
        self.counting += n;
        self.next_at = Some(self.next_at.map_or(at, |x| x.min(at)));
    }
}

fn id(rule: &Value) -> &str {
    rule["id"].as_str().unwrap_or_default()
}

fn counts(rule: &Value) -> bool {
    rule["stage"] == "count"
}

fn with(rule: &Value, set: &[(&str, Value)]) -> Value {
    let mut r = rule.clone();
    if let Some(o) = r.as_object_mut() {
        for (k, v) in set {
            o.insert((*k).to_owned(), v.clone());
        }
    }
    r
}

/// Digest of a rule without its stage.
fn rule_digest(rule: &Value) -> String {
    let mut r = rule.clone();
    if let Some(o) = r.as_object_mut() {
        o.remove("stage");
    }
    digest(&r)
}

/// The rules of an installed object that block today, by id.
fn blocking(spec: Option<&Value>) -> BTreeMap<String, Value> {
    let Some(spec) = spec.filter(|s| s["action"] != "Log") else {
        return BTreeMap::new();
    };
    spec["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| !counts(r))
        .map(|r| (id(r).to_owned(), r.clone()))
        .collect()
}

/// The rules of `pack` for the object that now has `installed` as its spec. `seen` gets the
/// rules that are new; save it only after the object was written.
pub fn pack_rules(
    pack: &Pack,
    installed: Option<&Value>,
    seen: &mut FirstSeen,
    window: Duration,
    now: DateTime<Utc>,
) -> Staged {
    let old = blocking(installed);
    let mut out = Staged::default();
    for r in &pack.rules {
        let d = rule_digest(r);
        let before = old.get(id(r));
        if before.is_some_and(|b| rule_digest(b) == d) && !counts(r) {
            seen.entry(d).or_insert(now - window);
            out.rules.push(r.clone());
            continue;
        }
        let since = *seen.entry(d.clone()).or_insert(now);
        if counts(r) || now - since >= window {
            out.rules.push(r.clone());
        } else {
            out.counts_until(since + window, 1);
            out.waiting.insert(d);
            match before {
                Some(b) => {
                    out.rules.push(b.clone());
                    out.rules.push(with(
                        r,
                        &[
                            ("id", json!(format!("{}{NEXT_SUFFIX}", id(r)))),
                            ("stage", json!("count")),
                        ],
                    ));
                }
                None => out.rules.push(with(r, &[("stage", json!("count"))])),
            }
        }
    }
    out
}

/// The rules of an object without its pack: those of `waiting` whose window ended block, and a
/// changed rule takes the place of the one it was counting next to. Everything else stays as it
/// is, so the answer is what [`pack_rules`] gives for the same version.
pub fn promote(
    installed: &Value,
    waiting: &BTreeSet<String>,
    seen: &FirstSeen,
    window: Duration,
    now: DateTime<Utc>,
) -> Staged {
    let mut out = Staged::default();
    for r in installed["rules"].as_array().into_iter().flatten() {
        let base = id(r).strip_suffix(NEXT_SUFFIX).unwrap_or(id(r));
        let mut ready = with(r, &[("id", json!(base))]);
        if let Some(o) = ready.as_object_mut() {
            o.remove("stage");
        }
        let d = rule_digest(&ready);
        let since = seen.get(&d).filter(|_| counts(r) && waiting.contains(&d));
        match since {
            Some(since) if now - *since >= window => {
                match out.rules.iter_mut().find(|o| id(o) == base) {
                    Some(old) => *old = ready,
                    None => out.rules.push(ready),
                }
            }
            Some(since) => {
                out.counts_until(*since + window, 1);
                out.waiting.insert(d);
                out.rules.push(r.clone());
            }
            None => out.rules.push(r.clone()),
        }
    }
    out
}

/// Drops the rules no version of the pack has any more.
pub fn prune(seen: &mut FirstSeen, versions: &[Pack]) {
    let known: BTreeSet<String> = versions
        .iter()
        .flat_map(|p| &p.rules)
        .map(rule_digest)
        .collect();
    seen.retain(|d, _| known.contains(d));
}

fn networks(rule: &Value) -> impl Iterator<Item = IpNet> + '_ {
    rule["match"]["ipMatch"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str()?.parse().ok())
}

/// The rules of the IP reputation list. A list changes with almost every feed, so each network
/// has its own window: networks that arrived together share rules whose id carries the time
/// (`ip-reputation-<unix time>-<n>`), and the object itself is the record.
pub fn ip_rules(
    entries: &[IpNet],
    review_by: &str,
    installed: Option<&Value>,
    window: Duration,
    now: DateTime<Utc>,
) -> Staged {
    let mut block = BTreeSet::new();
    let mut since: BTreeMap<IpNet, i64> = BTreeMap::new();
    for r in installed
        .and_then(|s| s["rules"].as_array())
        .into_iter()
        .flatten()
    {
        let mark = id(r)
            .strip_prefix(IP_RULE_SET)
            .and_then(|s| s.trim_start_matches('-').split('-').next())
            .unwrap_or_default();
        match mark.parse::<i64>() {
            Ok(t) if counts(r) => since.extend(networks(r).map(|n| (n, t))),
            _ if !counts(r) => block.extend(networks(r)),
            _ => {}
        }
    }
    let mut groups: BTreeMap<Option<i64>, Vec<String>> = BTreeMap::new();
    for n in entries {
        let t = since.get(n).copied().unwrap_or_else(|| now.timestamp());
        let blocks = block.contains(n) || now.timestamp() - t >= window.num_seconds();
        groups
            .entry((!blocks).then_some(t))
            .or_default()
            .push(n.to_string());
    }
    let mut out = Staged::default();
    for (t, nets) in groups {
        if let Some(at) = t.and_then(|t| DateTime::from_timestamp(t, 0)) {
            out.counts_until(at + window, nets.len());
        }
        for (i, chunk) in nets.chunks(CHUNK).enumerate() {
            let (rule_id, stage) = match t {
                None => (format!("{IP_RULE_SET}-block-{i}"), "block"),
                Some(t) => (format!("{IP_RULE_SET}-{t}-{i}"), "count"),
            };
            out.rules.push(json!({
                "id": rule_id,
                "description": "Client address on the IP reputation list",
                "advisories": ["ip-reputation"],
                "reviewBy": review_by,
                "stage": stage,
                "severity": "critical",
                "targets": ["client.ip"],
                "match": {"ipMatch": chunk},
                "tags": ["reputation-ip"],
            }));
        }
    }
    out.rules.truncate(MAX_OBJECT_RULES);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{pack, rule_set_spec};

    fn t(h: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + h * 3600, 0).unwrap()
    }

    fn a_pack(version: &str, rules: &[(&str, &str)]) -> Pack {
        let rules: Vec<Value> = rules
            .iter()
            .map(|(id, needle)| {
                json!({
                    "id": id, "advisories": ["CVE-2027-0001"], "reviewBy": "2027-12-31",
                    "severity": "critical", "targets": ["path.normalized"], "match": {"contains": needle},
                })
            })
            .collect();
        pack(&json!({
            "apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack",
            "metadata": {"name": "demo", "version": version, "product": "Demo"},
            "rules": rules,
        }))
        .unwrap()
    }

    fn spec(p: &Pack, s: &Staged) -> Value {
        rule_set_spec(&p.version.to_string(), &p.product, "Block", &s.rules)
    }

    fn shape(s: &Staged) -> Vec<(String, bool)> {
        s.rules
            .iter()
            .map(|r| (id(r).to_owned(), counts(r)))
            .collect()
    }

    #[test]
    fn a_changed_rule_counts_next_to_the_one_that_blocks() {
        let day = Duration::hours(24);
        let mut seen = FirstSeen::new();
        let v1 = a_pack("1.0", &[("demo-1", "/old")]);
        let s = pack_rules(&v1, None, &mut seen, day, t(0));
        assert_eq!(shape(&s), [("demo-1".into(), true)]);
        assert_eq!(s.next_at, Some(t(24)));
        let obj = spec(&v1, &s);
        let s = pack_rules(&v1, Some(&obj), &mut seen, day, t(23));
        assert_eq!(s.counting, 1);
        let s = pack_rules(&v1, Some(&obj), &mut seen, day, t(24));
        assert_eq!(shape(&s), [("demo-1".into(), false)]);
        let obj = spec(&v1, &s);

        let v2 = a_pack("1.1", &[("demo-1", "/new"), ("demo-2", "/more")]);
        let s = pack_rules(&v2, Some(&obj), &mut seen, day, t(30));
        assert_eq!(
            shape(&s),
            [
                ("demo-1".into(), false),
                ("demo-1.next".into(), true),
                ("demo-2".into(), true)
            ]
        );
        assert_eq!(s.rules[0]["match"]["contains"], "/old");
        assert_eq!(s.rules[1]["match"]["contains"], "/new");
        let doc = json!({
            "apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack",
            "metadata": {"name": "demo", "version": "1.1", "product": "Demo"}, "rules": s.rules,
        });
        assert!(
            fastwaf_rules::pack::pack_from_value(&doc)
                .unwrap()
                .is_clean()
        );
        let obj = spec(&v2, &s);
        let s = pack_rules(&v2, Some(&obj), &mut seen, day, t(54));
        assert_eq!(
            shape(&s),
            [("demo-1".into(), false), ("demo-2".into(), false)]
        );
        assert_eq!(s.rules[0]["match"]["contains"], "/new");

        let back = pack_rules(&v1, Some(&spec(&v2, &s)), &mut seen, day, t(55));
        assert_eq!(shape(&back), [("demo-1".into(), false)]);
        assert_eq!(back.rules[0]["match"]["contains"], "/old");
    }

    #[test]
    fn promotion_without_the_pack_gives_the_same_rules() {
        let day = Duration::hours(24);
        let mut seen = FirstSeen::new();
        let v1 = a_pack("1.0", &[("demo-1", "/old"), ("demo-2", "/same")]);
        let s = pack_rules(&v1, None, &mut seen, day, t(0));
        let s = pack_rules(&v1, Some(&spec(&v1, &s)), &mut seen, day, t(24));
        let mut v2 = a_pack(
            "1.1",
            &[
                ("demo-1", "/new"),
                ("demo-2", "/same"),
                ("demo-3", "/more"),
                ("demo-4", "/watch"),
            ],
        );
        v2.rules[3]["stage"] = json!("count");
        let s = pack_rules(&v2, Some(&spec(&v1, &s)), &mut seen, day, t(30));
        assert_eq!((s.counting, s.waiting.len()), (2, 2));
        let obj = spec(&v2, &s);

        let early = promote(&obj, &s.waiting, &seen, day, t(53));
        assert_eq!(early, s, "nothing changes before the window ends");
        let old_state = promote(&obj, &BTreeSet::new(), &seen, day, t(54));
        assert_eq!(old_state.rules, s.rules, "unknown rules stay as they are");

        let done = promote(&obj, &s.waiting, &seen, day, t(54));
        assert_eq!(done, pack_rules(&v2, Some(&obj), &mut seen, day, t(54)));
        assert_eq!(done.rules, v2.rules);
        assert!(counts(&done.rules[3]), "the pack wants this one to count");
    }

    #[test]
    fn rules_that_already_block_are_not_weakened_when_the_feed_takes_over() {
        let mut seen = FirstSeen::new();
        let v1 = a_pack("1.0", &[("demo-1", "/a")]);
        let installed = rule_set_spec("1.0", "Demo", "Block", &v1.rules);
        let s = pack_rules(&v1, Some(&installed), &mut seen, Duration::hours(24), t(0));
        assert_eq!((s.counting, shape(&s)), (0, vec![("demo-1".into(), false)]));
        let counted = rule_set_spec("1.0", "Demo", "Log", &v1.rules);
        let s = pack_rules(
            &v1,
            Some(&counted),
            &mut FirstSeen::new(),
            Duration::hours(24),
            t(0),
        );
        assert_eq!(s.counting, 1);
    }

    #[test]
    fn every_network_has_its_own_window() {
        let day = Duration::hours(24);
        let nets = |l: &[&str]| l.iter().map(|s| s.parse().unwrap()).collect::<Vec<IpNet>>();
        let obj = |s: &Staged| rule_set_spec("1.0", "IP reputation", "Block", &s.rules);
        let s = ip_rules(&nets(&["203.0.113.1/32"]), "2027-12-31", None, day, t(0));
        assert_eq!((s.counting, s.rules.len()), (1, 1));
        let two = nets(&["203.0.113.1/32", "203.0.113.2/32"]);
        let s = ip_rules(&two, "2027-12-31", Some(&obj(&s)), day, t(20));
        assert_eq!((s.counting, s.next_at), (2, Some(t(24))));
        let s = ip_rules(&two, "2027-12-31", Some(&obj(&s)), day, t(25));
        assert_eq!((s.counting, s.next_at), (1, Some(t(44))));
        let s = ip_rules(&two, "2027-12-31", Some(&obj(&s)), day, t(44));
        assert_eq!((s.counting, s.rules.len()), (0, 1));
        assert_eq!(s.rules[0]["id"], "ip-reputation-block-0");
        let doc = json!({
            "apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack",
            "metadata": {"name": IP_RULE_SET, "version": "1.0", "product": "IP reputation"},
            "rules": s.rules,
        });
        let loaded = fastwaf_rules::pack::pack_from_value(&doc).unwrap();
        assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
    }
}
