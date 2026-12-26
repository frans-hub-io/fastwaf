//! Address lists of `ipReputation`: `FastWafRuleSet` objects of type `ipReputation`, and the
//! rule sets of the rule feed (type `virtualPatches` with rules on the client address only).
//!
//! A feed rule set has no categories of its own: the networks of its blocking rules become the
//! category `<name of the rule set>`, those of its counting rules `<name>.staged`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_ir::plugins::{IpRangesIr, IpSetIr};
use ipnet::IpNet;
use serde_json::Value;

/// Kind of the native document of type `ipReputation`.
pub const KIND: &str = "IpReputation";
/// Most addresses and networks in one policy, over all lists.
pub const MAX_ENTRIES: usize = 500_000;

/// Networks by category.
pub type Lists = BTreeMap<String, Vec<IpNet>>;

/// True for a category name: letters, digits, `-`, `_` and `.`, at most 63 characters.
pub fn valid_category(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// IPv4 networks written as IPv6 (`::ffff:198.51.100.0/120`) as IPv4: clients are compared so.
fn canonical(net: IpNet) -> IpNet {
    if let IpNet::V6(n) = net
        && let Some(bits) = n.prefix_len().checked_sub(96)
        && let Some(v4) = n.network().to_ipv4_mapped()
        && let Ok(n) = ipnet::Ipv4Net::new(v4, bits)
    {
        return IpNet::V4(n);
    }
    net
}

fn net(category: &str, text: &str) -> Result<IpNet, String> {
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
        .map(canonical)
        .map_err(|_| {
            let shown: String = text.chars().take(64).collect();
            format!("category {category}: {shown:?} is not an address or network")
        })
}

/// The lists of a native document ([`crate::ruleset::FastWafRuleSet::native`]).
pub fn lists(native: &Value) -> Result<Lists, String> {
    let mut out = Lists::new();
    if native["kind"] == KIND {
        for (category, list) in native["addresses"].as_object().into_iter().flatten() {
            if !valid_category(category) {
                return Err(format!(
                    "category {category:?}: 1 to 63 letters, digits, '-', '_' and '.' are allowed"
                ));
            }
            let nets = list
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| net(category, v.as_str().unwrap_or_default()))
                .collect::<Result<_, _>>()?;
            out.insert(category.clone(), nets);
        }
    } else {
        let name = native["metadata"]["name"].as_str().unwrap_or_default();
        for r in native["rules"].as_array().into_iter().flatten() {
            let nets = r["targets"]
                .as_array()
                .filter(|t| t.len() == 1 && t[0] == "client.ip")
                .and(r["match"].as_object())
                .filter(|m| m.len() == 1)
                .and_then(|m| m.get("ipMatch"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    format!(
                        "rule {} is not a list of client addresses (target client.ip, match ipMatch)",
                        r["id"].as_str().unwrap_or("?")
                    )
                })?;
            let category = if r["stage"] == "count" {
                format!("{name}.staged")
            } else {
                name.to_owned()
            };
            let list = out.entry(category.clone()).or_default();
            for v in nets {
                list.push(net(&category, v.as_str().unwrap_or_default())?);
            }
        }
    }
    if out.values().all(Vec::is_empty) {
        return Err("the rule set lists no addresses".to_owned());
    }
    Ok(out)
}

fn merge<T: Copy + Ord>(mut all: Vec<(T, T)>, next: fn(T) -> Option<T>) -> Vec<(T, T)> {
    all.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(all.len());
    for (first, last) in all {
        match out.last_mut() {
            Some(prev) if next(prev.1).is_none_or(|n| first <= n) => prev.1 = prev.1.max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// Packs lists into the address set of the data plane, overlapping and adjacent networks
/// merged; returns it with its number of ranges.
pub fn pack(lists: &Lists) -> (IpSetIr, usize) {
    let mut set = IpSetIr::default();
    let mut ranges = 0;
    for (category, nets) in lists {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in nets {
            match n {
                IpNet::V4(n) => v4.push((n.network().to_bits(), n.broadcast().to_bits())),
                IpNet::V6(n) => v6.push((n.network().to_bits(), n.broadcast().to_bits())),
            }
        }
        let v4 = merge(v4, |v: u32| v.checked_add(1));
        let v6 = merge(v6, |v: u128| v.checked_add(1));
        ranges += v4.len() + v6.len();
        let v4: Vec<u8> = v4
            .into_iter()
            .flat_map(|(a, b)| [a.to_be_bytes(), b.to_be_bytes()].concat())
            .collect();
        let v6: Vec<u8> = v6
            .into_iter()
            .flat_map(|(a, b)| [a.to_be_bytes(), b.to_be_bytes()].concat())
            .collect();
        set.categories.insert(
            category.clone(),
            IpRangesIr {
                v4: STANDARD.encode(v4),
                v6: STANDARD.encode(v6),
            },
        );
    }
    (set, ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lists_are_read_and_packed() {
        let l = lists(&json!({"kind": KIND, "addresses": {
            "scanner": ["198.51.100.0/25", "198.51.100.128/25", "203.0.113.7", "198.51.100.9"],
            "tor": ["2001:db8::/32"]
        }}))
        .unwrap();
        let (set, n) = pack(&l);
        assert_eq!(n, 3);
        assert_eq!(
            STANDARD.decode(&set.categories["scanner"].v4).unwrap(),
            [
                198, 51, 100, 0, 198, 51, 100, 255, 203, 0, 113, 7, 203, 0, 113, 7
            ]
        );
        assert_eq!(
            STANDARD.decode(&set.categories["tor"].v6).unwrap().len(),
            32
        );
        assert_eq!(
            pack(&Lists::from([(
                "all".into(),
                vec!["0.0.0.0/0".parse().unwrap()]
            )]))
            .1,
            1
        );
        for bad in [
            json!({"a b": ["198.51.100.1"]}),
            json!({"a": ["host.example"]}),
            json!({"a": []}),
        ] {
            assert!(lists(&json!({"kind": KIND, "addresses": bad})).is_err());
        }
    }

    #[test]
    fn mapped_addresses_become_ipv4() {
        for (text, want) in [
            ("::ffff:203.0.113.7", "203.0.113.7/32"),
            ("::ffff:198.51.100.0/120", "198.51.100.0/24"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("::/0", "::/0"),
        ] {
            assert_eq!(net("c", text), Ok(want.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn a_feed_rule_set_gives_its_networks_by_stage() {
        let doc = |rules: Value| json!({"kind": "VirtualPatchPack", "metadata": {"name": "ip-reputation"}, "rules": rules});
        let l = lists(&doc(json!([
            {"id": "ip-reputation-block-1", "targets": ["client.ip"], "match": {"ipMatch": ["198.51.100.0/24"]}, "stage": "block"},
            {"id": "ip-reputation-1-1", "targets": ["client.ip"], "match": {"ipMatch": ["203.0.113.9"]}, "stage": "count"}
        ])))
        .unwrap();
        assert_eq!(
            l.keys().collect::<Vec<_>>(),
            ["ip-reputation", "ip-reputation.staged"]
        );
        let e = lists(&doc(json!([
            {"id": "r-1", "targets": ["query.values"], "match": {"contains": "x"}}
        ])))
        .unwrap_err();
        assert!(e.contains("r-1"), "{e}");
    }
}
