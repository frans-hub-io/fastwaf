//! The feed document.
//!
//! ```json
//! {
//!   "format": 1,
//!   "kind": "FastWafFeed",
//!   "sequence": 42,
//!   "createdAt": "2027-01-10T08:00:00Z",
//!   "expiresAt": "2027-02-09T08:00:00Z",
//!   "packs": [{"apiVersion": "rules.fastwaf.franshub.io/v1", "kind": "VirtualPatchPack", "...": "..."}],
//!   "ipReputation": [{"version": "2027.1.10", "reviewBy": "2027-02-09", "entries": ["203.0.113.0/24"]}]
//! }
//! ```
//!
//! `sequence` grows with every published feed. `packs` holds several versions of a pack, so that
//! a client can go back to an older one with a feed that is current.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use fastwaf_fetch::signature::PublicKey;
pub use fastwaf_rules::pack::PackVersion as Version;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest as _;

/// `format`.
pub const FORMAT: u32 = 1;
/// `kind`.
pub const KIND: &str = "FastWafFeed";
/// File name and OCI layer title of the document.
pub const FEED_FILE: &str = "feed.json";
/// File name and OCI layer title of the signature (base64 of 64 bytes).
pub const SIGNATURE_FILE: &str = "feed.json.sig";
/// Largest document.
pub const MAX_FEED_BYTES: u64 = 16 * 1024 * 1024;
/// Largest number of addresses and networks in one IP reputation list (the list is stored in one
/// Kubernetes object).
pub const MAX_IP_ENTRIES: usize = 50_000;
/// Rules of one rule set object.
pub const MAX_OBJECT_RULES: usize = 1000;
/// Suffix of a changed rule that counts next to the rule it will replace.
pub const NEXT_SUFFIX: &str = ".next";
/// Name of the IP reputation rule set; no pack may use it.
pub const IP_RULE_SET: &str = "ip-reputation";

const MAX_RULE_ID: usize = 32;

/// A feed document.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Feed {
    /// [`FORMAT`].
    pub format: u32,
    /// [`KIND`].
    pub kind: String,
    /// Grows with every published feed.
    pub sequence: u64,
    /// When it was built.
    pub created_at: DateTime<Utc>,
    /// Clients take nothing from it after this time.
    pub expires_at: DateTime<Utc>,
    /// `VirtualPatchPack` documents.
    #[serde(default)]
    pub packs: Vec<Value>,
    /// Versions of the IP reputation list.
    #[serde(default)]
    pub ip_reputation: Vec<IpList>,
}

/// One version of the IP reputation list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpList {
    /// Version.
    pub version: String,
    /// Date by which the list is reviewed again (`YYYY-MM-DD`).
    pub review_by: String,
    /// Addresses and networks.
    pub entries: Vec<String>,
}

/// One version of a pack, checked.
#[derive(Clone, Debug)]
pub struct Pack {
    /// Name.
    pub name: String,
    /// Version.
    pub version: Version,
    /// Protected product.
    pub product: String,
    /// The rules as written in the document.
    pub rules: Vec<Value>,
    /// Digest of the whole pack.
    pub digest: String,
}

/// `sha256:<hex>`.
pub fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}

/// Digest of the canonical JSON.
pub fn digest(v: &Value) -> String {
    sha256(&fastwaf_ir::canonical::value_to_canonical_vec(v).unwrap_or_default())
}

/// Checks a pack document: it must load without a single diagnostic.
pub fn pack(doc: &Value) -> Result<Pack, String> {
    let loaded = fastwaf_rules::pack::pack_from_value(doc).map_err(|e| e.to_string())?;
    let name = loaded.pack.name.clone();
    if let Some(d) = loaded.diagnostics.first() {
        return Err(format!("pack {name}: {d:?}"));
    }
    if name == IP_RULE_SET {
        return Err(format!("the name {IP_RULE_SET} is reserved"));
    }
    let version = Version::parse(&loaded.pack.version).ok_or_else(|| {
        format!(
            "pack {name}: version {:?} is not numbers with dots",
            loaded.pack.version
        )
    })?;
    let rules = doc["rules"].as_array().cloned().unwrap_or_default();
    if rules.is_empty() || rules.len() * 2 > MAX_OBJECT_RULES {
        return Err(format!(
            "pack {name}: needs 1 to {} rules",
            MAX_OBJECT_RULES / 2
        ));
    }
    let mut ids = BTreeSet::new();
    for r in &rules {
        let id = r["id"].as_str().unwrap_or_default();
        if !ids.insert(id) {
            return Err(format!("pack {name}: rule {id} is there twice"));
        }
        if id.len() + NEXT_SUFFIX.len() > MAX_RULE_ID || id.ends_with(NEXT_SUFFIX) {
            return Err(format!(
                "pack {name}: rule id {id} must have at most {} characters and not end with {NEXT_SUFFIX}",
                MAX_RULE_ID - NEXT_SUFFIX.len()
            ));
        }
    }
    Ok(Pack {
        name,
        version,
        product: loaded.pack.product.clone(),
        digest: digest(doc),
        rules,
    })
}

/// Parses an address or network of the reputation list; refuses ranges that no public list may
/// hold and networks so large that they would block much of the internet.
pub fn ip_entry(s: &str) -> Result<IpNet, String> {
    let net = s
        .parse::<IpNet>()
        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("{s:?} is not an address or a network"))?
        .trunc();
    let least = if net.addr().is_ipv4() { 12 } else { 24 };
    if net.prefix_len() < least {
        return Err(format!("{s}: networks larger than /{least} are refused"));
    }
    let local = match net.addr() {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.to_ipv4_mapped().is_some()
        }
    };
    if local {
        return Err(format!("{s}: not a public address"));
    }
    Ok(net)
}

/// Checks one version of the list; the entries come back sorted and without duplicates.
pub fn ip_list(l: &IpList) -> Result<(Version, Vec<IpNet>), String> {
    let at = |e: String| format!("IP reputation {}: {e}", l.version);
    let version =
        Version::parse(&l.version).ok_or_else(|| at("version is not numbers with dots".into()))?;
    if fastwaf_rules::pack::ReviewDate::parse(&l.review_by).is_none() {
        return Err(at("reviewBy must be a date YYYY-MM-DD".into()));
    }
    if l.entries.is_empty() || l.entries.len() > MAX_IP_ENTRIES {
        return Err(at(format!("needs 1 to {MAX_IP_ENTRIES} entries")));
    }
    let nets = l
        .entries
        .iter()
        .map(|e| ip_entry(e))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(at)?;
    Ok((version, nets.into_iter().collect()))
}

impl Feed {
    /// Parses the document; packs are checked one by one later, so that one bad pack does not
    /// hold back the others.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Head {
            format: u32,
            kind: String,
        }
        let h: Head =
            serde_json::from_slice(bytes).map_err(|e| format!("not a feed document: {e}"))?;
        if h.kind != KIND {
            return Err(format!("kind is {:?}, not {KIND}", h.kind));
        }
        if h.format != FORMAT {
            return Err(format!(
                "feed format {} needs another FastWAF version (this one reads {FORMAT})",
                h.format
            ));
        }
        let f: Feed = serde_json::from_slice(bytes).map_err(|e| format!("feed document: {e}"))?;
        if f.sequence == 0 {
            return Err("sequence must be at least 1".into());
        }
        if f.expires_at <= f.created_at {
            return Err("expiresAt must be after createdAt".into());
        }
        Ok(f)
    }

    /// Verifies the signature, then parses. Nothing of an unverified document is looked at.
    pub fn verified(bytes: &[u8], signature: &[u8], key: &PublicKey) -> Result<Self, String> {
        key.verify(bytes, signature)?;
        Self::parse(bytes)
    }

    /// The packs by name, newest first, and what is wrong with the others.
    pub fn packs(&self) -> (BTreeMap<String, Vec<Pack>>, Vec<String>) {
        let mut out: BTreeMap<String, Vec<Pack>> = BTreeMap::new();
        let mut problems = Vec::new();
        for doc in &self.packs {
            match pack(doc) {
                Ok(p) => {
                    let list = out.entry(p.name.clone()).or_default();
                    if list.iter().any(|x| x.version.same(&p.version)) {
                        problems.push(format!("pack {}: version {} twice", p.name, p.version));
                    } else {
                        list.push(p);
                    }
                }
                Err(e) => problems.push(e),
            }
        }
        for l in out.values_mut() {
            l.sort_by(|a, b| b.version.cmp(&a.version));
        }
        (out, problems)
    }

    /// Every problem of the document (the build and verify commands accept none).
    pub fn problems(&self) -> Vec<String> {
        let (_, mut p) = self.packs();
        let mut seen: Vec<Version> = Vec::new();
        for l in &self.ip_reputation {
            match ip_list(l) {
                Ok((v, _)) if seen.iter().any(|s| s.same(&v)) => {
                    p.push(format!("IP reputation: version {v} twice"));
                }
                Ok((v, _)) => seen.push(v),
                Err(e) => p.push(e),
            }
        }
        p
    }
}

/// The spec of a pack's `FastWafRuleSet`.
pub fn rule_set_spec(version: &str, product: &str, action: &str, rules: &[Value]) -> Value {
    json!({
        "type": "VirtualPatches",
        "action": action,
        "version": version,
        "product": product,
        "rules": rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_packs_are_valid_feed_packs() {
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/cve/strapi.yaml");
        let doc: Value = serde_saphyr::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        assert_eq!(pack(&doc).unwrap().name, "strapi");
    }

    #[test]
    fn reputation_entries_are_public_and_narrow() {
        for ok in ["203.0.113.7", "203.0.113.0/24", "2001:db8::/32"] {
            ip_entry(ok).unwrap();
        }
        for bad in [
            "0.0.0.0/0",
            "8.0.0.0/8",
            "10.1.0.0/16",
            "127.0.0.1",
            "100.64.0.0/12",
            "::/0",
            "fd00::/32",
            "::ffff:203.0.113.7",
            "example.com",
        ] {
            assert!(ip_entry(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn another_kind_or_format_is_refused() {
        let e = Feed::parse(br#"{"format":2,"kind":"FastWafFeed","new":1}"#).unwrap_err();
        assert!(e.contains("another FastWAF version"), "{e}");
        assert!(Feed::parse(br#"{"format":1,"kind":"Change"}"#).is_err());
    }
}
