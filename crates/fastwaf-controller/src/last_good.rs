//! The last good state, kept across controller restarts.
//!
//! A policy whose source disappears keeps its last good generation in force. The resolver
//! holds that generation in memory; this module stores it, so a new leader (after a restart
//! or a failover) builds the same policies instead of leaving them out. Stored are, for every
//! policy, the last generation that resolved with the documents it used, the installed CVE
//! rule packs and the last accepted `FastWafInstallation`.
//!
//! The state lives in ConfigMaps `fastwaf-last-good-<n>` of the controller namespace (fixed
//! names, so the controller's Role names them). Entries of `binaryData`, all gzip:
//!
//! - `p.<uid>`: one policy, JSON;
//! - `i.<name>`: one installed pack, JSON;
//! - `installation`: the accepted installation spec, JSON;
//! - `d.<sha256>.<part>`: a document, split into parts.
//!
//! Documents are written before the entries that name them and removed after them, so a crash
//! between two writes leaves a complete older state. Every document is checked against its
//! digest on load.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use fastwaf_core::{Digest, PolicyKey};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::Api;
use kube::api::{ListParams, ObjectMeta, PostParams};
use serde::{Deserialize, Serialize};

use crate::crd::{FastWafPolicySpec, JwksSpec, ObjectRef, OpenApiSourceSpec, PatchStageSpec};
use crate::installation::FastWafInstallationSpec;
use crate::plugin::FetchedDocument;

/// Name prefix of the ConfigMaps.
pub const NAME_PREFIX: &str = "fastwaf-last-good-";
/// Number of ConfigMaps the state may use.
pub const SLOTS: usize = 64;
/// Label of the ConfigMaps, value [`LABEL_VALUE`].
pub const LABEL: &str = "fastwaf.franshub.io/state";
/// Value of [`LABEL`].
pub const LABEL_VALUE: &str = "last-good";
/// Entry bytes per ConfigMap (the API server limit is 1 MiB for the whole object).
const SLOT_BYTES: usize = 900 * 1024;
/// Bytes of one document part.
const PART_BYTES: usize = 384 * 1024;
/// Largest entry after decompression.
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Record format.
const FORMAT: u32 = 1;

/// What a held document was read for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HeldRef {
    /// `openapi.sources[]` entry.
    OpenApi(Box<OpenApiSourceSpec>),
    /// `signatures.ruleSetRefs[]` entry.
    Rules {
        /// The reference.
        reference: ObjectRef,
        /// Stage of the rule set.
        stage: PatchStageSpec,
    },
    /// `virtualPatchRefs[]` entry.
    Pack(ObjectRef),
    /// `protocols.grpc.descriptorSetRef`.
    DescriptorSet(ObjectRef),
    /// `protocols.graphql.schemaRef`.
    GraphqlSchema(ObjectRef),
    /// `ipReputation.ruleSetRefs[]` entry.
    Addresses(ObjectRef),
    /// `rateLimits[].identity.jwt.jwks` or `callerIdentity.jwt.jwks` with a `url`.
    KeySet(Box<JwksSpec>),
}

/// A document a resolved policy holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldDoc {
    /// What it was read for.
    pub of: HeldRef,
    /// The document.
    pub doc: FetchedDocument,
}

/// The last good generation of one policy.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredPolicy {
    /// Namespace and name.
    pub key: PolicyKey,
    /// Generation.
    pub generation: i64,
    /// The spec as resolved (reference namespaces filled in).
    pub spec: FastWafPolicySpec,
    /// Its documents.
    pub docs: Vec<HeldDoc>,
}

impl StoredPolicy {
    /// True when both hold the same generation and documents (times of fetches ignored, so
    /// revalidating a remote document does not rewrite the state).
    pub fn same_content(&self, other: &StoredPolicy) -> bool {
        self.key == other.key
            && self.generation == other.generation
            && self.spec == other.spec
            && self.docs.len() == other.docs.len()
            && self.docs.iter().zip(&other.docs).all(|(a, b)| {
                a.of == b.of
                    && a.doc.digest == b.doc.digest
                    && a.doc.origin == b.doc.origin
                    && a.doc.version == b.doc.version
                    && a.doc.verified_by == b.doc.verified_by
            })
    }
}

/// One installed CVE rule pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPack {
    /// Where it came from.
    pub origin: String,
    /// The native pack document.
    pub bytes: Bytes,
}

/// Everything that is stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LastGoodSet {
    /// Policies by uid.
    pub policies: BTreeMap<String, StoredPolicy>,
    /// Installed packs by object name.
    pub packs: BTreeMap<String, StoredPack>,
    /// The last accepted installation spec.
    pub installation: Option<FastWafInstallationSpec>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyRecord {
    format: u32,
    namespace: String,
    name: String,
    generation: i64,
    spec: FastWafPolicySpec,
    docs: Vec<DocRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DocRecord {
    of: HeldRef,
    digest: String,
    origin: String,
    fetched_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_by: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackRecord {
    format: u32,
    digest: String,
    origin: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallationRecord {
    format: u32,
    spec: FastWafInstallationSpec,
}

type Entries = BTreeMap<String, Vec<u8>>;

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = e.write_all(data);
    e.finish().unwrap_or_default()
}

fn gunzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_ENTRY_BYTES)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

fn doc_prefix(digest: &str) -> String {
    format!("d.{digest}.")
}

/// Entries of one document (parts of the gzip stream).
fn doc_entries(digest: &Digest, bytes: &[u8]) -> Entries {
    let prefix = doc_prefix(&digest.to_hex());
    gz(bytes)
        .chunks(PART_BYTES)
        .enumerate()
        .map(|(i, c)| (format!("{prefix}{i:03}"), c.to_vec()))
        .collect()
}

/// One record with the documents it needs (`digest → bytes`).
struct Record {
    key: String,
    value: Vec<u8>,
    docs: Vec<(Digest, Bytes)>,
}

fn records(set: &LastGoodSet) -> Vec<Record> {
    let json = |v: serde_json::Result<Vec<u8>>| gz(&v.unwrap_or_default());
    let mut out = Vec::new();
    if let Some(spec) = &set.installation {
        out.push(Record {
            key: "installation".to_owned(),
            value: json(serde_json::to_vec(&InstallationRecord {
                format: FORMAT,
                spec: spec.clone(),
            })),
            docs: Vec::new(),
        });
    }
    for (name, p) in &set.packs {
        let digest = Digest::sha256(&p.bytes);
        out.push(Record {
            key: format!("i.{name}"),
            value: json(serde_json::to_vec(&PackRecord {
                format: FORMAT,
                digest: digest.to_hex(),
                origin: p.origin.clone(),
            })),
            docs: vec![(digest, p.bytes.clone())],
        });
    }
    for (uid, p) in &set.policies {
        let stored: Vec<&HeldDoc> = p
            .docs
            .iter()
            .filter(|d| !matches!(&d.of, HeldRef::OpenApi(s) if s.inline.is_some()))
            .collect();
        let rec = PolicyRecord {
            format: FORMAT,
            namespace: p.key.namespace.clone(),
            name: p.key.name.clone(),
            generation: p.generation,
            spec: p.spec.clone(),
            docs: stored
                .iter()
                .map(|d| DocRecord {
                    of: d.of.clone(),
                    digest: d.doc.digest.to_hex(),
                    origin: d.doc.origin.clone(),
                    fetched_at: d.doc.fetched_at,
                    media_type: d.doc.media_type.clone(),
                    version: d.doc.version.clone(),
                    verified_by: d.doc.verified_by.clone(),
                })
                .collect(),
        };
        out.push(Record {
            key: format!("p.{uid}"),
            value: json(serde_json::to_vec(&rec)),
            docs: stored
                .iter()
                .map(|d| (d.doc.digest, d.doc.bytes.clone()))
                .collect(),
        });
    }
    out
}

/// Reads the set back from the entries of all slots. Records that do not parse and documents
/// that do not match their digest are left out with a warning.
fn decode(entries: &Entries) -> LastGoodSet {
    let document = |digest: &str| -> Option<Bytes> {
        let prefix = doc_prefix(digest);
        let whole: Vec<u8> = entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .flat_map(|(_, v)| v.iter().copied())
            .collect();
        let bytes = gunzip(&whole)?;
        (Digest::sha256(&bytes).to_hex() == digest).then(|| Bytes::from(bytes))
    };
    let mut set = LastGoodSet::default();
    for (key, value) in entries {
        let Some(text) = (!key.starts_with("d.")).then(|| gunzip(value)).flatten() else {
            continue;
        };
        if key == "installation" {
            match serde_json::from_slice::<InstallationRecord>(&text) {
                Ok(r) if r.format == FORMAT => set.installation = Some(r.spec),
                _ => tracing::warn!("stored installation settings not readable"),
            }
        } else if let Some(name) = key.strip_prefix("i.") {
            let pack = serde_json::from_slice::<PackRecord>(&text)
                .ok()
                .filter(|r| r.format == FORMAT)
                .and_then(|r| Some((document(&r.digest)?, r.origin)));
            match pack {
                Some((bytes, origin)) => {
                    set.packs
                        .insert(name.to_owned(), StoredPack { origin, bytes });
                }
                None => tracing::warn!(pack = name, "stored CVE rule pack not readable"),
            }
        } else if let Some(uid) = key.strip_prefix("p.") {
            let Some(r) = serde_json::from_slice::<PolicyRecord>(&text)
                .ok()
                .filter(|r| r.format == FORMAT)
            else {
                tracing::warn!(uid, "stored policy not readable");
                continue;
            };
            let mut docs = Vec::new();
            for d in r.docs {
                let (Some(bytes), Ok(digest)) = (
                    document(&d.digest),
                    format!("sha256:{}", d.digest).parse::<Digest>(),
                ) else {
                    tracing::warn!(uid, origin = %d.origin, "stored document not readable");
                    continue;
                };
                docs.push(HeldDoc {
                    of: d.of,
                    doc: FetchedDocument {
                        bytes,
                        media_type: d.media_type,
                        digest,
                        origin: d.origin,
                        fetched_at: d.fetched_at,
                        version: d.version,
                        verified_by: d.verified_by,
                    },
                });
            }
            set.policies.insert(
                uid.to_owned(),
                StoredPolicy {
                    key: PolicyKey::new(r.namespace, r.name),
                    generation: r.generation,
                    spec: r.spec,
                    docs,
                },
            );
        }
    }
    set
}

fn size(e: &Entries) -> usize {
    e.iter()
        .map(|(k, v)| k.len() + v.len().div_ceil(3) * 4 + 8)
        .sum()
}

/// Slot contents before and after a save, and what did not fit.
struct Layout {
    /// With the new documents and records, before old entries leave.
    filled: Vec<Entries>,
    /// The final contents.
    last: Vec<Entries>,
    /// Keys of records that did not fit (their earlier value stays).
    left_out: Vec<String>,
}

/// Places the records of `set` into the slots, keeping entries where they are.
fn layout(old: &[Entries], set: &LastGoodSet) -> Layout {
    let mut slots: Vec<Entries> = old.to_vec();
    slots.resize(SLOTS, Entries::new());
    let mut sizes: Vec<usize> = slots.iter().map(size).collect();
    let mut place: BTreeMap<String, usize> = BTreeMap::new();
    for (i, s) in slots.iter().enumerate() {
        for k in s.keys() {
            place.insert(k.clone(), i);
        }
    }
    let mut keep: BTreeSet<String> = BTreeSet::new();
    let mut left_out = Vec::new();
    for rec in records(set) {
        let mut wanted: Entries = Entries::new();
        for (digest, bytes) in &rec.docs {
            let prefix = doc_prefix(&digest.to_hex());
            let have: Vec<String> = place
                .range(prefix.clone()..)
                .map(|(k, _)| k)
                .take_while(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            let parts = doc_entries(digest, bytes);
            if have.len() == parts.len() {
                keep.extend(have);
            } else {
                wanted.extend(parts);
            }
        }
        wanted.insert(rec.key.clone(), rec.value);
        let (before, sizes_before) = (place.clone(), sizes.clone());
        let mut moves: Vec<(String, Option<usize>, usize, Vec<u8>)> = Vec::new();
        let mut fits = true;
        for (k, v) in wanted {
            let bytes = k.len() + v.len().div_ceil(3) * 4 + 8;
            let at = place.get(&k).copied();
            let grows = |i: usize, sizes: &[usize]| {
                let freed = if at == Some(i) {
                    slots[i]
                        .get(&k)
                        .map_or(0, |x| k.len() + x.len().div_ceil(3) * 4 + 8)
                } else {
                    0
                };
                sizes[i] + bytes - freed.min(sizes[i])
            };
            let target = at
                .into_iter()
                .chain(0..SLOTS)
                .find(|i| grows(*i, &sizes) <= SLOT_BYTES);
            let Some(i) = target else {
                fits = false;
                break;
            };
            sizes[i] = grows(i, &sizes);
            place.insert(k.clone(), i);
            moves.push((k, at, i, v));
        }
        if !fits {
            place = before;
            sizes = sizes_before;
            if let Some(i) = place.get(&rec.key).copied() {
                keep.extend(needs(&rec.key, &slots[i], &place));
            }
            left_out.push(rec.key);
            continue;
        }
        for (k, at, i, v) in moves {
            if let Some(from) = at
                && from != i
            {
                slots[from].remove(&k);
            }
            keep.insert(k.clone());
            slots[i].insert(k, v);
        }
    }
    let filled = slots.clone();
    for s in &mut slots {
        s.retain(|k, _| keep.contains(k));
    }
    Layout {
        filled,
        last: slots,
        left_out,
    }
}

/// The record `key` of `slot` and the document entries it names.
fn needs(key: &str, slot: &Entries, place: &BTreeMap<String, usize>) -> Vec<String> {
    let mut out = vec![key.to_owned()];
    let Some(text) = slot.get(key).and_then(|v| gunzip(v)) else {
        return out;
    };
    let digests: Vec<String> = if key.starts_with("p.") {
        serde_json::from_slice::<PolicyRecord>(&text)
            .map(|r| r.docs.into_iter().map(|d| d.digest).collect())
            .unwrap_or_default()
    } else {
        serde_json::from_slice::<PackRecord>(&text)
            .map(|r| vec![r.digest])
            .unwrap_or_default()
    };
    for d in digests {
        let prefix = doc_prefix(&d);
        out.extend(
            place
                .range(prefix.clone()..)
                .map(|(k, _)| k)
                .take_while(|k| k.starts_with(&prefix))
                .cloned(),
        );
    }
    out
}

/// The ConfigMaps as last read or written by this process.
pub struct LastGoodStore {
    api: Api<ConfigMap>,
    slots: Vec<Entries>,
    versions: Vec<Option<String>>,
    saved: Option<LastGoodSet>,
    /// A write failed: read the ConfigMaps again before the next one.
    stale: bool,
    /// Records that did not fit at the last save (warned about once).
    left_out: Vec<String>,
}

/// Name of slot `i`.
pub fn slot_name(i: usize) -> String {
    format!("{NAME_PREFIX}{i}")
}

impl LastGoodStore {
    /// A store in `namespace` that has read nothing yet.
    pub fn new(client: kube::Client, namespace: &str) -> Self {
        LastGoodStore {
            api: Api::namespaced(client, namespace),
            slots: vec![Entries::new(); SLOTS],
            versions: vec![None; SLOTS],
            saved: None,
            stale: false,
            left_out: Vec::new(),
        }
    }

    /// Reads the stored state. An error means nothing is known about it: the caller must not
    /// publish before a load succeeded.
    pub async fn load(&mut self) -> kube::Result<LastGoodSet> {
        let list = self
            .api
            .list(&ListParams::default().labels(&format!("{LABEL}={LABEL_VALUE}")))
            .await?;
        self.slots = vec![Entries::new(); SLOTS];
        self.versions = vec![None; SLOTS];
        for cm in list {
            let slot = cm
                .metadata
                .name
                .as_deref()
                .and_then(|n| n.strip_prefix(NAME_PREFIX))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|i| *i < SLOTS);
            let Some(i) = slot else {
                continue;
            };
            self.versions[i] = cm.metadata.resource_version;
            self.slots[i] = cm
                .binary_data
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| (k, v.0))
                .collect();
        }
        let mut all = Entries::new();
        for s in &self.slots {
            all.extend(s.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        let set = decode(&all);
        self.saved = None;
        self.stale = false;
        Ok(set)
    }

    /// Writes what differs from the stored state.
    pub async fn save(&mut self, set: &LastGoodSet) -> kube::Result<()> {
        if self.saved.as_ref() == Some(set) {
            return Ok(());
        }
        if self.stale {
            self.load().await?;
        }
        let r = self.write_all(set).await;
        self.stale = r.is_err();
        r
    }

    async fn write_all(&mut self, set: &LastGoodSet) -> kube::Result<()> {
        let l = layout(&self.slots, set);
        if l.left_out != self.left_out {
            if !l.left_out.is_empty() {
                tracing::warn!(
                    records = l.left_out.len(),
                    "the last good state is full; these policies keep an older stored generation or none"
                );
            }
            self.left_out = l.left_out;
        }
        let changed = (0..SLOTS).filter(|i| l.last[*i] != self.slots[*i]).count();
        if changed > 1 {
            let is_doc = |k: &String| k.starts_with("d.");
            for i in 0..SLOTS {
                let mut docs = self.slots[i].clone();
                docs.extend(
                    l.filled[i]
                        .iter()
                        .filter(|(k, _)| is_doc(k))
                        .map(|(k, v)| (k.clone(), v.clone())),
                );
                self.write(i, docs).await?;
            }
            for (i, s) in l.filled.into_iter().enumerate() {
                self.write(i, s).await?;
            }
        }
        for (i, s) in l.last.into_iter().enumerate() {
            self.write(i, s).await?;
        }
        self.saved = Some(set.clone());
        Ok(())
    }

    async fn write(&mut self, i: usize, entries: Entries) -> kube::Result<()> {
        if entries == self.slots[i] {
            return Ok(());
        }
        let name = slot_name(i);
        let cm = ConfigMap {
            metadata: ObjectMeta {
                name: Some(name.clone()),
                resource_version: self.versions[i].clone(),
                labels: Some(BTreeMap::from([
                    (LABEL.to_owned(), LABEL_VALUE.to_owned()),
                    (
                        "app.kubernetes.io/managed-by".to_owned(),
                        "fastwaf-controller".to_owned(),
                    ),
                ])),
                ..ObjectMeta::default()
            },
            binary_data: Some(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), ByteString(v.clone())))
                    .collect(),
            ),
            ..ConfigMap::default()
        };
        let pp = PostParams::default();
        let written = match &self.versions[i] {
            None => self.api.create(&pp, &cm).await?,
            Some(_) => self.api.replace(&name, &pp, &cm).await?,
        };
        self.versions[i] = written.metadata.resource_version;
        self.slots[i] = entries;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(name: &str, bytes: &[u8]) -> HeldDoc {
        HeldDoc {
            of: HeldRef::Pack(ObjectRef {
                name: name.to_owned(),
                namespace: Some("shop".into()),
            }),
            doc: FetchedDocument {
                bytes: Bytes::copy_from_slice(bytes),
                media_type: None,
                digest: Digest::sha256(bytes),
                origin: format!("FastWafRuleSet shop/{name}"),
                fetched_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
                version: Some("u/1".into()),
                verified_by: None,
            },
        }
    }

    fn stored(name: &str, docs: Vec<HeldDoc>) -> StoredPolicy {
        StoredPolicy {
            key: PolicyKey::new("shop", name),
            generation: 3,
            spec: FastWafPolicySpec::default(),
            docs,
        }
    }

    /// Bytes gzip cannot shrink.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 32);
        let mut d = Digest::sha256(&[seed]).to_hex();
        while out.len() < len {
            let next = Digest::sha256(d.as_bytes());
            d = next.to_hex();
            let hex = d.as_bytes();
            out.extend(
                hex.chunks(2)
                    .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()),
            );
        }
        out.truncate(len);
        out
    }

    fn merged(slots: &[Entries]) -> Entries {
        slots
            .iter()
            .flat_map(|s| s.iter().map(|(k, v)| (k.clone(), v.clone())))
            .collect()
    }

    #[test]
    fn a_set_survives_the_round_trip_and_large_documents_are_split() {
        let big = noise(1, 2 * 1024 * 1024);
        let set = LastGoodSet {
            policies: BTreeMap::from([
                ("u1".to_owned(), stored("a", vec![held("x", b"small")])),
                (
                    "u2".to_owned(),
                    stored("b", vec![held("x", b"small"), held("y", &big)]),
                ),
            ]),
            packs: BTreeMap::from([(
                "strapi".to_owned(),
                StoredPack {
                    origin: "FastWafRuleSet waf/strapi".into(),
                    bytes: Bytes::from_static(b"pack"),
                },
            )]),
            installation: Some(FastWafInstallationSpec::default()),
        };
        let l = layout(&[], &set);
        assert!(l.left_out.is_empty());
        assert!(l.last.iter().all(|s| size(s) <= SLOT_BYTES));
        assert!(l.last.iter().filter(|s| !s.is_empty()).count() >= 3);
        assert_eq!(decode(&merged(&l.last)), set);
        let again = layout(&l.last, &set);
        assert_eq!(again.last, l.last, "an unchanged set moves nothing");

        let mut fewer = set.clone();
        fewer.policies.remove("u2");
        let l2 = layout(&l.last, &fewer);
        assert_eq!(decode(&merged(&l2.last)), fewer);
        assert_eq!(l2.filled, l.last, "old documents leave last");
        assert_eq!(l2.last.iter().filter(|s| !s.is_empty()).count(), 1);
    }

    #[test]
    fn a_full_store_keeps_the_older_record() {
        let mut set = LastGoodSet::default();
        set.policies
            .insert("u0".into(), stored("first", vec![held("x", b"old")]));
        let l = layout(&[], &set);
        let huge = noise(2, SLOTS * SLOT_BYTES);
        set.policies
            .insert("u0".into(), stored("first", vec![held("x", &huge)]));
        let l2 = layout(&l.last, &set);
        assert_eq!(l2.left_out, ["p.u0"]);
        assert_eq!(l2.last, l.last);
    }

    #[test]
    fn a_damaged_document_is_left_out() {
        let set = LastGoodSet {
            policies: BTreeMap::from([("u1".to_owned(), stored("a", vec![held("x", b"doc")]))]),
            ..Default::default()
        };
        let mut e = merged(&layout(&[], &set).last);
        for (k, v) in &mut e {
            if k.starts_with("d.") {
                *v = gz(b"other");
            }
        }
        assert!(decode(&e).policies["u1"].docs.is_empty());
    }
}
