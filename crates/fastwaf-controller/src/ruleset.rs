//! `FastWafRuleSet` (`fastwaf.franshub.io/v1beta1`): rules in the native format, either
//! custom signatures (`signatures.ruleSetRefs`) or a CVE rule pack (`virtualPatchRefs`), or
//! address lists by category (`ipReputation.ruleSetRefs`).
//!
//! The object is turned into the native document (`rules.fastwaf.franshub.io/v1`, kinds
//! `RuleSet` and `VirtualPatchPack`) and loaded by `fastwaf-rules` with the same limits and
//! checks as rule files. The object's name is the rule set name and the pack id.
//!
//! `action: Log` reports matches without acting on them: every rule of a pack becomes a
//! `count` patch, and signatures run as `count` patches instead of adding to the score.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use fastwaf_core::Digest;
use fastwaf_rules::PackVersion;
use kube::api::{Api, Patch, PatchParams, PostParams};
use kube::{Client, CustomResource, ResourceExt};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

use crate::config::{CvePackSettings, FeedClient, PackSettings, PackSource};
use crate::controller::{FIELD_MANAGER, accepted};
use crate::crd::{Condition, PatchActionSpec};
use crate::plugin::{FetchedDocument, SourceError};

/// Kind.
pub const KIND: &str = "FastWafRuleSet";
/// Label of a rule set in the controller namespace that applies to every policy
/// (`virtualPatchDefaults`), value `true`.
pub const LABEL_DEFAULT_PACK: &str = "fastwaf.franshub.io/default-pack";

/// `FastWafRuleSet` spec.
#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "fastwaf.franshub.io",
    version = "v1beta1",
    kind = "FastWafRuleSet",
    plural = "fastwafrulesets",
    shortname = "fwrs",
    category = "fastwaf",
    namespaced,
    status = "FastWafRuleSetStatus",
    printcolumn = r#"{"name":"Type","type":"string","jsonPath":".spec.type"}"#,
    printcolumn = r#"{"name":"Action","type":"string","jsonPath":".spec.action"}"#,
    printcolumn = r#"{"name":"Version","type":"string","jsonPath":".spec.version"}"#,
    printcolumn = r#"{"name":"Accepted","type":"string","jsonPath":".status.conditions[?(@.type==\"Accepted\")].status"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "self.type == 'VirtualPatches' ? (has(self.version) && has(self.product)) : !has(self.product)", "message": "type VirtualPatches requires version and product; product is only used with it"},
    {"rule": "self.type == 'IPReputation' ? (has(self.addresses) && !has(self.rules)) : (has(self.rules) && !has(self.addresses))", "message": "type IPReputation requires addresses, the other types require rules"},
    {"rule": "self.type != 'IPReputation' || self.action == 'Block'", "message": "action Log is not used with type IPReputation; the policy chooses the action"}
]))]
pub struct FastWafRuleSetSpec {
    /// `Signatures` (scored rules, `signatures.ruleSetRefs`), `VirtualPatches` (a CVE rule
    /// pack, `virtualPatchRefs`: one match blocks) or `IPReputation` (address lists,
    /// `ipReputation.ruleSetRefs`).
    pub r#type: RuleSetType,
    /// `Block` (default) or `Log`: matches are reported and never change the decision.
    #[serde(default)]
    pub action: PatchActionSpec,
    /// Version, shown in statuses and audit events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub version: Option<String>,
    /// Protected product (`VirtualPatches` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub product: Option<String>,
    /// Rules in the native format. In a CVE rule pack every id starts with the object's name
    /// and a dash, and `advisories` and `reviewBy` are required.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "each_rule"
    )]
    #[schemars(schema_with = "rules_schema")]
    pub rules: Vec<Value>,
    /// `IPReputation`: IPv4 and IPv6 addresses and networks per category.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(schema_with = "addresses_schema")]
    pub addresses: BTreeMap<String, Vec<String>>,
}

/// Rules may hold any JSON. One that cannot be read spoils its own rule set and not the list of all
/// rule sets, so it is kept as a rule the loader refuses.
fn each_rule<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Value>, D::Error> {
    let rules = Vec::<Box<RawValue>>::deserialize(d)?;
    Ok(rules
        .iter()
        .map(|r| {
            serde_json::from_str(r.get()).unwrap_or_else(|e| json!({"unreadable": e.to_string()}))
        })
        .collect())
}

fn addresses_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "minProperties": 1,
        "maxProperties": 64,
        "additionalProperties": {
            "type": "array",
            "maxItems": 100_000,
            "items": {"type": "string", "minLength": 2, "maxLength": 43}
        }
    })
}

fn rules_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "array",
        "minItems": 1,
        "maxItems": 1000,
        "items": {
            "type": "object",
            "required": ["id", "targets", "match"],
            "properties": {
                "id": {"type": "string", "pattern": "^[0-9A-Za-z_.-]{1,32}$"},
                "targets": {"type": "array", "minItems": 1, "maxItems": 64, "items": {"type": "string", "maxLength": 256}}
            },
            "x-kubernetes-preserve-unknown-fields": true
        }
    })
}

/// What a rule set holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum RuleSetType {
    /// Scored rules.
    #[default]
    Signatures,
    /// A CVE rule pack.
    VirtualPatches,
    /// Address lists.
    #[serde(rename = "IPReputation")]
    IpReputation,
}

impl RuleSetType {
    /// CRD spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            RuleSetType::Signatures => "Signatures",
            RuleSetType::VirtualPatches => "VirtualPatches",
            RuleSetType::IpReputation => "IPReputation",
        }
    }
}

/// `FastWafRuleSet` status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FastWafRuleSetStatus {
    /// `Accepted`: `True` when every rule loaded and compiled.
    #[serde(default)]
    #[schemars(length(max = 8))]
    pub conditions: Vec<Condition>,
    /// Generation the status was computed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// sha256 of the native document made from the object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Rules loaded, or address ranges of type `ipReputation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<i64>,
}

/// `FastWafRuleSet <namespace>/<name>`, as messages and origins name it.
pub fn shown(ns: &str, name: &str) -> String {
    format!("{KIND} {ns}/{name}")
}

impl FastWafRuleSet {
    /// The native document (`RuleSet`, `VirtualPatchPack` or `IpReputation`). With `action: Log` every pack
    /// rule gets `stage: count`.
    pub fn native(&self) -> Value {
        let name = self.metadata.name.clone().unwrap_or_default();
        let mut meta = Map::new();
        meta.insert("name".into(), json!(name));
        if let Some(v) = &self.spec.version {
            meta.insert("version".into(), json!(v));
        }
        if let Some(p) = &self.spec.product {
            meta.insert("product".into(), json!(p));
        }
        let mut rules = self.spec.rules.clone();
        let kind = match self.spec.r#type {
            RuleSetType::Signatures => fastwaf_rules::loader::KIND,
            RuleSetType::VirtualPatches => {
                if self.spec.action == PatchActionSpec::Log {
                    for r in rules.iter_mut().filter_map(Value::as_object_mut) {
                        r.insert("stage".into(), json!("count"));
                    }
                }
                fastwaf_rules::pack::PACK_KIND
            }
            RuleSetType::IpReputation => {
                return json!({
                    "apiVersion": fastwaf_rules::loader::API_VERSION,
                    "kind": crate::reputation::KIND,
                    "metadata": meta,
                    "addresses": self.spec.addresses,
                });
            }
        };
        json!({
            "apiVersion": fastwaf_rules::loader::API_VERSION,
            "kind": kind,
            "metadata": meta,
            "rules": rules,
        })
    }

    /// True for a CVE rule pack labelled [`LABEL_DEFAULT_PACK`].
    pub fn is_default_pack(&self) -> bool {
        self.spec.r#type == RuleSetType::VirtualPatches
            && self
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(LABEL_DEFAULT_PACK))
                .is_some_and(|v| v == "true")
    }

    /// The native document as bytes, with where it came from.
    pub fn document(&self) -> Result<FetchedDocument, SourceError> {
        let origin = shown(
            self.metadata.namespace.as_deref().unwrap_or_default(),
            self.metadata.name.as_deref().unwrap_or_default(),
        );
        let bytes = fastwaf_ir::canonical::value_to_canonical_vec(&self.native())
            .map_err(|e| SourceError::Invalid(format!("{origin}: {e}")))?;
        Ok(FetchedDocument {
            digest: Digest::sha256(&bytes),
            bytes: Bytes::from(bytes),
            media_type: Some("application/json".into()),
            origin,
            fetched_at: crate::now(),
            version: Some(crate::apispec::version_of(&self.metadata)),
            verified_by: None,
        })
    }

    /// The object for a native rule document (`RuleSet` or `VirtualPatchPack`). `name` is the
    /// object name to use when it differs from `metadata.name` of the document (rule sets
    /// only: a pack's rule ids carry its name).
    pub fn from_native(doc: &Value, name: Option<&str>) -> Result<FastWafRuleSet, String> {
        let text = |ptr: &str| doc.pointer(ptr).and_then(Value::as_str).map(str::to_owned);
        let kind = text("/kind").unwrap_or_default();
        let r#type = if kind == fastwaf_rules::loader::KIND {
            RuleSetType::Signatures
        } else if kind == fastwaf_rules::pack::PACK_KIND {
            RuleSetType::VirtualPatches
        } else {
            return Err(format!(
                "kind {kind:?} is neither {} nor {}",
                fastwaf_rules::loader::KIND,
                fastwaf_rules::pack::PACK_KIND
            ));
        };
        let own = text("/metadata/name").ok_or("metadata.name is missing")?;
        if r#type == RuleSetType::VirtualPatches && name.is_some_and(|n| n != own) {
            return Err(format!("pack {own} cannot be renamed"));
        }
        let rules = doc
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(FastWafRuleSet::new(
            name.unwrap_or(&own),
            FastWafRuleSetSpec {
                r#type,
                action: PatchActionSpec::Block,
                version: text("/metadata/version"),
                product: (r#type == RuleSetType::VirtualPatches)
                    .then(|| text("/metadata/product"))
                    .flatten(),
                rules,
                addresses: BTreeMap::new(),
            },
        ))
    }
}

/// Label that names the writer of a rule set.
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Value of [`LABEL_MANAGED_BY`] on rule sets the controller installs.
pub const MANAGED_BY: &str = "fastwaf-controller";
/// Value of [`LABEL_MANAGED_BY`] on rule sets the client of the rule feed installs.
pub const FEED: &str = "fastwaf-feed";
/// Name of the rule set with the IP reputation list of the rule feed.
const FEED_IP_RULE_SET: &str = "ip-reputation";
/// Annotation with the sequence of the feed a rule set came from.
pub const ANNOTATION_FEED_SEQUENCE: &str = "fastwaf.franshub.io/feed-sequence";

fn managed_by(o: &FastWafRuleSet) -> Option<&str> {
    let labels = o.metadata.labels.as_ref()?;
    labels.get(LABEL_MANAGED_BY).map(String::as_str)
}

/// True for a rule set the controller installed itself.
pub fn is_managed(o: &FastWafRuleSet) -> bool {
    managed_by(o) == Some(MANAGED_BY)
}

/// One thing the controller does to the packs of its namespace.
#[derive(Clone, Debug)]
pub enum PackStep {
    /// Creates a pack that is missing.
    Create(Box<FastWafRuleSet>),
    /// Replaces a pack, if it is still the one with this resource version.
    Replace(Box<FastWafRuleSet>),
    /// Deletes a pack that the settings do not want.
    Delete(String),
}

/// What the controller does with the rule sets `have` of its namespace (`cvePacks`), with the
/// packs that are built into this version; see [`plan_packs`].
pub fn pack_steps(
    settings: &CvePackSettings,
    have: &BTreeMap<&str, &FastWafRuleSet>,
) -> Vec<PackStep> {
    plan_packs(settings, &builtin_packs(&settings.packs), have)
}

/// What the controller does with the rule sets `have` of its namespace, when `wanted` are the
/// built-in packs that the settings want.
///
/// A pack has one writer at a time, named by [`LABEL_MANAGED_BY`]:
///
/// - The controller installs a built-in pack that is missing and keeps the ones it installed at
///   the version of its image.
/// - The client of the rule feed takes a pack over when the feed has the same or a newer version,
///   or the version it is pinned to. From then on the controller leaves the pack alone, until the
///   image has a newer version than the feed brought; then the pack is the controller's again.
///   The client never replaces a built-in pack with an older one unless it is pinned to it, so
///   the two do not write in turns.
/// - When the client does not install the pack (any more), the controller takes it back once the
///   image has the same or a newer version. Until then the newer pack stays, with the action of
///   the settings.
/// - A rule set with another label value, or none, belongs to somebody else and stays as it is.
/// - A built-in pack that the settings turn off is deleted, whichever of the two installed it.
pub fn plan_packs(
    settings: &CvePackSettings,
    wanted: &[FastWafRuleSet],
    have: &BTreeMap<&str, &FastWafRuleSet>,
) -> Vec<PackStep> {
    if settings.source == PackSource::External {
        return Vec::new();
    }
    let mut steps = Vec::new();
    for o in wanted {
        let name = o.metadata.name.as_deref().unwrap_or_default();
        match have.get(name) {
            None => steps.push(PackStep::Create(Box::new(o.clone()))),
            Some(h) => steps.extend(
                replacement(&settings.feed, name, h, o).map(|n| PackStep::Replace(Box::new(n))),
            ),
        }
    }
    for (name, h) in have {
        let unwanted = wanted
            .iter()
            .all(|o| o.metadata.name.as_deref() != Some(*name));
        let builtin = fastwaf_rules::CVE_PACKS.iter().any(|(n, _)| n == name);
        let ours = match managed_by(h) {
            Some(MANAGED_BY) => true,
            Some(FEED) => builtin,
            _ => false,
        };
        if unwanted && ours {
            steps.push(PackStep::Delete((*name).to_owned()));
        }
    }
    steps
}

/// The packs of `have` the client of the rule feed left behind: they came from the feed, the client
/// does not update them (any more), and some of their rules still count, so these stay as they are.
/// A rule that the built-in pack of this image also only counts is not a reason.
pub fn left_counting(
    feed: &FeedClient,
    have: &BTreeMap<&str, &FastWafRuleSet>,
) -> BTreeSet<String> {
    let counting = |rules: &[Value]| -> BTreeSet<String> {
        rules
            .iter()
            .filter(|r| r["stage"] == "count")
            .filter_map(|r| r["id"].as_str().map(str::to_owned))
            .collect()
    };
    let mut left: BTreeMap<&str, BTreeSet<String>> = have
        .iter()
        .filter(|(name, o)| {
            managed_by(o) == Some(FEED)
                && if **name == FEED_IP_RULE_SET {
                    !feed.enabled
                } else {
                    !feed.installs(name)
                }
        })
        .map(|(name, o)| (*name, counting(&o.spec.rules)))
        .filter(|(_, rules)| !rules.is_empty())
        .collect();
    if !left.is_empty() {
        for o in builtin_packs(&BTreeMap::new()) {
            if let Some(rules) = o.metadata.name.as_deref().and_then(|n| left.get_mut(n)) {
                let shipped = counting(&o.spec.rules);
                rules.retain(|id| !shipped.contains(id));
            }
        }
    }
    left.retain(|_, rules| !rules.is_empty());
    left.into_keys().map(str::to_owned).collect()
}

/// The object to write over `have`, where `builtin` is the pack of this image.
fn replacement(
    feed: &FeedClient,
    name: &str,
    have: &FastWafRuleSet,
    builtin: &FastWafRuleSet,
) -> Option<FastWafRuleSet> {
    let owner = managed_by(have).filter(|o| [MANAGED_BY, FEED].contains(o))?;
    let version = |o: &FastWafRuleSet| o.spec.version.as_deref().and_then(PackVersion::parse);
    let (old, new) = (version(have), version(builtin));
    let newer = |a: &Option<PackVersion>, b: &Option<PackVersion>| match (a, b) {
        (Some(a), Some(b)) => a.newer_than(b),
        _ => false,
    };
    let mut next = have.clone();
    next.status = None;
    if feed.installs(name) {
        if let Some(pin) = feed.pinned.get(name) {
            let pin = PackVersion::parse(pin);
            let at_pin = matches!((&old, &pin), (Some(a), Some(b)) if a.same(b));
            if owner == FEED || (at_pin && newer(&new, &old)) {
                return None;
            }
        }
        if owner == FEED && !newer(&new, &old) {
            return None;
        }
    } else if owner == FEED && newer(&old, &new) {
        next.spec.action = builtin.spec.action;
        return (next.spec != have.spec).then_some(next);
    }
    next.spec = builtin.spec.clone();
    let labels = next.metadata.labels.get_or_insert_default();
    labels.extend(builtin.metadata.labels.clone().unwrap_or_default());
    if let Some(a) = &mut next.metadata.annotations {
        a.remove(ANNOTATION_FEED_SEQUENCE);
    }
    (next.spec != have.spec || next.metadata.labels != have.metadata.labels).then_some(next)
}

/// Creates `pack` in `namespace`; an error 409 when there is one by now.
pub(crate) async fn create_pack(
    client: &Client,
    namespace: &str,
    pack: &FastWafRuleSet,
) -> Result<FastWafRuleSet, kube::Error> {
    let api: Api<FastWafRuleSet> = Api::namespaced(client.clone(), namespace);
    let params = PostParams {
        field_manager: Some(FIELD_MANAGER.to_owned()),
        ..PostParams::default()
    };
    api.create(&params, pack).await
}

/// Writes `next` over `have`; an error 409 when the object changed since `have` was read.
pub(crate) async fn replace_pack(
    client: &Client,
    namespace: &str,
    have: &FastWafRuleSet,
    next: &FastWafRuleSet,
) -> Result<FastWafRuleSet, kube::Error> {
    let api: Api<FastWafRuleSet> = Api::namespaced(client.clone(), namespace);
    let value = |o| serde_json::to_value(o).map_err(kube::Error::SerdeError);
    let mut patch = difference(&value(have)?, &value(next)?);
    patch["metadata"]["resourceVersion"] = json!(have.metadata.resource_version);
    let params = PatchParams {
        field_manager: Some(FIELD_MANAGER.to_owned()),
        ..PatchParams::default()
    };
    api.patch(&next.name_any(), &params, &Patch::Merge(&patch))
        .await
}

/// The JSON merge patch that turns the object `old` into `new`.
fn difference(old: &Value, new: &Value) -> Value {
    let empty = Map::new();
    let (old, new) = (
        old.as_object().unwrap_or(&empty),
        new.as_object().unwrap_or(&empty),
    );
    let mut patch = Map::new();
    for k in old.keys().filter(|k| !new.contains_key(*k)) {
        patch.insert(k.clone(), Value::Null);
    }
    for (k, v) in new {
        match old.get(k) {
            Some(o) if o == v => {}
            Some(o) if o.is_object() && v.is_object() => {
                patch.insert(k.clone(), difference(o, v));
            }
            _ => {
                patch.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(patch)
}

/// The built-in CVE rule packs as objects (without a namespace), as `settings` wants them.
pub fn builtin_packs(settings: &BTreeMap<String, PackSettings>) -> Vec<FastWafRuleSet> {
    fastwaf_rules::CVE_PACKS
        .iter()
        .filter_map(|(name, text)| {
            let s = settings.get(*name).cloned().unwrap_or_default();
            if !s.enabled {
                return None;
            }
            let native: Value = serde_saphyr::from_str(text).ok()?;
            let mut o = FastWafRuleSet::from_native(&native, None).ok()?;
            o.spec.action = s.action;
            o.metadata.labels = Some(BTreeMap::from([
                (LABEL_DEFAULT_PACK.to_owned(), "true".to_owned()),
                (LABEL_MANAGED_BY.to_owned(), MANAGED_BY.to_owned()),
            ]));
            Some(o)
        })
        .collect()
}

/// What the check of a rule set found.
#[derive(Debug)]
pub struct CheckedRules {
    /// Digest of the document.
    pub digest: Digest,
    /// Rules or address ranges.
    pub count: usize,
    /// Rules whose pattern needs the backtracking engine.
    pub backtracking: Vec<String>,
}

/// Rules named in a status.
const MAX_NAMED: usize = 5;

/// Says which rules use the backtracking engine.
fn backtracking(ids: &[String]) -> String {
    if ids.is_empty() {
        return String::new();
    }
    let named = ids.iter().take(MAX_NAMED).map(String::as_str);
    let mut named = named.collect::<Vec<_>>().join(", ");
    if ids.len() > MAX_NAMED {
        named.push_str(&format!(" and {} more", ids.len() - MAX_NAMED));
    }
    format!(
        "; {} with engine: backtrack, which can take much longer on some inputs: {named}",
        ids.len()
    )
}

/// The status for the outcome of a check (`Err`: reason and message).
pub fn status(
    r: Result<CheckedRules, (&'static str, String)>,
    kind: RuleSetType,
    generation: i64,
    old: &[Condition],
) -> FastWafRuleSetStatus {
    let what = match kind {
        RuleSetType::IpReputation => "address ranges",
        _ => "rules",
    };
    let (condition, digest, rules) = match r {
        Ok(c) => (
            accepted(
                true,
                "Accepted",
                &format!("{} {what} loaded{}", c.count, backtracking(&c.backtracking)),
                generation,
                old,
            ),
            Some(c.digest.to_string()),
            i64::try_from(c.count).ok(),
        ),
        Err((reason, message)) => (
            accepted(false, reason, &message, generation, old),
            None,
            None,
        ),
    };
    FastWafRuleSetStatus {
        conditions: vec![condition],
        observed_generation: Some(generation),
        digest,
        rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_rules::{LoadLimits, load_rule_set_yaml, load_virtual_patch_pack_yaml};

    #[test]
    fn packs_the_feed_left_behind_with_counting_rules_are_found() {
        let of_feed = |name: &str, change: &dyn Fn(&mut FastWafRuleSet)| {
            let mut o = builtin_packs(&BTreeMap::new())
                .into_iter()
                .find(|o| o.metadata.name.as_deref() == Some(name))
                .unwrap();
            let labels = o.metadata.labels.get_or_insert_default();
            labels.insert(LABEL_MANAGED_BY.to_owned(), FEED.to_owned());
            change(&mut o);
            o
        };
        let count = |o: &mut FastWafRuleSet| o.spec.rules[0]["stage"] = json!("count");
        let strapi = of_feed("strapi", &count);
        let drupal = of_feed("drupal", &|_| ());
        let nextjs = of_feed("nextjs", &|_| ());
        assert!(nextjs.spec.rules.iter().any(|r| r["stage"] == "count"));
        let ours = of_feed("gitlab", &|o| {
            count(o);
            let labels = o.metadata.labels.as_mut().unwrap();
            labels.insert(LABEL_MANAGED_BY.to_owned(), MANAGED_BY.to_owned());
        });
        let list = of_feed("wordpress", &count);
        let have = BTreeMap::from([
            ("strapi", &strapi),
            ("drupal", &drupal),
            ("nextjs", &nextjs),
            ("gitlab", &ours),
            (FEED_IP_RULE_SET, &list),
        ]);
        let left =
            |feed: &FeedClient| -> Vec<String> { left_counting(feed, &have).into_iter().collect() };
        assert_eq!(left(&FeedClient::default()), [FEED_IP_RULE_SET, "strapi"]);
        let mut on = FeedClient {
            enabled: true,
            virtual_patches: true,
            ..FeedClient::default()
        };
        assert!(left(&on).is_empty());
        on.without.insert("strapi".into());
        assert_eq!(left(&on), ["strapi"]);
    }

    #[test]
    fn shipped_packs_survive_the_round_trip() {
        for (name, text) in fastwaf_rules::CVE_PACKS {
            let native: Value = serde_saphyr::from_str(text).unwrap();
            let mut o = FastWafRuleSet::from_native(&native, None).unwrap();
            assert_eq!(o.metadata.name.as_deref(), Some(*name));
            let direct = load_virtual_patch_pack_yaml(text.as_bytes(), &LoadLimits::default());
            let doc = o.document().unwrap();
            let loaded = load_virtual_patch_pack_yaml(&doc.bytes, &LoadLimits::default()).unwrap();
            assert!(loaded.is_clean(), "{name}: {:?}", loaded.diagnostics);
            assert_eq!(loaded.pack, direct.unwrap().pack, "{name}");
            o.spec.action = PatchActionSpec::Log;
            let counted =
                load_virtual_patch_pack_yaml(&o.document().unwrap().bytes, &LoadLimits::default())
                    .unwrap();
            assert!(
                counted
                    .pack
                    .rules
                    .iter()
                    .all(|r| r.stage == fastwaf_ir::PatchStage::Count)
            );
        }
    }

    #[test]
    fn signatures_become_a_native_rule_set() {
        let mut o = FastWafRuleSet::new(
            "shop-rules",
            FastWafRuleSetSpec {
                rules: vec![json!({
                    "id": "shop-1", "family": "custom", "severity": "critical",
                    "targets": ["query.values"], "match": {"contains": "\"evil\\u0001\n"}
                })],
                ..Default::default()
            },
        );
        o.metadata.namespace = Some("shop".into());
        let doc = o.document().unwrap();
        assert_eq!(doc.origin, "FastWafRuleSet shop/shop-rules");
        let l = load_rule_set_yaml(&doc.bytes, &LoadLimits::default()).unwrap();
        assert!(l.diagnostics.is_empty(), "{:?}", l.diagnostics);
        assert_eq!(l.rule_set.rules.len(), 1);
        assert!(FastWafRuleSet::from_native(&json!({"kind": "ConfigMap"}), None).is_err());
    }

    #[test]
    fn a_rule_that_cannot_be_read_spoils_only_its_rule_set() {
        let set = |name: &str, more: &str| {
            format!(
                r#"{{"apiVersion":"{}","kind":"{KIND}","metadata":{{"name":"{name}","namespace":"shop"}},"spec":{{"type":"Signatures","rules":[{{"id":"100001","family":"custom","severity":"critical","targets":["query.values"],"match":{{"contains":"x"}}{more}}}]}}}}"#,
                crate::crd::API_VERSION
            )
        };
        let deep = format!(r#","more":{}{}"#, "[".repeat(200), "]".repeat(200));
        let items = format!("{},{}", set("good", ""), set("deep", &deep));
        let list: kube::core::ObjectList<FastWafRuleSet> = serde_json::from_str(&format!(
            r#"{{"apiVersion":"{}","kind":"{KIND}List","metadata":{{}},"items":[{items}]}}"#,
            crate::crd::API_VERSION
        ))
        .unwrap();
        let event: kube::core::WatchEvent<FastWafRuleSet> = serde_json::from_str(&format!(
            r#"{{"type":"ADDED","object":{}}}"#,
            set("deep", &deep)
        ))
        .unwrap();
        assert!(matches!(event, kube::core::WatchEvent::Added(_)));
        let load = |r: &FastWafRuleSet| {
            fastwaf_rules::loader::from_value(&r.native(), &Default::default())
        };
        let (good, deep) = (load(&list.items[0]).unwrap(), load(&list.items[1]).unwrap());
        assert_eq!(good.rule_set.rules.len(), 1, "{:?}", good.diagnostics);
        assert!(deep.rule_set.rules.is_empty() && !deep.diagnostics.is_empty());
    }

    #[test]
    fn the_status_names_rules_with_the_backtracking_engine() {
        let message = |backtracking: &[&str]| {
            let checked = CheckedRules {
                digest: Digest::sha256(b""),
                count: 9,
                backtracking: backtracking.iter().map(|s| (*s).to_owned()).collect(),
            };
            let s = status(Ok(checked), RuleSetType::Signatures, 1, &[]);
            assert_eq!(s.rules, Some(9));
            s.conditions[0].message.clone()
        };
        assert_eq!(message(&[]), "9 rules loaded");
        let said = message(&["a", "b", "c", "d", "e", "f"]);
        assert!(
            said.starts_with("9 rules loaded; 6 with engine: backtrack"),
            "{said}"
        );
        assert!(said.ends_with(": a, b, c, d, e and 1 more"), "{said}");
    }
}
