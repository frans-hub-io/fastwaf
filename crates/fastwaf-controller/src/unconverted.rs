//! Objects that are still stored in the format of 0.4 (`v1alpha1`).
//!
//! Read as `v1beta1`, such an object has lost the fields that were renamed, and looks valid. Read as
//! `v1alpha1` it has everything it was written with, so that is where the old format shows.
//! Writes in `v1alpha1` are refused, so once no such object is left, none can appear.
//!
//! An object whose names did not change shows it only in values that the current version would not
//! accept. Those count only while nobody has written the object in the current version: what the API
//! server took in that version is converted, whatever a later release adds to the schema.

use std::collections::HashMap;
use std::sync::Arc;

use kube::Client;
use kube::api::ListParams;
use kube::core::{ApiResource, DynamicObject, Request};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use crate::crd::{API_VERSION, GROUP};

/// Objects read in one answer.
const PAGE: u32 = 200;
/// Most objects named at once.
pub(crate) const MAX_NAMED: usize = 20;

/// A list whose items are read one by one, so one of them cannot hide the others.
#[derive(Deserialize)]
pub(crate) struct RawList {
    #[serde(default)]
    metadata: ListMetadata,
    #[serde(default)]
    pub(crate) items: Vec<Box<RawValue>>,
}

#[derive(Default, Deserialize)]
struct ListMetadata {
    #[serde(default, rename = "continue")]
    more: Option<String>,
}

/// A kind of FastWAF with the schema of its current version.
#[derive(Clone)]
pub struct Stored {
    kind: String,
    plural: String,
    schema: Value,
    /// The compiled patterns of `schema`.
    patterns: Arc<HashMap<String, Regex>>,
    /// Where the controller reads the kind (`None`: the whole cluster).
    namespaces: Vec<Option<String>>,
}

impl Stored {
    /// From a CustomResourceDefinition; `None` when it is not one.
    pub fn from_crd(crd: &Value) -> Option<Self> {
        let text = |p: &str| crd.pointer(p)?.as_str().map(str::to_owned);
        let schema = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec")?
            .clone();
        let mut patterns = HashMap::new();
        collect_patterns(&schema, &mut patterns);
        Some(Stored {
            kind: text("/spec/names/kind")?,
            plural: text("/spec/names/plural")?,
            schema,
            patterns: Arc::new(patterns),
            namespaces: vec![None],
        })
    }

    /// Read only in these namespaces.
    pub fn within(mut self, namespaces: Vec<Option<String>>) -> Self {
        self.namespaces = namespaces;
        self
    }

    /// The kind name.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Where `spec` has something the current version does not know or, in an object that nobody has
    /// written in that version, would not accept.
    pub fn leftover(&self, object: &Value) -> Option<String> {
        let spec = object.get("spec")?;
        let check = |patterns| Check { patterns }.leftover(&self.schema, spec, "spec");
        check(None).or_else(|| {
            (!written_in_current(object))
                .then(|| check(Some(&*self.patterns)))
                .flatten()
        })
    }
}

/// True when the API server took the `spec` of the object, or a part of it, in the current version.
fn written_in_current(object: &Value) -> bool {
    let entries = object.pointer("/metadata/managedFields");
    entries.and_then(Value::as_array).is_some_and(|all| {
        all.iter().any(|e| {
            e["apiVersion"] == API_VERSION
                && e["subresource"].as_str().unwrap_or_default().is_empty()
                && e["fieldsV1"].get("f:spec").is_some()
        })
    })
}

/// The API server reads patterns as Go does, where `\s`, `\d` and `\w` are ASCII only.
fn go_pattern(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push(c);
                    break;
                };
                let set = match next.to_ascii_lowercase() {
                    's' => "\\t\\n\\f\\r ",
                    'd' => "0-9",
                    'w' => "0-9A-Za-z_",
                    _ => "",
                };
                match (set, class, next.is_ascii_uppercase()) {
                    ("", ..) | (_, true, true) => out.extend([c, next]),
                    (_, true, false) => out.push_str(set),
                    (_, false, not) => {
                        out.push_str(if not { "[^" } else { "[" });
                        out.push_str(set);
                        out.push(']');
                    }
                }
            }
            _ => {
                class = match c {
                    '[' => true,
                    ']' => false,
                    _ => class,
                };
                out.push(c);
            }
        }
    }
    out
}

/// The schemas below `schema`: of its fields, of the values of a map and of the entries of a list.
fn below(schema: &Value) -> impl Iterator<Item = &Value> {
    let fields = schema.get("properties").and_then(Value::as_object);
    let others = [schema.get("additionalProperties"), schema.get("items")];
    fields
        .into_iter()
        .flat_map(|f| f.values())
        .chain(others.into_iter().flatten())
}

fn collect_patterns(schema: &Value, into: &mut HashMap<String, Regex>) {
    if let Some(p) = schema.get("pattern").and_then(Value::as_str)
        && !into.contains_key(p)
        && let Ok(compiled) = Regex::new(&go_pattern(p))
    {
        into.insert(p.to_owned(), compiled);
    }
    below(schema).for_each(|s| collect_patterns(s, into));
}

fn fits(schema: &Value, v: &Value) -> bool {
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => v.is_object(),
        Some("array") => v.is_array(),
        Some("string") => v.is_string(),
        Some("boolean") => v.is_boolean(),
        Some("integer" | "number") => v.is_number(),
        _ => true,
    }
}

/// A look at one object.
struct Check<'a> {
    /// Look at patterns and required fields too.
    patterns: Option<&'a HashMap<String, Regex>>,
}

impl Check<'_> {
    fn leftover(&self, schema: &Value, v: &Value, at: &str) -> Option<String> {
        if v.is_null() {
            return None;
        }
        if !fits(schema, v) {
            return Some(at.to_owned());
        }
        match v {
            Value::Object(o) => {
                let fields = schema.get("properties").and_then(Value::as_object);
                let others = schema.get("additionalProperties").filter(|s| s.is_object());
                let open = schema["x-kubernetes-preserve-unknown-fields"] == true;
                let inside = o.iter().find_map(|(k, v)| {
                    let at = format!("{at}.{k}");
                    match fields.and_then(|f| f.get(k)).or(others) {
                        Some(below) => self.leftover(below, v, &at),
                        None if open || fields.is_none() => None,
                        None => Some(at),
                    }
                });
                inside.or_else(|| {
                    self.patterns?;
                    let missing = |name: &&str| {
                        let field = fields.and_then(|f| f.get(*name));
                        !o.contains_key(*name) && field.is_none_or(|f| f.get("default").is_none())
                    };
                    let required = schema.get("required")?.as_array()?;
                    let name = required.iter().filter_map(Value::as_str).find(missing)?;
                    Some(format!("{at}.{name} is missing"))
                })
            }
            Value::Array(items) => {
                let below = schema.get("items")?;
                items
                    .iter()
                    .enumerate()
                    .find_map(|(i, v)| self.leftover(below, v, &format!("{at}[{i}]")))
            }
            Value::String(text) => {
                let listed = schema.get("enum").and_then(Value::as_array);
                let pattern = schema.get("pattern").and_then(Value::as_str);
                let pattern = pattern.and_then(|p| self.patterns?.get(p));
                let good = listed.is_none_or(|l| l.iter().any(|a| a.as_str() == Some(text)))
                    && pattern.is_none_or(|p| p.is_match(text));
                (!good).then(|| at.to_owned())
            }
            _ => None,
        }
    }
}

/// An object that nobody converted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unconverted {
    /// Its kind.
    pub kind: String,
    /// Its namespace, empty for a cluster-scoped kind.
    pub namespace: String,
    /// Its name.
    pub name: String,
    /// The first field that shows the old format.
    pub at: String,
    /// Label `app.kubernetes.io/managed-by`.
    pub managed_by: Option<String>,
}

impl std::fmt::Display for Unconverted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let slash = if self.namespace.is_empty() { "" } else { "/" };
        let Self {
            kind,
            namespace,
            name,
            at,
            ..
        } = self;
        write!(f, "{kind} {namespace}{slash}{name} ({at})")
    }
}

impl Unconverted {
    fn new(kind: &str, object: &Value, at: String) -> Self {
        let text = |p: &str| object.pointer(p).and_then(Value::as_str);
        Unconverted {
            kind: kind.to_owned(),
            namespace: text("/metadata/namespace").unwrap_or_default().to_owned(),
            name: text("/metadata/name").unwrap_or_default().to_owned(),
            at,
            managed_by: text("/metadata/labels/app.kubernetes.io~1managed-by").map(str::to_owned),
        }
    }
}

/// The objects of `kinds` that nobody converted, with the first
/// field of each that shows it.
pub async fn unconverted(
    client: &Client,
    kinds: &[Stored],
) -> Result<Vec<Unconverted>, kube::Error> {
    let mut found = Vec::new();
    for k in kinds {
        let resource = ApiResource {
            group: GROUP.into(),
            version: "v1alpha1".into(),
            api_version: format!("{GROUP}/v1alpha1"),
            kind: k.kind.clone(),
            plural: k.plural.clone(),
        };
        for ns in &k.namespaces {
            let url = <DynamicObject as kube::Resource>::url_path(&resource, ns.as_deref());
            let mut params = ListParams::default().limit(PAGE);
            loop {
                let request = Request::new(&url)
                    .list(&params)
                    .map_err(kube::Error::BuildRequest)?;
                let page: RawList = match client.request(request).await {
                    Ok(page) => page,
                    // The version is no longer served, so nothing is stored in it.
                    Err(kube::Error::Api(e)) if e.code == 404 => break,
                    Err(e) => return Err(e),
                };
                for item in &page.items {
                    if let Ok(o) = serde_json::from_str::<Value>(item.get())
                        && let Some(at) = k.leftover(&o)
                    {
                        found.push(Unconverted::new(&k.kind, &o, at));
                    }
                }
                match page.metadata.more.filter(|m| !m.is_empty()) {
                    Some(more) => params = params.continue_token(&more),
                    None => break,
                }
            }
        }
    }
    Ok(found)
}

/// What to say about [`unconverted`] objects.
pub fn message(objects: &[Unconverted]) -> String {
    let mut named: Vec<String> = objects
        .iter()
        .take(MAX_NAMED)
        .map(ToString::to_string)
        .collect();
    if objects.len() > MAX_NAMED {
        named.push(format!("and {} more", objects.len() - MAX_NAMED));
    }
    format!(
        "these objects are still in the format of 0.4: {}; nothing is changed until they are converted. \
         Stop every controller of 0.4 first: it would drop settings of converted objects. Then convert \
         the objects with fastwaf migrate v1beta1 and replace them. Do not edit, patch, label or annotate \
         them before: that drops the settings whose names changed",
        named.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kind(name: &str) -> Stored {
        crate::crds()
            .iter()
            .filter_map(|(_, c)| Stored::from_crd(&serde_json::to_value(c).unwrap()))
            .find(|k| k.kind() == name)
            .unwrap()
    }

    #[test]
    fn the_old_format_shows_in_names_values_and_types() {
        let policy = kind("FastWafPolicy");
        for (defaults, at) in [
            (json!({"mode": "enforce-known"}), Some("spec.defaults.mode")),
            (
                json!({"protocols": {"websocket": {"requireJson": true}}}),
                Some("spec.defaults.protocols.websocket"),
            ),
            (
                json!({"openapi": {"violationActions": {"typeMismatch": "log"}}}),
                Some("spec.defaults.openapi.violationActions"),
            ),
            (
                json!({"callerIdentity": {"jwt": {"issuers": ["https://idp.example.com"]}}}),
                Some("spec.defaults.callerIdentity.jwt.issuers[0]"),
            ),
            (
                json!({"mode": "EnforceKnown", "bodyLimits": {"maxBodyBytes": "2Mi"}}),
                None,
            ),
            (json!({"mode": null}), None),
        ] {
            let o = json!({"spec": {"targetRefs": [], "defaults": defaults}});
            assert_eq!(policy.leftover(&o).as_deref(), at, "{o}");
        }
        assert_eq!(
            kind("FastWafInstallation")
                .leftover(&json!({"spec": {"clientIp": {}}}))
                .as_deref(),
            Some("spec.clientIp")
        );
        let rules = json!({"spec": {"type": "Signatures", "rules": [{"id": "a", "targets": ["args"], "match": {"rx": "x"}, "more": [1]}]}});
        assert_eq!(kind("FastWafRuleSet").leftover(&rules), None);
    }

    fn policy_with(defaults: Value) -> Value {
        json!({
            "metadata": {"managedFields": [
                {"apiVersion": "fastwaf.franshub.io/v1alpha1", "fieldsV1": {"f:spec": {}}},
                {"apiVersion": API_VERSION, "subresource": "status", "fieldsV1": {"f:status": {}}},
            ]},
            "spec": {"targetRefs": [], "defaults": defaults},
        })
    }

    #[test]
    fn the_old_format_shows_in_values_the_schema_refuses() {
        let policy = kind("FastWafPolicy");
        for (defaults, at) in [
            (
                json!({"csrf": {"exemptPaths": ["/pay", "/pay*"]}}),
                Some("spec.defaults.csrf.exemptPaths[1]"),
            ),
            (json!({"csrf": {"exemptPaths": ["/pay/*"]}}), None),
            (
                json!({"exclusions": [{"ruleIds": ["942100"], "comment": "search"}]}),
                Some("spec.defaults.exclusions[0].name is missing"),
            ),
        ] {
            let o = policy_with(defaults);
            assert_eq!(policy.leftover(&o).as_deref(), at, "{o}");
        }
    }

    #[test]
    fn what_was_written_in_the_current_version_is_converted() {
        let policy = kind("FastWafPolicy");
        let mut o = policy_with(json!({"csrf": {"exemptPaths": ["/pay*"]}}));
        let written =
            json!({"apiVersion": API_VERSION, "fieldsV1": {"f:spec": {"f:defaults": {}}}});
        let entries = o["metadata"]["managedFields"].as_array_mut().unwrap();
        entries.push(written);
        assert_eq!(policy.leftover(&o), None);
        o["spec"]["defaults"] = json!({"mode": "enforce-known"});
        assert_eq!(
            policy.leftover(&o).as_deref(),
            Some("spec.defaults.mode"),
            "a name or a value of 0.4 counts in any case"
        );
    }

    #[test]
    fn every_pattern_of_the_schemas_is_understood() {
        fn count(schema: &Value) -> Vec<String> {
            let own = schema.get("pattern").and_then(Value::as_str);
            let mut all: Vec<String> = own.map(str::to_owned).into_iter().collect();
            all.extend(below(schema).flat_map(count));
            all
        }
        for (_, crd) in crate::crds() {
            let Some(k) = Stored::from_crd(&serde_json::to_value(crd).unwrap()) else {
                continue;
            };
            for p in count(&k.schema) {
                assert!(k.patterns.contains_key(&p), "{}: {p}", k.kind());
            }
        }
    }

    #[test]
    fn patterns_mean_what_they_mean_in_go() {
        assert_eq!(
            go_pattern(r"^[^\s/]+\s\S\d\\s$"),
            "^[^\\t\\n\\f\\r /]+[\\t\\n\\f\\r ][^\\t\\n\\f\\r ][0-9]\\\\s$"
        );
        let no_space = Regex::new(&go_pattern(r"^[^\s]+$")).unwrap();
        assert!(no_space.is_match("a\u{a0}b") && !no_space.is_match("a b"));
    }
}
