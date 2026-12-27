//! Objects that are still stored in the format of 0.4 (`v1alpha1`).
//!
//! Read as `v1beta1`, such an object has lost the fields that were renamed, and looks valid. Read as
//! `v1alpha1` it has everything it was written with, so that is where the old format shows.
//! Writes in `v1alpha1` are refused, so once no such object is left, none can appear.

use kube::Client;
use kube::api::ListParams;
use kube::core::{ApiResource, DynamicObject, Request};
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use crate::crd::GROUP;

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
    /// Where the controller reads the kind (`None`: the whole cluster).
    namespaces: Vec<Option<String>>,
}

impl Stored {
    /// From a CustomResourceDefinition; `None` when it is not one.
    pub fn from_crd(crd: &Value) -> Option<Self> {
        let text = |p: &str| crd.pointer(p)?.as_str().map(str::to_owned);
        Some(Stored {
            kind: text("/spec/names/kind")?,
            plural: text("/spec/names/plural")?,
            schema: crd
                .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec")?
                .clone(),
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

    /// Where `spec` has something the current version does not know.
    pub fn leftover(&self, object: &Value) -> Option<String> {
        leftover(&self.schema, object.get("spec")?, "spec")
    }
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

fn leftover(schema: &Value, v: &Value, at: &str) -> Option<String> {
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
            o.iter().find_map(|(k, v)| {
                let at = format!("{at}.{k}");
                match fields.and_then(|f| f.get(k)).or(others) {
                    Some(below) => leftover(below, v, &at),
                    None if open || fields.is_none() => None,
                    None => Some(at),
                }
            })
        }
        Value::Array(items) => {
            let below = schema.get("items")?;
            items
                .iter()
                .enumerate()
                .find_map(|(i, v)| leftover(below, v, &format!("{at}[{i}]")))
        }
        Value::String(text) => {
            let allowed = schema.get("enum")?.as_array()?;
            (!allowed.iter().any(|a| a.as_str() == Some(text))).then(|| at.to_owned())
        }
        _ => None,
    }
}

/// `namespace/name` of an object.
pub(crate) fn name_of(o: &Value) -> String {
    let text = |p: &str| o.pointer(p).and_then(Value::as_str).unwrap_or_default();
    let (ns, name) = (text("/metadata/namespace"), text("/metadata/name"));
    let slash = if ns.is_empty() { "" } else { "/" };
    format!("{ns}{slash}{name}")
}

/// The objects of `kinds` that nobody converted, with the first
/// field of each that shows it.
pub async fn unconverted(client: &Client, kinds: &[Stored]) -> Result<Vec<String>, kube::Error> {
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
                        && found.len() < MAX_NAMED
                    {
                        found.push(format!("{} {} ({at})", k.kind, name_of(&o)));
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
pub fn message(objects: &[String]) -> String {
    format!(
        "these objects are still in the format of 0.4: {}; nothing is changed until they are converted \
         with fastwaf migrate v1beta1",
        objects.join("; ")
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
        let rules = json!({"spec": {"rules": [{"id": "a", "targets": ["args"], "match": {"rx": "x"}, "more": [1]}]}});
        assert_eq!(kind("FastWafRuleSet").leftover(&rules), None);
    }
}
