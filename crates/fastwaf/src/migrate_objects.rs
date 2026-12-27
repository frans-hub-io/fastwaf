//! `fastwaf migrate config-maps`: rewrites manifests that keep OpenAPI documents, rule files,
//! CVE rule packs and certificates in ConfigMaps into the FastWAF objects that replaced them.
//!
//! - `openapi.sources[].configMapRef` becomes `apiSpecRef` and a `FastWafApiSpec`;
//! - `signatures.ruleSetRefs[].configMapRef` and `virtualPatchRefs[].configMapRef` become a
//!   reference to a `FastWafRuleSet`;
//! - `caConfigMapRef` and `signature.publicKeyRef` become the PEM text in the policy;
//! - ReferenceGrants that let policies read those ConfigMaps let them read the new objects.
//!
//! Rule files (`rules.fastwaf.franshub.io/v1`) in the input become `FastWafRuleSet` objects.
//!
//! ConfigMaps whose every key was converted leave the output; every other document passes
//! through unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use fastwaf_controller::apispec::{
    self, ApiSpecType, FastWafApiSpec, FastWafApiSpecSpec, MAX_GZIP_CHARS,
};
use fastwaf_controller::crd::{GROUP, KIND};
use fastwaf_controller::offline::read_documents;
use fastwaf_controller::ruleset::{self, FastWafRuleSet, RuleSetType};
use k8s_openapi::ByteString;
use serde_json::{Map, Value, json};

use crate::migrate::{ReportItem, ReportKind, report_text};
use crate::tooling::read_document_files;

/// ConfigMap earlier charts installed the CVE rule packs in.
const CHART_PACKS: &str = "fastwaf-cve-packs";

/// `fastwaf migrate config-maps` flags.
#[derive(Debug, Clone, Args)]
pub struct ConfigMapsArgs {
    /// YAML file or directory with the FastWafPolicy objects, the ConfigMaps they reference and
    /// their ReferenceGrants (multi-document, `List` objects allowed). Repeatable.
    #[arg(long = "file", required = true)]
    pub files: Vec<PathBuf>,
    /// Namespace of the FastWafRuleSet objects made from rule files.
    #[arg(long)]
    pub namespace: Option<String>,
    /// Label the CVE rule packs made from rule files so that they apply to every policy (in the
    /// namespace FastWAF is installed in).
    #[arg(long)]
    pub default_packs: bool,
    /// Write the manifests here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// The rewritten documents and what needs attention.
#[derive(Debug, Default)]
pub struct Converted {
    /// New objects first, then the input documents in their order.
    pub documents: Vec<Value>,
    /// References that could not be converted, and notes.
    pub report: Vec<ReportItem>,
}

type Name = (String, String);

/// Content of a ConfigMap key.
enum Content {
    Text(String),
    /// A gzip stream in base64.
    Gzip(String),
}

struct Converter {
    maps: BTreeMap<Name, Value>,
    /// Keys used as OpenAPI documents and as rule sets, per ConfigMap (they decide the names).
    spec_keys: BTreeMap<Name, BTreeSet<String>>,
    rule_keys: BTreeMap<Name, BTreeSet<String>>,
    used: BTreeMap<Name, BTreeSet<String>>,
    /// New objects by kind, namespace and name.
    objects: BTreeMap<(&'static str, String, String), Value>,
    /// New objects by the ConfigMap they came from.
    made: BTreeMap<Name, BTreeSet<(&'static str, String)>>,
    report: Vec<ReportItem>,
}

fn text_at<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

fn namespace_of(v: &Value) -> String {
    text_at(v, "/metadata/namespace")
        .unwrap_or("default")
        .to_owned()
}

fn is_policy(v: &Value) -> bool {
    text_at(v, "/kind") == Some(KIND)
        && text_at(v, "/apiVersion").is_some_and(|a| a.starts_with(&format!("{GROUP}/")))
}

fn is_config_map(v: &Value) -> bool {
    text_at(v, "/kind") == Some("ConfigMap") && text_at(v, "/apiVersion") == Some("v1")
}

/// The ConfigMap, the key and the namespace as written of a reference.
fn parts(r: &Value, own: &str) -> (Name, Option<String>, Option<String>) {
    let ns = text_at(r, "/namespace").map(str::to_owned);
    (
        (
            ns.clone().unwrap_or_else(|| own.to_owned()),
            text_at(r, "/name").unwrap_or_default().to_owned(),
        ),
        text_at(r, "/key").map(str::to_owned),
        ns,
    )
}

fn label(s: &str) -> String {
    let stem = s.rsplit_once('.').map_or(s, |(a, _)| a);
    let mapped: String = stem
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() { c } else { '-' }
        })
        .collect();
    mapped.trim_matches('-').to_owned()
}

/// Name of the object made from a key: the ConfigMap's, with the key when several are used.
fn object_name(map: &str, key: &str, keys: usize) -> String {
    let suffix = label(key);
    if keys <= 1 || suffix.is_empty() {
        return map.to_owned();
    }
    format!("{map}-{suffix}").chars().take(253).collect()
}

fn object_ref(name: &str, namespace: Option<String>) -> Value {
    let mut m = Map::new();
    m.insert("name".into(), json!(name));
    if let Some(ns) = namespace {
        m.insert("namespace".into(), json!(ns));
    }
    Value::Object(m)
}

impl Converter {
    fn problem(&mut self, source: &str, item: String, reason: String) {
        self.report.push(ReportItem {
            kind: ReportKind::NotTranslated,
            source: source.to_owned(),
            line: None,
            item,
            reason,
        });
    }

    fn content(&self, map: &Name, key: &str) -> Result<Content, String> {
        let shown = format!("ConfigMap {}/{}", map.0, map.1);
        let cm = self
            .maps
            .get(map)
            .ok_or_else(|| format!("{shown} is not in the input"))?;
        if let Some(t) = cm
            .get("data")
            .and_then(|d| d.get(key))
            .and_then(Value::as_str)
        {
            return Ok(Content::Text(t.to_owned()));
        }
        let encoded = cm
            .get("binaryData")
            .and_then(|d| d.get(key))
            .ok_or_else(|| format!("{shown} has no key {key}"))?;
        let bytes: ByteString = serde_json::from_value(encoded.clone())
            .map_err(|_| format!("{shown}: binaryData {key} is not base64"))?;
        if bytes.0.starts_with(&[0x1f, 0x8b]) {
            return Ok(Content::Gzip(
                encoded.as_str().unwrap_or_default().to_owned(),
            ));
        }
        String::from_utf8(bytes.0)
            .map(Content::Text)
            .map_err(|_| format!("{shown}: key {key} is neither text nor gzip"))
    }

    fn text(&self, map: &Name, key: &str) -> Result<String, String> {
        match self.content(map, key)? {
            Content::Text(t) => Ok(t),
            Content::Gzip(_) => Err(format!(
                "ConfigMap {}/{}: key {key} is compressed",
                map.0, map.1
            )),
        }
    }

    fn mark(&mut self, map: &Name, key: &str) {
        self.used
            .entry(map.clone())
            .or_default()
            .insert(key.to_owned());
    }

    fn add(&mut self, map: &Name, kind: &'static str, name: &str, object: Value) {
        self.made
            .entry(map.clone())
            .or_default()
            .insert((kind, name.to_owned()));
        self.objects
            .insert((kind, map.0.clone(), name.to_owned()), object);
    }

    /// `configMapRef` of an OpenAPI source: the new reference.
    fn api_spec(&mut self, map: &Name, key: &str) -> Result<String, String> {
        let keys = self.spec_keys.get(map).map_or(1, BTreeSet::len);
        let name = object_name(&map.1, key, keys);
        let spec = match self.content(map, key)? {
            Content::Text(t) => FastWafApiSpecSpec {
                r#type: ApiSpecType::Openapi,
                document: Some(t),
                gzip: None,
            },
            Content::Gzip(b64) if b64.len() <= MAX_GZIP_CHARS => FastWafApiSpecSpec {
                r#type: ApiSpecType::Openapi,
                document: None,
                gzip: Some(b64),
            },
            Content::Gzip(_) => return Err("the compressed document is too large".to_owned()),
        };
        let mut o = FastWafApiSpec::new(&name, spec);
        o.metadata.namespace = Some(map.0.clone());
        self.add(map, apispec::KIND, &name, to_value(&o)?);
        self.mark(map, key);
        Ok(name)
    }

    fn rule_set(&mut self, map: &Name, key: &str, pack: Option<&str>) -> Result<String, String> {
        let keys = self.rule_keys.get(map).map_or(1, BTreeSet::len);
        let text = self.text(map, key)?;
        let doc = read_documents(&text)
            .map_err(|e| format!("key {key}: {e}"))?
            .into_iter()
            .next()
            .ok_or_else(|| format!("key {key} is empty"))?;
        let name = match pack {
            Some(p) => p.to_owned(),
            None => object_name(&map.1, key, keys),
        };
        let mut o = FastWafRuleSet::from_native(&doc, Some(&name))?;
        let wanted = match pack {
            Some(_) => RuleSetType::VirtualPatches,
            None => RuleSetType::Signatures,
        };
        if o.spec.r#type != wanted {
            return Err(format!("key {key} does not hold {}", wanted.as_str()));
        }
        o.metadata.namespace = Some(map.0.clone());
        self.add(map, ruleset::KIND, &name, to_value(&o)?);
        self.mark(map, key);
        Ok(name)
    }

    fn source(&mut self, shown: &str, own: &str, at: &str, source: &mut Map<String, Value>) {
        if let Some(r) = source.remove("configMapRef") {
            let (map, key, ns) = parts(&r, own);
            let key = key.unwrap_or_default();
            let name = match self.api_spec(&map, &key) {
                Ok(n) => n,
                Err(e) => {
                    let keys = self.spec_keys.get(&map).map_or(1, BTreeSet::len);
                    let name = object_name(&map.1, &key, keys);
                    self.problem(
                        shown,
                        format!("{at}.configMapRef"),
                        format!("{e}; create FastWafApiSpec {}/{name}", map.0),
                    );
                    name
                }
            };
            source.insert("apiSpecRef".into(), object_ref(&name, ns));
        }
        for kind in ["url", "git", "oci"] {
            let Some(s) = source.get_mut(kind).and_then(Value::as_object_mut) else {
                continue;
            };
            let secret = s.contains_key("secretRef");
            if let Some(r) = s.remove("caConfigMapRef") {
                let at = format!("{at}.{kind}.caConfigMapRef");
                if secret {
                    let reason = "with secretRef the CA certificates come from key ca.crt of the Secret; put them there";
                    self.problem(shown, at, reason.to_owned());
                    continue;
                }
                if let Some(pem) = self.pem(shown, own, at, &r) {
                    s.insert("caCertificates".into(), json!(pem));
                }
            }
        }
        if let Some(s) = source.get_mut("signature").and_then(Value::as_object_mut)
            && let Some(r) = s.remove("publicKeyRef")
        {
            let at = format!("{at}.signature.publicKeyRef");
            if let Some(pem) = self.pem(shown, own, at, &r) {
                s.insert("publicKey".into(), json!(pem));
            }
        }
    }

    fn pem(&mut self, shown: &str, own: &str, at: String, r: &Value) -> Option<String> {
        let (map, key, _) = parts(r, own);
        let key = key.unwrap_or_default();
        match self.text(&map, &key) {
            Ok(t) => {
                self.mark(&map, &key);
                Some(t)
            }
            Err(e) => {
                self.problem(shown, at, format!("{e}; put the PEM text in the policy"));
                None
            }
        }
    }

    /// The key that holds `pack`: the named one, `<pack>.yaml`, or the one whose document
    /// carries the name.
    fn pack_key(&self, map: &Name, key: Option<String>, pack: &str) -> String {
        let key = key.unwrap_or_else(|| format!("{pack}.yaml"));
        if self.text(map, &key).is_ok() {
            return key;
        }
        self.maps
            .get(map)
            .and_then(|m| m.get("data"))
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .find(|(_, v)| {
                v.as_str()
                    .and_then(|t| read_documents(t).ok())
                    .and_then(|d| d.into_iter().next())
                    .is_some_and(|d| text_at(&d, "/metadata/name") == Some(pack))
            })
            .map_or(key, |(found, _)| found.clone())
    }

    fn settings(&mut self, shown: &str, own: &str, block: &str, s: &mut Value) {
        let sources = s
            .pointer_mut("/openapi/sources")
            .and_then(Value::as_array_mut);
        for (i, source) in sources.into_iter().flatten().enumerate() {
            if let Some(m) = source.as_object_mut() {
                self.source(shown, own, &format!("spec.{block}.openapi.sources[{i}]"), m);
            }
        }
        let refs = s
            .pointer_mut("/signatures/ruleSetRefs")
            .and_then(Value::as_array_mut);
        for (i, r) in refs.into_iter().flatten().enumerate() {
            let Some(old) = r.get("configMapRef").cloned() else {
                continue;
            };
            let (map, key, ns) = parts(&old, own);
            let key = key.unwrap_or_default();
            let name = self.rule_set(&map, &key, None).unwrap_or_else(|e| {
                let keys = self.rule_keys.get(&map).map_or(1, BTreeSet::len);
                let name = object_name(&map.1, &key, keys);
                self.problem(
                    shown,
                    format!("spec.{block}.signatures.ruleSetRefs[{i}]"),
                    format!("{e}; create FastWafRuleSet {}/{name}", map.0),
                );
                name
            });
            *r = object_ref(&name, ns);
        }
        let refs = s.get_mut("virtualPatchRefs").and_then(Value::as_array_mut);
        for (i, r) in refs.into_iter().flatten().enumerate() {
            let Some(old) = r.get("configMapRef").cloned() else {
                continue;
            };
            let pack = text_at(r, "/pack").unwrap_or_default().to_owned();
            let (map, key, ns) = parts(&old, own);
            let at = format!("spec.{block}.virtualPatchRefs[{i}]");
            if map.1 == CHART_PACKS && !self.maps.contains_key(&map) {
                self.report.push(ReportItem {
                    kind: ReportKind::Note,
                    source: shown.to_owned(),
                    line: None,
                    item: at,
                    reason: format!(
                        "FastWafRuleSet {}/{pack} is installed by the controller (cvePacks)",
                        map.0
                    ),
                });
            } else {
                let key = self.pack_key(&map, key, &pack);
                if let Err(e) = self.rule_set(&map, &key, Some(&pack)) {
                    self.problem(
                        shown,
                        at,
                        format!("{e}; create FastWafRuleSet {}/{pack}", map.0),
                    );
                }
            }
            self.made
                .entry(map)
                .or_default()
                .insert((ruleset::KIND, pack.clone()));
            *r = object_ref(&pack, ns);
        }
    }

    /// Points a ReferenceGrant's ConfigMap targets at the objects made from them.
    fn grant(&self, g: &mut Value) {
        let ns = namespace_of(g);
        let from = g.pointer("/spec/from").and_then(Value::as_array);
        let ours =
            |f: &Value| text_at(f, "/group") == Some(GROUP) && text_at(f, "/kind") == Some(KIND);
        let (any, all) = from.map_or((false, false), |f| (f.iter().any(ours), f.iter().all(ours)));
        if !any {
            return;
        }
        let Some(to) = g.pointer_mut("/spec/to").and_then(Value::as_array_mut) else {
            return;
        };
        let mut out: Vec<Value> = Vec::new();
        for t in to.drain(..) {
            let group = text_at(&t, "/group").unwrap_or_default();
            if !group.is_empty() || text_at(&t, "/kind") != Some("ConfigMap") {
                out.push(t);
                continue;
            }
            let made: BTreeSet<(&'static str, Option<String>)> = match text_at(&t, "/name") {
                Some(name) => self
                    .made
                    .get(&(ns.clone(), name.to_owned()))
                    .into_iter()
                    .flatten()
                    .map(|(k, n)| (*k, Some(n.clone())))
                    .collect(),
                None => self
                    .made
                    .iter()
                    .filter(|((n, _), _)| *n == ns)
                    .flat_map(|(_, made)| made.iter().map(|(k, _)| (*k, None)))
                    .collect(),
            };
            if made.is_empty() || !all {
                out.push(t);
            }
            for (kind, name) in made {
                let mut m = json!({"group": GROUP, "kind": kind});
                if let Some(n) = name {
                    m["name"] = json!(n);
                }
                if !out.contains(&m) {
                    out.push(m);
                }
            }
        }
        *to = out;
    }

    /// True when every key of the ConfigMap was converted.
    fn consumed(&self, cm: &Value) -> bool {
        let id = (
            namespace_of(cm),
            text_at(cm, "/metadata/name").unwrap_or_default().to_owned(),
        );
        self.used.get(&id).is_some_and(|used| {
            ["data", "binaryData"]
                .into_iter()
                .filter_map(|f| cm.get(f).and_then(Value::as_object))
                .flat_map(Map::keys)
                .all(|k| used.contains(k))
        })
    }
}

fn to_value<T: serde::Serialize>(o: &T) -> Result<Value, String> {
    serde_json::to_value(o).map_err(|e| e.to_string())
}

fn keys_of(docs: &[Value], path: &str) -> BTreeMap<Name, BTreeSet<String>> {
    let mut out: BTreeMap<Name, BTreeSet<String>> = BTreeMap::new();
    for p in docs.iter().filter(|d| is_policy(d)) {
        let own = namespace_of(p);
        for block in ["defaults", "overrides"] {
            let items = p
                .pointer(&format!("/spec/{block}/{path}"))
                .and_then(Value::as_array);
            for r in items
                .into_iter()
                .flatten()
                .filter_map(|i| i.get("configMapRef"))
            {
                let (map, key, _) = parts(r, &own);
                out.entry(map).or_default().extend(key);
            }
        }
    }
    out
}

/// Drops what the API server set on an object read with `kubectl get -o yaml`: applied again, the old
/// `resourceVersion` is a conflict.
pub(crate) fn strip_server_fields(d: &mut Value) {
    if let Some(o) = d.as_object_mut() {
        o.remove("status");
    }
    let Some(meta) = d.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    for field in [
        "creationTimestamp",
        "generation",
        "managedFields",
        "resourceVersion",
        "selfLink",
        "uid",
    ] {
        meta.remove(field);
    }
    if let Some(a) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
        a.remove("kubectl.kubernetes.io/last-applied-configuration");
        if a.is_empty() {
            meta.remove("annotations");
        }
    }
}

/// Rewrites the documents.
pub fn convert(docs: Vec<Value>) -> Converted {
    let mut c = Converter {
        maps: docs
            .iter()
            .filter(|d| is_config_map(d))
            .map(|d| {
                let name = text_at(d, "/metadata/name").unwrap_or_default().to_owned();
                ((namespace_of(d), name), d.clone())
            })
            .collect(),
        spec_keys: keys_of(&docs, "openapi/sources"),
        rule_keys: keys_of(&docs, "signatures/ruleSetRefs"),
        used: BTreeMap::new(),
        objects: BTreeMap::new(),
        made: BTreeMap::new(),
        report: Vec::new(),
    };
    let mut docs = docs;
    for p in docs.iter_mut().filter(|d| is_policy(d)) {
        let own = namespace_of(p);
        let shown = format!(
            "{KIND} {own}/{}",
            text_at(p, "/metadata/name").unwrap_or_default()
        );
        for block in ["defaults", "overrides"] {
            if let Some(s) = p.pointer_mut(&format!("/spec/{block}")) {
                c.settings(&shown, &own, block, s);
            }
        }
    }
    for g in docs
        .iter_mut()
        .filter(|d| text_at(d, "/kind") == Some("ReferenceGrant"))
    {
        c.grant(g);
    }
    docs.retain(|d| !is_config_map(d) || !c.consumed(d));
    docs.iter_mut().for_each(strip_server_fields);
    let mut documents: Vec<Value> = std::mem::take(&mut c.objects).into_values().collect();
    documents.append(&mut docs);
    Converted {
        documents,
        report: c.report,
    }
}

/// Turns the rule files among the documents into objects.
pub fn convert_rule_files(
    docs: &mut [Value],
    namespace: Option<&str>,
    default_packs: bool,
) -> Result<(), String> {
    for d in docs {
        if text_at(d, "/apiVersion") != Some(fastwaf_rules::loader::API_VERSION) {
            continue;
        }
        let mut o = FastWafRuleSet::from_native(d, None)?;
        o.metadata.namespace = namespace.map(str::to_owned);
        if default_packs && o.spec.r#type == RuleSetType::VirtualPatches {
            o.metadata.labels = Some(BTreeMap::from([(
                ruleset::LABEL_DEFAULT_PACK.to_owned(),
                "true".to_owned(),
            )]));
        }
        *d = to_value(&o)?;
    }
    Ok(())
}

/// Runs `fastwaf migrate config-maps`: 0 when every reference was converted, 1 when some need
/// attention (the output is still written), 2 for an input error.
pub fn run_config_maps(args: &ConfigMapsArgs) -> ExitCode {
    let read = read_document_files(&args.files).and_then(|mut d| {
        convert_rule_files(&mut d, args.namespace.as_deref(), args.default_packs).map(|()| d)
    });
    let docs = match read {
        Ok(d) => d,
        Err(e) => {
            eprintln!("migrate: {e}");
            return ExitCode::from(2);
        }
    };
    let c = convert(docs);
    let mut text = String::new();
    for d in &c.documents {
        match serde_saphyr::to_string(d) {
            Ok(y) => {
                text.push_str("---\n");
                text.push_str(&y);
            }
            Err(e) => {
                eprintln!("migrate: {e}");
                return ExitCode::from(2);
            }
        }
    }
    match &args.out {
        Some(p) => {
            if let Err(e) = std::fs::write(p, &text) {
                eprintln!("migrate: {}: {e}", p.display());
                return ExitCode::from(2);
            }
        }
        None => print!("{text}"),
    }
    eprint!("{}", report_text(&c.report));
    if c.report.iter().any(|r| r.kind == ReportKind::NotTranslated) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "openapi: 3.1.0\\ninfo: {title: t, version: '1'}\\npaths: {/orders: {get: {responses: {'200': {description: ok}}}}}\\n";

    fn manifests() -> String {
        format!(
            r#"apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: orders-api, namespace: shop}}
spec:
  targetRefs: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}}]
  defaults:
    openapi:
      sources:
        - {{name: orders, configMapRef: {{name: orders-openapi, key: orders.yaml}}}}
    signatures:
      ruleSetRefs:
        - configMapRef: {{name: rules, key: shop.yaml, namespace: sec}}
        - configMapRef: {{name: rules, key: more.yaml, namespace: sec}}
    virtualPatchRefs:
      - {{pack: strapi, configMapRef: {{name: packs, namespace: sec}}}}
      - {{pack: spring, configMapRef: {{name: fastwaf-cve-packs, namespace: fastwaf-system}}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: orders-openapi, namespace: shop}}
data:
  orders.yaml: "{SPEC}"
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: rules, namespace: sec}}
data:
  shop.yaml: |
    apiVersion: rules.fastwaf.franshub.io/v1
    kind: RuleSet
    metadata: {{name: shop, version: "1"}}
    rules: [{{id: shop.1, family: sqli, paranoia: 1, severity: critical, targets: [query.values], match: {{contains: x}}}}]
  more.yaml: |
    apiVersion: rules.fastwaf.franshub.io/v1
    kind: RuleSet
    metadata: {{name: more, version: "1"}}
    rules: [{{id: more.1, family: sqli, paranoia: 1, severity: critical, targets: [query.values], match: {{contains: other}}}}]
  notes: kept
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: packs, namespace: sec}}
data:
  strapi.yaml: |
{pack}
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {{name: waf, namespace: sec}}
spec:
  from: [{{group: fastwaf.franshub.io, kind: FastWafPolicy, namespace: shop}}]
  to:
    - {{group: "", kind: ConfigMap, name: rules}}
    - {{group: "", kind: ConfigMap, name: packs}}
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {{name: packs, namespace: fastwaf-system}}
spec:
  from: [{{group: fastwaf.franshub.io, kind: FastWafPolicy, namespace: shop}}]
  to: [{{group: "", kind: ConfigMap, name: fastwaf-cve-packs}}]
"#,
            pack = include_str!("../../../rules/cve/strapi.yaml")
                .lines()
                .map(|l| format!("    {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    }

    fn find<'a>(docs: &'a [Value], kind: &str, name: &str) -> Option<&'a Value> {
        docs.iter().find(|d| {
            text_at(d, "/kind") == Some(kind) && text_at(d, "/metadata/name") == Some(name)
        })
    }

    #[test]
    fn manifests_convert_and_resolve() {
        let c = convert(read_documents(&manifests()).unwrap());
        assert_eq!(c.report.len(), 1, "{:?}", c.report);
        assert_eq!(c.report[0].kind, ReportKind::Note);
        let policy = find(&c.documents, KIND, "orders-api").unwrap();
        assert_eq!(
            policy["spec"]["defaults"]["openapi"]["sources"][0],
            json!({"name": "orders", "apiSpecRef": {"name": "orders-openapi"}})
        );
        assert_eq!(
            policy["spec"]["defaults"]["signatures"]["ruleSetRefs"],
            json!([{"name": "rules-shop", "namespace": "sec"}, {"name": "rules-more", "namespace": "sec"}])
        );
        assert_eq!(
            policy["spec"]["defaults"]["virtualPatchRefs"],
            json!([{"name": "strapi", "namespace": "sec"}, {"name": "spring", "namespace": "fastwaf-system"}])
        );
        assert!(find(&c.documents, "ConfigMap", "orders-openapi").is_none());
        assert!(find(&c.documents, "ConfigMap", "packs").is_none());
        assert!(
            find(&c.documents, "ConfigMap", "rules").is_some(),
            "a key nobody references stays"
        );
        assert_eq!(
            find(&c.documents, "ReferenceGrant", "waf").unwrap()["spec"]["to"],
            json!([
                {"group": GROUP, "kind": "FastWafRuleSet", "name": "rules-more"},
                {"group": GROUP, "kind": "FastWafRuleSet", "name": "rules-shop"},
                {"group": GROUP, "kind": "FastWafRuleSet", "name": "strapi"},
            ])
        );
        assert_eq!(
            find(&c.documents, "ReferenceGrant", "packs").unwrap()["spec"]["to"],
            json!([{"group": GROUP, "kind": "FastWafRuleSet", "name": "spring"}])
        );

        let mut input = fastwaf_controller::offline::OfflineInput::new(c.documents.clone());
        input.installed_packs = ruleset::builtin_packs(&BTreeMap::new());
        let r = crate::tooling::run_offline(input).unwrap();
        assert!(r.failures().is_empty(), "{:?}", r.failures());

        let again = convert(c.documents.clone());
        assert_eq!(again.documents.len(), c.documents.len());
        assert_eq!(
            find(&again.documents, KIND, "orders-api"),
            find(&c.documents, KIND, "orders-api"),
            "converted manifests stay as they are"
        );
    }

    #[test]
    fn rule_files_become_objects() {
        let mut docs = read_documents(include_str!("../../../rules/cve/strapi.yaml")).unwrap();
        convert_rule_files(&mut docs, Some("fastwaf-system"), true).unwrap();
        let o: FastWafRuleSet = serde_json::from_value(docs[0].clone()).unwrap();
        assert!(o.is_default_pack());
        assert_eq!(o.metadata.name.as_deref(), Some("strapi"));
        assert_eq!(o.metadata.namespace.as_deref(), Some("fastwaf-system"));
    }

    #[test]
    fn objects_read_from_the_cluster_can_be_applied() {
        let docs = read_documents(
            r#"apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata:
  name: p
  namespace: shop
  labels: {team: shop}
  annotations: {kubectl.kubernetes.io/last-applied-configuration: "{}"}
  creationTimestamp: "2026-01-01T00:00:00Z"
  generation: 3
  resourceVersion: "42"
  uid: 00000000-0000-0000-0000-000000000000
spec: {defaults: {mode: monitor}}
status: {ancestors: []}
"#,
        )
        .unwrap();
        assert_eq!(
            convert(docs).documents[0],
            json!({
                "apiVersion": "fastwaf.franshub.io/v1alpha1",
                "kind": "FastWafPolicy",
                "metadata": {"name": "p", "namespace": "shop", "labels": {"team": "shop"}},
                "spec": {"defaults": {"mode": "monitor"}},
            })
        );
    }

    #[test]
    fn missing_config_maps_and_pem_fields() {
        let docs = read_documents(
            r#"apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: p, namespace: shop}
spec:
  defaults:
    openapi:
      sources:
        - name: a
          url: {url: https://specs.example.com/a.json, caConfigMapRef: {name: ca, key: ca.crt}}
          signature: {publicKeyRef: {name: keys, key: cosign.pub}}
        - {name: b, configMapRef: {name: absent, key: b.yaml}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ca, namespace: shop}
data: {ca.crt: PEM}
"#,
        )
        .unwrap();
        let c = convert(docs);
        let sources = &c.documents[0]["spec"]["defaults"]["openapi"]["sources"];
        assert_eq!(sources[0]["url"]["caCertificates"], "PEM");
        assert_eq!(sources[0]["signature"], json!({}));
        assert_eq!(sources[1]["apiSpecRef"], json!({"name": "absent"}));
        assert_eq!(c.documents.len(), 1);
        let reasons: Vec<&str> = c.report.iter().map(|r| r.reason.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "ConfigMap shop/keys is not in the input; put the PEM text in the policy",
                "ConfigMap shop/absent is not in the input; create FastWafApiSpec shop/absent",
            ]
        );
    }
}
