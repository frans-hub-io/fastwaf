//! A FastWafPolicy checked against the structural schema of its CustomResourceDefinition
//! ([`fastwaf_controller::crd::crd`]), as the API server checks it on create with strict field
//! validation (`kubectl apply` reports unknown fields): types, required fields, enums, lengths,
//! patterns, ranges, item and property counts, and unknown fields. CEL rules
//! (`x-kubernetes-validations`) are counted, not evaluated; the offline compile that follows
//! checks what they guard.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Most errors reported for one object.
pub const MAX_ERRORS: usize = 50;

/// One schema error.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SchemaError {
    /// Field path, e.g. `spec.defaults.mode`.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

/// The outcome of a schema check.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaReport {
    /// Errors, at most [`MAX_ERRORS`].
    pub errors: Vec<SchemaError>,
    /// More errors were found than reported.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// CEL rules on fields present in the object that were not evaluated.
    pub cel_rules_not_evaluated: usize,
}

fn crd_schema() -> &'static Value {
    static S: OnceLock<Value> = OnceLock::new();
    S.get_or_init(|| {
        let crd = fastwaf_controller::crds()
            .into_iter()
            .find(|(_, c)| c.spec.names.kind == fastwaf_controller::crd::KIND)
            .and_then(|(_, c)| serde_json::to_value(c).ok())
            .unwrap_or_default();
        crd.pointer("/spec/versions/0/schema/openAPIV3Schema")
            .cloned()
            .unwrap_or(Value::Null)
    })
}

struct Checker {
    report: SchemaReport,
    patterns: HashMap<String, Option<Regex>>,
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

impl Checker {
    fn error(&mut self, path: &str, message: String) {
        if self.report.errors.len() >= MAX_ERRORS {
            self.report.truncated = true;
            return;
        }
        self.report.errors.push(SchemaError {
            path: if path.is_empty() {
                "(root)".to_owned()
            } else {
                path.to_owned()
            },
            message,
        });
    }

    fn pattern(&mut self, p: &str) -> Option<&Regex> {
        self.patterns
            .entry(p.to_owned())
            .or_insert_with(|| Regex::new(p).ok())
            .as_ref()
    }

    fn check(&mut self, schema: &Value, v: &Value, path: &str) {
        if v.is_null() {
            return;
        }
        if let Some(rules) = schema
            .get("x-kubernetes-validations")
            .and_then(Value::as_array)
        {
            self.report.cel_rules_not_evaluated += rules.len();
        }
        let int_or_string = schema
            .get("x-kubernetes-int-or-string")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let actual = type_name(v);
        if int_or_string {
            if !matches!(actual, "integer" | "string") {
                self.error(
                    path,
                    format!("must be an integer or a string, not {actual}"),
                );
                return;
            }
        } else if let Some(t) = schema.get("type").and_then(Value::as_str) {
            let ok = t == actual || (t == "number" && actual == "integer");
            if !ok {
                self.error(path, format!("must be {t}, not {actual}"));
                return;
            }
        }
        if let Some(e) = schema.get("enum").and_then(Value::as_array)
            && !e.contains(v)
        {
            let allowed: Vec<String> = e.iter().map(Value::to_string).collect();
            self.error(path, format!("must be one of {}", allowed.join(", ")));
        }
        match v {
            Value::String(s) => self.string(schema, s, path),
            Value::Number(n) => {
                let x = n.as_f64().unwrap_or(0.0);
                if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
                    && x < min
                {
                    self.error(path, format!("must be at least {min}"));
                }
                if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
                    && x > max
                {
                    self.error(path, format!("must be at most {max}"));
                }
            }
            Value::Array(items) => {
                if let Some(min) = schema.get("minItems").and_then(Value::as_u64)
                    && (items.len() as u64) < min
                {
                    self.error(path, format!("must have at least {min} items"));
                }
                if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
                    && (items.len() as u64) > max
                {
                    self.error(path, format!("must have at most {max} items"));
                }
                if let Some(item_schema) = schema.get("items") {
                    for (i, item) in items.iter().enumerate() {
                        self.check(item_schema, item, &format!("{path}[{i}]"));
                    }
                }
            }
            Value::Object(m) => {
                if let Some(min) = schema.get("minProperties").and_then(Value::as_u64)
                    && (m.len() as u64) < min
                {
                    self.error(path, format!("must have at least {min} properties"));
                }
                if let Some(max) = schema.get("maxProperties").and_then(Value::as_u64)
                    && (m.len() as u64) > max
                {
                    self.error(path, format!("must have at most {max} properties"));
                }
                for r in schema
                    .get("required")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    if m.get(r).is_none_or(Value::is_null) {
                        self.error(&join(path, r), "is required".to_owned());
                    }
                }
                let preserve = schema
                    .get("x-kubernetes-preserve-unknown-fields")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let props = schema.get("properties").and_then(Value::as_object);
                let additional = schema.get("additionalProperties");
                for (k, x) in m {
                    if path.is_empty() && matches!(k.as_str(), "apiVersion" | "kind" | "metadata") {
                        continue;
                    }
                    let p = join(path, k);
                    if let Some(s) = props.and_then(|ps| ps.get(k)) {
                        self.check(s, x, &p);
                    } else if let Some(a) = additional.filter(|a| a.is_object()) {
                        self.check(a, x, &p);
                    } else if !preserve
                        && (props.is_some() || additional == Some(&Value::Bool(false)))
                    {
                        self.error(&p, "unknown field".to_owned());
                    }
                }
            }
            Value::Bool(_) | Value::Null => {}
        }
    }

    fn string(&mut self, schema: &Value, s: &str, path: &str) {
        let n = s.chars().count() as u64;
        if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
            && n < min
        {
            self.error(path, format!("must be at least {min} characters long"));
        }
        if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
            && n > max
        {
            self.error(path, format!("must be at most {max} characters long"));
        }
        if let Some(p) = schema.get("pattern").and_then(Value::as_str) {
            let p = p.to_owned();
            if let Some(re) = self.pattern(&p)
                && !re.is_match(s)
            {
                self.error(path, format!("must match the pattern {p}"));
            }
        }
    }
}

/// Checks an object against the schema of its kind.
pub(crate) fn check_object(schema: &Value, doc: &Value) -> SchemaReport {
    let mut c = Checker {
        report: SchemaReport::default(),
        patterns: HashMap::new(),
    };
    c.check(schema, doc, "");
    c.report
}

/// Checks one FastWafPolicy document against the CRD schema; `apiVersion`, `kind` and
/// `metadata.name` are checked as the API server would.
pub fn check_policy(doc: &Value) -> SchemaReport {
    let mut c = Checker {
        report: SchemaReport::default(),
        patterns: HashMap::new(),
    };
    if doc.get("apiVersion").and_then(Value::as_str) != Some(fastwaf_controller::crd::API_VERSION) {
        c.error(
            "apiVersion",
            format!("must be {}", fastwaf_controller::crd::API_VERSION),
        );
    }
    if doc
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        c.error("metadata.name", "is required".to_owned());
    }
    let schema = crd_schema();
    if schema.is_object() {
        c.check(schema, doc, "");
    } else {
        c.error("", "the CRD schema is not available".to_owned());
    }
    c.report
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(spec: Value) -> Value {
        json!({"apiVersion": "fastwaf.franshub.io/v1alpha1", "kind": "FastWafPolicy",
               "metadata": {"name": "p", "namespace": "shop"}, "spec": spec})
    }

    #[test]
    fn valid_policy_passes() {
        let r = check_policy(&policy(json!({
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "orders"}],
            "defaults": {"mode": "Monitor"},
        })));
        assert!(r.errors.is_empty(), "{r:?}");
        assert!(r.cel_rules_not_evaluated > 0);
    }

    #[test]
    fn errors_name_the_field() {
        let r = check_policy(&policy(json!({
            "targetRefs": [],
            "defaults": {"mode": "Block", "unknownThing": 1, "signatures": {"paranoiaLevel": "high"}},
        })));
        let paths: Vec<&str> = r.errors.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"spec.targetRefs"), "{r:?}");
        assert!(paths.contains(&"spec.defaults.mode"), "{r:?}");
        assert!(paths.contains(&"spec.defaults.unknownThing"), "{r:?}");
        let r = check_policy(&json!({"apiVersion": "v1", "kind": "FastWafPolicy", "metadata": {}}));
        let paths: Vec<&str> = r.errors.iter().map(|e| e.path.as_str()).collect();
        assert!(
            paths.contains(&"apiVersion") && paths.contains(&"metadata.name"),
            "{r:?}"
        );
        assert!(paths.contains(&"spec"), "{r:?}");
    }
}
