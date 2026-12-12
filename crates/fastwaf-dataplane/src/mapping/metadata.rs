//! Route metadata (`envoy.config.core.v3.Metadata`) in one model, whether it arrives as the
//! text-format string of the `xds.route_metadata` attribute or as the structured
//! `metadata_context` of the ext_proc request.
//!
//! Strictness: only `filter_metadata` and `typed_filter_metadata` are accepted at the top level
//! (the typed entries are ignored), map entries carry at most one `key` and one `value`, a
//! `google.protobuf.Value` sets at most one kind, and a filter or struct key that appears twice
//! is an error (an ambiguous mapping is never resolved by picking one).

use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};

use super::MappingError;
use super::textproto::{self, MAX_DEPTH, TextMessage, TextValue};

/// A `google.protobuf.Value`.
#[derive(Clone, Debug, PartialEq)]
pub enum MdValue {
    /// `null_value` or no kind.
    Null,
    /// `bool_value`.
    Bool(bool),
    /// `number_value`.
    Number(f64),
    /// `string_value`.
    Str(String),
    /// `list_value`.
    List(Vec<MdValue>),
    /// `struct_value`.
    Struct(MdStruct),
}

/// A `google.protobuf.Struct` with unique keys in input order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MdStruct {
    /// Fields.
    pub fields: Vec<(String, MdValue)>,
}

impl MdStruct {
    /// The field `name`.
    pub fn get(&self, name: &str) -> Option<&MdValue> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn insert(&mut self, key: String, value: MdValue) -> Result<(), MappingError> {
        if self.fields.iter().any(|(k, _)| *k == key) {
            return Err(MappingError::Metadata("duplicate struct key"));
        }
        self.fields.push((key, value));
        Ok(())
    }
}

/// `filter_metadata` entries: filter name and its struct, unique names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteMetadata {
    /// Entries in input order.
    pub filters: Vec<(String, MdStruct)>,
}

impl RouteMetadata {
    /// The struct of the filter namespace `name`.
    pub fn filter(&self, name: &str) -> Option<&MdStruct> {
        self.filters.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn insert(&mut self, key: String, value: MdStruct) -> Result<(), MappingError> {
        if self.filters.iter().any(|(k, _)| *k == key) {
            return Err(MappingError::Metadata("duplicate filter_metadata key"));
        }
        self.filters.push((key, value));
        Ok(())
    }

    /// Parses the text-format string of the `xds.route_metadata` attribute.
    pub fn from_text(input: &[u8]) -> Result<Self, MappingError> {
        let msg = textproto::parse(input).map_err(MappingError::Text)?;
        let mut out = RouteMetadata::default();
        for (name, value) in &msg.fields {
            match name.as_str() {
                "filter_metadata" => {
                    let TextValue::Msg(entry) = value else {
                        return Err(MappingError::Metadata("filter_metadata is not a message"));
                    };
                    let (key, value) = map_entry(entry)?;
                    let st = match value {
                        None => MdStruct::default(),
                        Some(TextValue::Msg(m)) => text_struct(m)?,
                        Some(_) => {
                            return Err(MappingError::Metadata("filter value is not a struct"));
                        }
                    };
                    out.insert(key, st)?;
                }
                "typed_filter_metadata" => {}
                _ => return Err(MappingError::Metadata("unknown metadata field")),
            }
        }
        Ok(out)
    }

    /// Converts the structured `metadata_context`.
    pub fn from_proto(md: &Metadata) -> Result<Self, MappingError> {
        let mut keys: Vec<&String> = md.filter_metadata.keys().collect();
        keys.sort();
        let mut out = RouteMetadata::default();
        for k in keys {
            if let Some(st) = md.filter_metadata.get(k) {
                out.insert(k.clone(), proto_struct(st, 1)?)?;
            }
        }
        Ok(out)
    }
}

fn text_str(v: &TextValue) -> Result<String, MappingError> {
    match v {
        TextValue::Str(b) => {
            String::from_utf8(b.clone()).map_err(|_| MappingError::Metadata("string is not UTF-8"))
        }
        _ => Err(MappingError::Metadata("expected a string")),
    }
}

fn map_entry(entry: &TextMessage) -> Result<(String, Option<&TextValue>), MappingError> {
    for (n, _) in &entry.fields {
        if n != "key" && n != "value" {
            return Err(MappingError::Metadata("unknown map entry field"));
        }
    }
    let key = match entry.single("key").map_err(MappingError::Text)? {
        Some(v) => text_str(v)?,
        None => String::new(),
    };
    let value = entry.single("value").map_err(MappingError::Text)?;
    Ok((key, value))
}

fn text_struct(m: &TextMessage) -> Result<MdStruct, MappingError> {
    let mut out = MdStruct::default();
    for (name, value) in &m.fields {
        if name != "fields" {
            return Err(MappingError::Metadata("unknown struct field"));
        }
        let TextValue::Msg(entry) = value else {
            return Err(MappingError::Metadata("struct field is not a message"));
        };
        let (key, value) = map_entry(entry)?;
        let v = match value {
            None => MdValue::Null,
            Some(TextValue::Msg(m)) => text_value(m)?,
            Some(_) => return Err(MappingError::Metadata("struct value is not a message")),
        };
        out.insert(key, v)?;
    }
    Ok(out)
}

fn text_value(m: &TextMessage) -> Result<MdValue, MappingError> {
    if m.fields.len() > 1 {
        return Err(MappingError::Metadata("value sets more than one kind"));
    }
    let Some((name, value)) = m.fields.first() else {
        return Ok(MdValue::Null);
    };
    match (name.as_str(), value) {
        ("null_value", TextValue::Atom(a)) if a == "NULL_VALUE" || a == "0" => Ok(MdValue::Null),
        ("bool_value", TextValue::Atom(a)) => match a.as_str() {
            "true" | "True" | "t" | "1" => Ok(MdValue::Bool(true)),
            "false" | "False" | "f" | "0" => Ok(MdValue::Bool(false)),
            _ => Err(MappingError::Metadata("invalid bool")),
        },
        ("number_value", TextValue::Atom(a)) => a
            .parse::<f64>()
            .map(MdValue::Number)
            .map_err(|_| MappingError::Metadata("invalid number")),
        ("string_value", v @ TextValue::Str(_)) => Ok(MdValue::Str(text_str(v)?)),
        ("struct_value", TextValue::Msg(m)) => Ok(MdValue::Struct(text_struct(m)?)),
        ("list_value", TextValue::Msg(m)) => {
            let mut items = Vec::new();
            for (n, v) in &m.fields {
                if n != "values" {
                    return Err(MappingError::Metadata("unknown list field"));
                }
                let TextValue::Msg(vm) = v else {
                    return Err(MappingError::Metadata("list value is not a message"));
                };
                items.push(text_value(vm)?);
            }
            Ok(MdValue::List(items))
        }
        _ => Err(MappingError::Metadata("invalid value kind")),
    }
}

fn proto_struct(st: &Struct, depth: usize) -> Result<MdStruct, MappingError> {
    if depth > MAX_DEPTH {
        return Err(MappingError::Text(textproto::TextError::TooDeep));
    }
    let mut keys: Vec<&String> = st.fields.keys().collect();
    keys.sort();
    let mut out = MdStruct::default();
    for k in keys {
        if let Some(v) = st.fields.get(k) {
            out.insert(k.clone(), proto_value(v, depth + 1)?)?;
        }
    }
    Ok(out)
}

fn proto_value(v: &Value, depth: usize) -> Result<MdValue, MappingError> {
    if depth > MAX_DEPTH {
        return Err(MappingError::Text(textproto::TextError::TooDeep));
    }
    Ok(match &v.kind {
        None | Some(Kind::NullValue(_)) => MdValue::Null,
        Some(Kind::BoolValue(b)) => MdValue::Bool(*b),
        Some(Kind::NumberValue(n)) => MdValue::Number(*n),
        Some(Kind::StringValue(s)) => MdValue::Str(s.clone()),
        Some(Kind::StructValue(s)) => MdValue::Struct(proto_struct(s, depth + 1)?),
        Some(Kind::ListValue(l)) => MdValue::List(
            l.values
                .iter()
                .map(|x| proto_value(x, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
    })
}

/// Strings of a value that is a string or a list of strings; anything else is an error.
pub fn string_list(v: &MdValue) -> Result<Vec<&str>, MappingError> {
    match v {
        MdValue::Str(s) => Ok(vec![s.as_str()]),
        MdValue::List(items) => items
            .iter()
            .map(|i| match i {
                MdValue::Str(s) => Ok(s.as_str()),
                _ => Err(MappingError::Metadata("list item is not a string")),
            })
            .collect(),
        _ => Err(MappingError::Metadata(
            "expected a string or a list of strings",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_proto_agree() {
        let text = "filter_metadata { key: \"k\" value { fields { key: \"a\" value { list_value { values { string_value: \"x\" } values { string_value: \"y\" } } } } fields { key: \"n\" value { number_value: 2 } } fields { key: \"z\" value { } } } }";
        let md = RouteMetadata::from_text(text.as_bytes()).unwrap();
        let st = md.filter("k").unwrap();
        assert_eq!(string_list(st.get("a").unwrap()).unwrap(), vec!["x", "y"]);
        assert_eq!(st.get("n"), Some(&MdValue::Number(2.0)));
        assert_eq!(st.get("z"), Some(&MdValue::Null));

        let mut s = Struct::default();
        s.fields.insert(
            "a".into(),
            Value {
                kind: Some(Kind::StringValue("x".into())),
            },
        );
        let mut proto = Metadata::default();
        proto.filter_metadata.insert("k".into(), s);
        let md2 = RouteMetadata::from_proto(&proto).unwrap();
        assert_eq!(
            string_list(md2.filter("k").unwrap().get("a").unwrap()).unwrap(),
            vec!["x"]
        );
    }

    #[test]
    fn rejects_ambiguity_and_unknowns() {
        for bad in [
            "filter_metadata { key: \"k\" } filter_metadata { key: \"k\" }",
            "filter_metadata { key: \"k\" key: \"j\" }",
            "filter_metadata { key: \"k\" value { fields { key: \"a\" } fields { key: \"a\" } } }",
            "filter_metadata { key: \"k\" value { fields { key: \"a\" value { string_value: \"x\" bool_value: true } } } }",
            "other { }",
            "filter_metadata { key: \"k\" other: 1 }",
            "filter_metadata: 1",
            "filter_metadata { key: 1 }",
            "filter_metadata { key: \"k\" value { fields { key: \"a\" value { string_value: X } } } }",
            "filter_metadata { key: \"\\xff\" }",
        ] {
            assert!(RouteMetadata::from_text(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
