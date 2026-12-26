//! The schema arena of an [`crate::ApiSpec`] (contract §4.2).
//!
//! Schemas reference each other by [`SchemaId`] (an index into `ApiSpec::schemas`), so `$ref`
//! cycles are representable; patterns by [`PatternId`] (an index into `ApiSpec::patterns`).
//! Numbers are kept lexically (no floats in the IR, ADR-04).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Index into `ApiSpec::schemas`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaId(pub u32);

/// Index into `ApiSpec::patterns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PatternId(pub u32);

/// One arena entry; boolean schemas are OpenAPI 3.1 `true` / `false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SchemaNode {
    /// Accepts everything.
    True,
    /// Accepts nothing.
    False,
    /// A constrained schema.
    Schema(Box<Schema>),
}

/// A schema with its constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Schema {
    /// Allowed JSON types; empty = any.
    #[serde(default, skip_serializing_if = "TypeSet::is_any")]
    pub types: TypeSet,
    /// `enum`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enum_values: Option<Vec<JsonLiteral>>,
    /// `const`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub const_value: Option<JsonLiteral>,
    /// String constraints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string: Option<StringC>,
    /// Number constraints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<NumberC>,
    /// Array constraints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub array: Option<ArrayC>,
    /// Object constraints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<ObjectC>,
    /// `allOf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<SchemaId>,
    /// `anyOf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<SchemaId>,
    /// `oneOf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<SchemaId>,
    /// `not`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<SchemaId>,
    /// `readOnly`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// `writeOnly`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub write_only: bool,
    /// Derived free-text flag (§4.5): string values here are signature-scanned.
    #[serde(default, skip_serializing_if = "is_false")]
    pub free_text: bool,
    /// `x-fastwaf-sensitive` (used by data-loss prevention).
    #[serde(default, skip_serializing_if = "is_false")]
    pub sensitive: bool,
    /// `x-fastwaf-skip-signatures` on this schema (a property or parameter): no signature
    /// scanning of this value and everything below it (§4.5).
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_signatures: bool,
    /// `discriminator.propertyName`, recorded only; validation uses `oneOf`/`anyOf` as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<String>,
}

impl Schema {
    /// Every schema id this schema references directly, in field order.
    pub fn children(&self) -> Vec<SchemaId> {
        let mut out = Vec::new();
        if let Some(a) = &self.array {
            out.extend(a.items);
            out.extend(a.prefix_items.iter().copied());
        }
        if let Some(o) = &self.object {
            out.extend(o.properties.values().copied());
            if let Additional::Schema(id) = o.additional {
                out.push(id);
            }
            out.extend(o.pattern_properties.iter().map(|(_, s)| *s));
            out.extend(o.property_names);
        }
        out.extend(self.all_of.iter().copied());
        out.extend(self.any_of.iter().copied());
        out.extend(self.one_of.iter().copied());
        out.extend(self.not);
        out
    }
}

/// JSON type bitset: null|boolean|integer|number|string|array|object; empty = any.
/// Serialized as the list of type names in that order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TypeSet(u8);

const TYPE_NAMES: [&str; 7] = [
    "null", "boolean", "integer", "number", "string", "array", "object",
];

impl TypeSet {
    /// `null`.
    pub const NULL: TypeSet = TypeSet(1);
    /// `boolean`.
    pub const BOOLEAN: TypeSet = TypeSet(1 << 1);
    /// `integer`.
    pub const INTEGER: TypeSet = TypeSet(1 << 2);
    /// `number`.
    pub const NUMBER: TypeSet = TypeSet(1 << 3);
    /// `string`.
    pub const STRING: TypeSet = TypeSet(1 << 4);
    /// `array`.
    pub const ARRAY: TypeSet = TypeSet(1 << 5);
    /// `object`.
    pub const OBJECT: TypeSet = TypeSet(1 << 6);

    /// The empty set (any type).
    pub const fn any() -> Self {
        TypeSet(0)
    }

    /// True when no type is set (any type allowed).
    pub fn is_any(&self) -> bool {
        self.0 == 0
    }

    /// True when every type in `other` is in `self`.
    pub fn contains(self, other: TypeSet) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union.
    pub fn union(self, other: TypeSet) -> Self {
        TypeSet(self.0 | other.0)
    }

    /// Adds types.
    pub fn insert(&mut self, other: TypeSet) {
        self.0 |= other.0;
    }

    /// Raw bits (bit 0 = null … bit 6 = object).
    pub fn bits(self) -> u8 {
        self.0
    }

    /// From raw bits; `None` if bit 7 is set.
    pub fn from_bits(bits: u8) -> Option<Self> {
        (bits & 0x80 == 0).then_some(TypeSet(bits))
    }

    /// The type with this JSON Schema name.
    pub fn from_name(name: &str) -> Option<Self> {
        TYPE_NAMES
            .iter()
            .position(|n| *n == name)
            .map(|i| TypeSet(1 << i))
    }

    /// Names of the contained types, in bit order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        TYPE_NAMES
            .iter()
            .enumerate()
            .filter(move |(i, _)| self.0 & (1 << i) != 0)
            .map(|(_, n)| *n)
    }
}

impl fmt::Debug for TypeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

impl Serialize for TypeSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.names())
    }
}

impl<'de> Deserialize<'de> for TypeSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = TypeSet;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of JSON type names")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TypeSet, A::Error> {
                let mut set = TypeSet::any();
                while let Some(name) = seq.next_element::<String>()? {
                    let t = TypeSet::from_name(&name)
                        .ok_or_else(|| serde::de::Error::custom("unknown JSON type"))?;
                    set.insert(t);
                }
                Ok(set)
            }
        }
        deserializer.deserialize_seq(V)
    }
}

/// A JSON value from `enum` / `const`, with numbers kept lexically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JsonLiteral {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A number in JSON number syntax, as written in the spec.
    Number(String),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<JsonLiteral>),
    /// An object (keys sorted).
    Object(BTreeMap<String, JsonLiteral>),
}

impl JsonLiteral {
    /// Converts a parsed JSON value. Numbers keep `serde_json`'s textual form.
    pub fn from_value(value: &serde_json::Value) -> Self {
        use serde_json::Value;
        match value {
            Value::Null => JsonLiteral::Null,
            Value::Bool(b) => JsonLiteral::Bool(*b),
            Value::Number(n) => JsonLiteral::Number(n.to_string()),
            Value::String(s) => JsonLiteral::String(s.clone()),
            Value::Array(a) => JsonLiteral::Array(a.iter().map(Self::from_value).collect()),
            Value::Object(o) => JsonLiteral::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), Self::from_value(v)))
                    .collect(),
            ),
        }
    }

    /// Nesting depth (a scalar is 1).
    pub fn depth(&self) -> usize {
        let mut max = 0;
        let mut stack = vec![(self, 1_usize)];
        while let Some((lit, d)) = stack.pop() {
            max = max.max(d);
            match lit {
                JsonLiteral::Array(items) => stack.extend(items.iter().map(|i| (i, d + 1))),
                JsonLiteral::Object(map) => stack.extend(map.values().map(|i| (i, d + 1))),
                _ => {}
            }
        }
        max
    }
}

/// True when `s` is a JSON number (`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`).
pub fn is_lexical_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == b.len()
}

/// String constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StringC {
    /// `minLength` (code points).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_len: Option<u64>,
    /// `maxLength` (code points).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u64>,
    /// `pattern`, translated to linear regex syntax.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<PatternId>,
    /// `format`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
}

/// Known `format` values (OpenAPI and JSON Schema 2020-12). Unknown formats are dropped by the
/// importer with `spec.unknownFormat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Format {
    /// `int32`.
    #[serde(rename = "int32")]
    Int32,
    /// `int64`.
    #[serde(rename = "int64")]
    Int64,
    /// `float`.
    #[serde(rename = "float")]
    Float,
    /// `double`.
    #[serde(rename = "double")]
    Double,
    /// `byte`.
    #[serde(rename = "byte")]
    Byte,
    /// `binary`.
    #[serde(rename = "binary")]
    Binary,
    /// `password`.
    #[serde(rename = "password")]
    Password,
    /// `date`.
    #[serde(rename = "date")]
    Date,
    /// `date-time`.
    #[serde(rename = "date-time")]
    DateTime,
    /// `time`.
    #[serde(rename = "time")]
    Time,
    /// `duration`.
    #[serde(rename = "duration")]
    Duration,
    /// `email`.
    #[serde(rename = "email")]
    Email,
    /// `idn-email`.
    #[serde(rename = "idn-email")]
    IdnEmail,
    /// `hostname`.
    #[serde(rename = "hostname")]
    Hostname,
    /// `idn-hostname`.
    #[serde(rename = "idn-hostname")]
    IdnHostname,
    /// `ipv4`.
    #[serde(rename = "ipv4")]
    Ipv4,
    /// `ipv6`.
    #[serde(rename = "ipv6")]
    Ipv6,
    /// `uri`.
    #[serde(rename = "uri")]
    Uri,
    /// `uri-reference`.
    #[serde(rename = "uri-reference")]
    UriReference,
    /// `iri`.
    #[serde(rename = "iri")]
    Iri,
    /// `iri-reference`.
    #[serde(rename = "iri-reference")]
    IriReference,
    /// `uri-template`.
    #[serde(rename = "uri-template")]
    UriTemplate,
    /// `uuid`.
    #[serde(rename = "uuid")]
    Uuid,
    /// `json-pointer`.
    #[serde(rename = "json-pointer")]
    JsonPointer,
    /// `relative-json-pointer`.
    #[serde(rename = "relative-json-pointer")]
    RelativeJsonPointer,
    /// `regex`.
    #[serde(rename = "regex")]
    Regex,
}

impl Format {
    /// Every known format.
    pub const ALL: [Format; 26] = [
        Format::Int32,
        Format::Int64,
        Format::Float,
        Format::Double,
        Format::Byte,
        Format::Binary,
        Format::Password,
        Format::Date,
        Format::DateTime,
        Format::Time,
        Format::Duration,
        Format::Email,
        Format::IdnEmail,
        Format::Hostname,
        Format::IdnHostname,
        Format::Ipv4,
        Format::Ipv6,
        Format::Uri,
        Format::UriReference,
        Format::Iri,
        Format::IriReference,
        Format::UriTemplate,
        Format::Uuid,
        Format::JsonPointer,
        Format::RelativeJsonPointer,
        Format::Regex,
    ];

    /// The spec spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Int32 => "int32",
            Format::Int64 => "int64",
            Format::Float => "float",
            Format::Double => "double",
            Format::Byte => "byte",
            Format::Binary => "binary",
            Format::Password => "password",
            Format::Date => "date",
            Format::DateTime => "date-time",
            Format::Time => "time",
            Format::Duration => "duration",
            Format::Email => "email",
            Format::IdnEmail => "idn-email",
            Format::Hostname => "hostname",
            Format::IdnHostname => "idn-hostname",
            Format::Ipv4 => "ipv4",
            Format::Ipv6 => "ipv6",
            Format::Uri => "uri",
            Format::UriReference => "uri-reference",
            Format::Iri => "iri",
            Format::IriReference => "iri-reference",
            Format::UriTemplate => "uri-template",
            Format::Uuid => "uuid",
            Format::JsonPointer => "json-pointer",
            Format::RelativeJsonPointer => "relative-json-pointer",
            Format::Regex => "regex",
        }
    }

    /// The format with this spec spelling.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == name)
    }

    /// Formats whose strings are never signature-scanned (FW-R43, §4.5).
    pub fn is_constrained(self) -> bool {
        matches!(
            self,
            Format::Uuid
                | Format::Date
                | Format::DateTime
                | Format::Time
                | Format::Duration
                | Format::Int32
                | Format::Int64
                | Format::Ipv4
                | Format::Ipv6
                | Format::Byte
        )
    }
}

/// A numeric bound; `value` is a lexical JSON number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NumericBound {
    /// Bound value, JSON number syntax.
    pub value: String,
    /// Exclusive bound.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exclusive: bool,
}

/// Number constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NumberC {
    /// `minimum` / `exclusiveMinimum`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<NumericBound>,
    /// `maximum` / `exclusiveMaximum`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<NumericBound>,
    /// `multipleOf`, JSON number syntax.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiple_of: Option<String>,
}

/// Array constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArrayC {
    /// `items` (after `prefixItems`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<SchemaId>,
    /// `prefixItems`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_items: Vec<SchemaId>,
    /// `minItems`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<u64>,
    /// `maxItems`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
    /// `uniqueItems`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unique_items: bool,
}

/// `additionalProperties`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Additional {
    /// Any additional property (absent or `true`).
    #[default]
    Allow,
    /// No additional properties (`false`).
    Deny,
    /// Additional properties must match the schema.
    Schema(SchemaId),
}

/// Object constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectC {
    /// `properties`, sorted by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, SchemaId>,
    /// `required`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required: BTreeSet<String>,
    /// `additionalProperties`.
    #[serde(default)]
    pub additional: Additional,
    /// `patternProperties`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pattern_properties: Vec<(PatternId, SchemaId)>,
    /// `propertyNames`: a schema every member name must satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property_names: Option<SchemaId>,
    /// `minProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_properties: Option<u64>,
    /// `maxProperties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_properties: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_set_serde() {
        let t = TypeSet::STRING.union(TypeSet::NULL);
        assert_eq!(serde_json::to_string(&t).unwrap(), r#"["null","string"]"#);
        let back: TypeSet = serde_json::from_str(r#"["string","null"]"#).unwrap();
        assert_eq!(back, t);
        assert!(serde_json::from_str::<TypeSet>(r#"["date"]"#).is_err());
        assert!(t.contains(TypeSet::NULL));
        assert!(!t.contains(TypeSet::OBJECT));
    }

    #[test]
    fn lexical_numbers() {
        for ok in ["0", "-0", "12", "1.5", "-3.25e10", "1E+2", "0.0001"] {
            assert!(is_lexical_number(ok), "{ok}");
        }
        for bad in [
            "", "-", "01", "1.", ".5", "1e", "1e+", "NaN", "1_000", " 1", "0x10",
        ] {
            assert!(!is_lexical_number(bad), "{bad}");
        }
    }

    #[test]
    fn node_shapes() {
        let s = SchemaNode::Schema(Box::new(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [("b".to_owned(), SchemaId(2)), ("a".to_owned(), SchemaId(1))].into(),
                additional: Additional::Schema(SchemaId(3)),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }));
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"schema":{"types":["object"],"object":{"properties":{"a":1,"b":2},"additional":{"schema":3}}}}"#
        );
        assert_eq!(
            serde_json::to_string(&SchemaNode::True).unwrap(),
            r#""true""#
        );
        let lit = JsonLiteral::from_value(&serde_json::json!({"a": [1, 2.5, null]}));
        assert_eq!(lit.depth(), 3);
    }
}
