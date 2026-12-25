//! A JSON value that keeps repeated keys, with a limit on its size in memory. Its depth is
//! limited by `serde_json` (128).

use std::cell::Cell;
use std::fmt;

use fastwaf_core::Decoded;
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// Values in one document.
const MAX_NODES: u32 = 200_000;
/// Longest field path in a finding.
const MAX_PATH: usize = 512;

#[derive(Debug, PartialEq)]
pub(super) enum Json {
    /// `null`, `true`, `false`.
    Other,
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// Why a document was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unreadable {
    Syntax,
    TooMany,
}

/// A key that occurs more than once, in any case: parsers differ in which one they take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ambiguous;

pub(super) fn parse(data: &[u8]) -> Result<Json, Unreadable> {
    let left = Cell::new(MAX_NODES);
    let mut d = serde_json::Deserializer::from_slice(data);
    let r = Seed(&left).deserialize(&mut d).and_then(|v| {
        d.end()?;
        Ok(v)
    });
    r.map_err(|_| {
        if left.get() == 0 {
            Unreadable::TooMany
        } else {
            Unreadable::Syntax
        }
    })
}

#[derive(Clone, Copy)]
struct Seed<'a>(&'a Cell<u32>);

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Json;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Json, D::Error> {
        let left = self.0.get();
        if left == 0 {
            return Err(D::Error::custom("too many values"));
        }
        self.0.set(left - 1);
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Other)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Json, E> {
        Ok(Json::Other)
    }

    #[allow(clippy::cast_precision_loss)]
    fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
        Ok(Json::Number(v as f64))
    }

    #[allow(clippy::cast_precision_loss)]
    fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
        Ok(Json::Number(v as f64))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Json, E> {
        Ok(Json::Number(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Text(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Json, E> {
        Ok(Json::Text(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Json, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = s.next_element_seed(self)? {
            out.push(v);
        }
        Ok(Json::List(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Json, A::Error> {
        let mut out = Vec::new();
        while let Some(k) = m.next_key::<String>()? {
            out.push((k, m.next_value_seed(self)?));
        }
        Ok(Json::Object(out))
    }
}

impl Json {
    /// The member `name` of an object.
    pub(super) fn get(&self, name: &str) -> Result<Option<&Json>, Ambiguous> {
        let Json::Object(all) = self else {
            return Ok(None);
        };
        let mut found = all.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
        let first = found.next();
        if found.next().is_some() {
            return Err(Ambiguous);
        }
        Ok(first.map(|(_, v)| v))
    }

    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Json::Text(s) => Some(s),
            _ => None,
        }
    }

    /// Calls `f` with every string, object keys excluded.
    pub(super) fn each_text<'a>(&'a self, f: &mut dyn FnMut(&'a str)) {
        match self {
            Json::Text(s) => f(s),
            Json::List(all) => all.iter().for_each(|v| v.each_text(f)),
            Json::Object(all) => all.iter().for_each(|(_, v)| v.each_text(f)),
            _ => {}
        }
    }

    /// About the length of the value as compact JSON.
    pub(super) fn size(&self) -> usize {
        match self {
            Json::Other | Json::Number(_) => 4,
            Json::Text(s) => s.len() + 2,
            Json::List(all) => 2 + all.iter().map(|v| v.size() + 1).sum::<usize>(),
            Json::Object(all) => {
                2 + all
                    .iter()
                    .map(|(k, v)| k.len() + 4 + v.size())
                    .sum::<usize>()
            }
        }
    }

    /// Adds strings and keys as fields for the signature scan.
    pub(super) fn fields(&self, at: &mut String, out: &mut Decoded) {
        let len = at.len();
        match self {
            Json::Text(s) if !s.is_empty() => out.field(at.clone(), s.clone().into_bytes()),
            Json::List(all) => {
                at.push_str("/*");
                all.iter().for_each(|v| v.fields(at, out));
            }
            Json::Object(all) => {
                for (k, v) in all {
                    if !k.is_empty() {
                        out.field(at.clone(), k.clone().into_bytes());
                    }
                    if len < MAX_PATH {
                        at.push('/');
                        at.extend(k.chars().take(64));
                    }
                    v.fields(at, out);
                    at.truncate(len);
                }
            }
            _ => {}
        }
        at.truncate(len);
    }
}
