//! One named field of a body, found the way a lenient backend could find it: whatever the media
//! type says, in any letter case, and every time it occurs.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use fastwaf_core::FieldValues;

use crate::normalize::parse_args;

/// The spellings of a field given as a JSON pointer or a form name.
pub(crate) struct Names {
    pointer: Vec<String>,
    forms: [String; 3],
}

/// Pairs of a form that are looked at; the limits of the policy apply before.
const MAX_PAIRS: u32 = 100_000;

impl Names {
    pub(crate) fn new(field: &str) -> Self {
        let bare = field.strip_prefix('/').unwrap_or(field);
        let pointer: Vec<String> = bare
            .split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        let mut nested = pointer[0].clone();
        for s in &pointer[1..] {
            nested.push('[');
            nested.push_str(s);
            nested.push(']');
        }
        Names {
            forms: [pointer.join("/"), pointer.join("."), nested],
            pointer,
        }
    }

    /// Whether `name` is the field in a form or a query.
    pub(crate) fn has(&self, name: &[u8]) -> bool {
        self.forms
            .iter()
            .any(|f| f.as_bytes().eq_ignore_ascii_case(name))
    }

    /// Adds the values in `raw`, read as JSON documents and as a form, since the backend may take
    /// it for either; false when it is neither.
    pub(crate) fn values(&self, raw: &[u8], out: &mut Values) -> bool {
        let text = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
        let json = matches!(text.trim_ascii_start().first(), Some(b'{' | b'['))
            && self.documents(text, out);
        let mut found = false;
        for a in parse_args(raw, MAX_PAIRS).unwrap_or_default() {
            if self.has(&a.name) {
                found = true;
                out.add(&String::from_utf8_lossy(&a.value));
            }
        }
        json || found && maybe_form(raw) || is_form(raw) && raw.contains(&b'=')
    }

    /// Adds the values in one JSON document or several; false when one cannot be read.
    fn documents(&self, text: &[u8], out: &mut Values) -> bool {
        let mut de = serde_json::Deserializer::from_slice(text);
        loop {
            let seek = Seek {
                path: &self.pointer,
                out: &mut *out,
            };
            if seek.deserialize(&mut de).is_err() {
                return false;
            }
            if de.end().is_ok() {
                return true;
            }
        }
    }
}

/// Distinct values of a field.
#[derive(Default)]
pub(crate) struct Values {
    pub(crate) all: Vec<String>,
    /// There were more, or one that is no text, number or boolean.
    pub(crate) more: bool,
}

impl Values {
    pub(crate) fn add(&mut self, v: &str) {
        if self.all.iter().any(|x| x == v) {
            return;
        }
        if self.all.len() >= FieldValues::MAX {
            self.more = true;
        } else {
            self.all.push(v.to_owned());
        }
    }
}

/// Whether `raw` can be an URL-encoded form: only characters of a URL and complete escapes.
pub(crate) fn is_form(raw: &[u8]) -> bool {
    let escapes = raw
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'%')
        .all(|(i, _)| {
            raw.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
        });
    escapes
        && raw
            .trim_ascii_end()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?[]%".contains(b))
}

/// Whether `raw` can be a form of a client that escapes less than it should.
fn maybe_form(raw: &[u8]) -> bool {
    let odd = |b: &u8| *b < b' ' || br#""<>{}\"#.contains(b);
    !raw.trim_ascii_end().iter().any(odd)
}

/// Collects the scalars at `path`; a list stands for each of its items.
struct Seek<'a> {
    path: &'a [String],
    out: &'a mut Values,
}

impl Seek<'_> {
    fn found(self, v: impl ToString) {
        if self.path.is_empty() {
            self.out.add(&v.to_string());
        }
    }
}

impl<'de> DeserializeSeed<'de> for Seek<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seek<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, v: bool) -> Result<(), E> {
        self.found(v);
        Ok(())
    }

    fn visit_i64<E>(self, v: i64) -> Result<(), E> {
        self.found(v);
        Ok(())
    }

    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        self.found(v);
        Ok(())
    }

    fn visit_f64<E>(self, v: f64) -> Result<(), E> {
        self.found(v);
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.found(v);
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Seek { path, out } = self;
        while seq
            .next_element_seed(Seek {
                path,
                out: &mut *out,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Seek { path, out } = self;
        out.more |= path.is_empty();
        while let Some(key) = map.next_key::<String>()? {
            match path.split_first() {
                Some((first, rest)) if first.eq_ignore_ascii_case(&key) => {
                    map.next_value_seed(Seek {
                        path: rest,
                        out: &mut *out,
                    })?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_is_found_however_it_is_sent() {
        let n = Names::new("/user/email");
        let get = |n: &Names, raw: &[u8]| {
            let mut v = Values::default();
            let read = n.values(raw, &mut v);
            (v.all.join("|"), read)
        };
        let is = |v: &str, read| (v.to_owned(), read);
        assert_eq!(
            get(
                &n,
                br#"{"user": {"email": " A "}, "User": {"EMAIL": ["a", "b", 7]}, "email": "x"}"#
            ),
            is(" A |a|b|7", true)
        );
        assert_eq!(get(&n, b"user%5Bemail%5D=a&user/email=b"), is("a|b", true));
        assert_eq!(get(&n, br#"{"user": 1}"#), is("", true));
        assert_eq!(
            get(&n, br#"{"user": {"email": "a"}, "p": "x=y", "\ud800": 1}"#),
            is("a", false)
        );
        for (body, want) in [
            (r#"{"user":{"email":"a"},"p":"&user[email]=b&"}"#, "a|b"),
            (r#"{"user":{"email":"a"},"p":"&user.email=b&"}"#, "a|b"),
            (r#"{"user":{"email":"a"}}&user[email]=b"#, "a|b"),
            (
                "{\"user\":{\"email\":\"a\"}}\n{\"user\":{\"email\":\"b\"}}",
                "a|b",
            ),
        ] {
            assert_eq!(get(&n, body.as_bytes()).0, want, "{body}");
        }
        assert_eq!(
            get(
                &n,
                br#"{"\ud800":1,"user":{"email":"b"},"y":"&user/email=a&"}"#
            ),
            is("a", false)
        );
        assert_eq!(
            get(&n, "user.email=a&n=\u{430} b".as_bytes()),
            is("a", true)
        );
        let mut v = Values::default();
        n.values(br#"{"user":{"email":{"$ne":"x"}}}"#, &mut v);
        assert!(v.more);
        assert_eq!(get(&n, b"{broken"), is("", false));
        assert_eq!(get(&n, b"\0\x01=\x02"), is("", false));
        let n = Names::new("/id");
        assert_eq!(
            get(&n, br#"{"id": 380501234567}"#),
            is("380501234567", true)
        );
        assert_eq!(
            get(&n, br#"{"id": 380501234567.0}"#),
            is("380501234567", true)
        );
        let many: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
        let many = format!("[{}]", many.join(","));
        let (v, _) = get(&n, format!("{{\"id\": {many}}}").as_bytes());
        assert_eq!(v.split('|').count(), FieldValues::MAX);
    }

    #[test]
    fn only_a_form_is_a_form() {
        for ok in ["a=1&b=%D0%B0+x", "token=a.b-c_~&x[]=1\r\n", ""] {
            assert!(is_form(ok.as_bytes()), "{ok}");
        }
        for no in ["<?php x();?>", "a=%zz", "a=%4", "a b", "\u{430}=1", "a\nb"] {
            assert!(!is_form(no.as_bytes()), "{no}");
        }
    }
}
