//! The shape of values seen in traffic: types, formats and member names, never a value.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Member names of one object that are told apart. An object with more is a map: its members
/// count together ([`Shape::other`]).
const MAX_MEMBERS: usize = 64;
/// Longest member name that is kept.
const MAX_NAME: usize = 64;
/// Depth that is looked at.
const MAX_DEPTH: usize = 8;
/// Members and elements of one document that are looked at.
const MAX_NODES: usize = 512;

fn zero(n: &u64) -> bool {
    *n == 0
}

/// A format all strings of a value had.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextFormat {
    /// RFC 4122.
    Uuid,
    /// An e-mail address.
    Email,
    /// RFC 3339 date.
    Date,
    /// RFC 3339 date and time.
    DateTime,
    /// No common format.
    Plain,
}

/// What was seen of one value. The counts say how often.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Shape {
    /// `null`.
    #[serde(skip_serializing_if = "zero")]
    pub nulls: u64,
    /// Booleans.
    #[serde(skip_serializing_if = "zero")]
    pub booleans: u64,
    /// Integers.
    #[serde(skip_serializing_if = "zero")]
    pub integers: u64,
    /// Other numbers.
    #[serde(skip_serializing_if = "zero")]
    pub numbers: u64,
    /// Strings.
    #[serde(skip_serializing_if = "zero")]
    pub strings: u64,
    /// The format of the strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<TextFormat>,
    /// Arrays.
    #[serde(skip_serializing_if = "zero")]
    pub arrays: u64,
    /// All elements together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<Shape>>,
    /// Objects.
    #[serde(skip_serializing_if = "zero")]
    pub objects: u64,
    /// Members by name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub members: BTreeMap<String, Shape>,
    /// Members of an object whose names are data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other: Option<Box<Shape>>,
}

fn all(s: &str, test: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(test)
}

/// `pattern` with `0` for a digit and anything else for itself.
fn like(s: &str, pattern: &str) -> bool {
    s.len() == pattern.len()
        && s.bytes().zip(pattern.bytes()).all(|(c, p)| match p {
            b'0' => c.is_ascii_digit(),
            p => c.eq_ignore_ascii_case(&p),
        })
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Places of IP addresses in text.
pub fn addresses(s: &str) -> Vec<std::ops::Range<usize>> {
    let mut out: Vec<std::ops::Range<usize>> = Vec::new();
    let mut runs = |chars: fn(u8) -> bool, is: fn(&str) -> bool| {
        let mut at = 0;
        for run in s.split(|c: char| !(c.is_ascii() && chars(c as u8))) {
            let start = at + (run.len() - run.trim_start_matches('.').len());
            let text = run.trim_matches('.');
            at += run.len();
            at += s[at..].chars().next().map_or(0, char::len_utf8);
            let range = start..start + text.len();
            if is(text)
                && !out
                    .iter()
                    .any(|r| r.start < range.end && range.start < r.end)
            {
                out.push(range);
            }
        }
    };
    runs(
        |c| c.is_ascii_hexdigit() || c == b':' || c == b'.',
        |t| {
            t.bytes().filter(|c| *c == b':').count() > 1
                && t.bytes().any(|c| c.is_ascii_digit())
                && t.parse::<std::net::Ipv6Addr>().is_ok()
        },
    );
    runs(
        |c| c.is_ascii_digit() || c == b'.',
        |t| {
            let parts: Vec<&str> = t.split('.').collect();
            parts
                .windows(4)
                .any(|w| w.iter().all(|p| p.len() < 4 && p.parse::<u8>().is_ok()))
        },
    );
    out.sort_by_key(|r| r.start);
    out
}

/// True for text that names one thing rather than a kind of things: numbers, dates, UUIDs,
/// hashes, tokens and addresses.
pub fn is_identifier(s: &str) -> bool {
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    s.len() > MAX_NAME
        || s.contains(['@', '%', '{', '}'])
        || s.bytes().any(|b| b.is_ascii_control())
        || digits > 0 && all(s, |c| c.is_ascii_digit() || b"-_.:,+".contains(&c))
        || digits > 0 && s.len() >= 8 && all(s, |c| c.is_ascii_hexdigit())
        || digits > 1 && s.len() >= 16 && all(s, |c| c.is_ascii_alphanumeric())
        || digits > 3 && s.len() >= 32
        || uuid(s)
        || digits > 0 && !addresses(s).is_empty()
}

fn format_of(s: &str) -> TextFormat {
    if uuid(s) {
        TextFormat::Uuid
    } else if like(s, "0000-00-00") {
        TextFormat::Date
    } else if s.len() >= 20
        && s.is_char_boundary(19)
        && like(&s[..19], "0000-00-00T00:00:00")
        && (s.ends_with(['Z', 'z']) || s[19..].contains(['+', '-']))
    {
        TextFormat::DateTime
    } else if s.split_once('@').is_some_and(|(a, b)| {
        all(a, |c| c.is_ascii_alphanumeric() || b"._%+-".contains(&c))
            && b.contains('.')
            && all(b, |c| c.is_ascii_alphanumeric() || b".-".contains(&c))
    }) {
        TextFormat::Email
    } else {
        TextFormat::Plain
    }
}

/// Takes one from the room for new nodes.
fn take(room: &mut usize) -> bool {
    let ok = *room > 0;
    *room = room.saturating_sub(1);
    ok
}

impl Shape {
    /// The shape of a string.
    pub fn string(s: &str) -> Self {
        Shape {
            strings: 1,
            format: Some(format_of(s)),
            ..Shape::default()
        }
    }

    /// The shape of a number as written.
    pub fn number(s: &str) -> Self {
        let whole = all(s.strip_prefix('-').unwrap_or(s), |c| c.is_ascii_digit());
        Shape {
            integers: u64::from(whole),
            numbers: u64::from(!whole),
            ..Shape::default()
        }
    }

    /// The shape of a text that stands for a value, as in a query.
    pub fn text(s: &str) -> Self {
        let number = s.strip_prefix('-').unwrap_or(s);
        // A leading zero is part of a code, not of a number.
        let plain = number == "0" || !number.starts_with('0') || number.starts_with("0.");
        match s {
            "true" | "false" => Shape {
                booleans: 1,
                ..Shape::default()
            },
            _ if plain
                && number.len() <= 18
                && number.starts_with(|c: char| c.is_ascii_digit())
                && number.ends_with(|c: char| c.is_ascii_digit())
                && number.bytes().filter(|b| *b == b'.').count() <= 1
                && all(number, |c| c.is_ascii_digit() || c == b'.') =>
            {
                Shape::number(s)
            }
            _ => Shape::string(s),
        }
    }

    /// How many values were seen.
    pub fn seen(&self) -> u64 {
        [
            self.nulls,
            self.booleans,
            self.integers,
            self.numbers,
            self.strings,
            self.arrays,
            self.objects,
        ]
        .iter()
        .fold(0, |a, b| a.saturating_add(*b))
    }

    /// Adds what `o` saw. New members and elements take from `room`; without room they are
    /// left out.
    pub fn merge(&mut self, o: Shape, room: &mut usize) {
        for (a, b) in [
            (&mut self.nulls, o.nulls),
            (&mut self.booleans, o.booleans),
            (&mut self.integers, o.integers),
            (&mut self.numbers, o.numbers),
            (&mut self.strings, o.strings),
            (&mut self.arrays, o.arrays),
            (&mut self.objects, o.objects),
        ] {
            *a = a.saturating_add(b);
        }
        self.format = match (self.format, o.format) {
            (a, None) => a,
            (None, b) => b,
            (a, b) if a == b => a,
            _ => Some(TextFormat::Plain),
        };
        merge_box(&mut self.items, o.items, room);
        merge_box(&mut self.other, o.other, room);
        for (name, shape) in o.members {
            self.member(name, shape, room);
        }
    }

    /// Adds a member of an object.
    fn member(&mut self, name: String, shape: Shape, room: &mut usize) {
        if let Some(m) = self.members.get_mut(&name) {
            return m.merge(shape, room);
        }
        if self.other.is_some() || is_identifier(&name) || self.members.len() == MAX_MEMBERS {
            // Names that are data say nothing about the API and may be personal.
            for (_, m) in std::mem::take(&mut self.members) {
                merge_box(&mut self.other, Some(Box::new(m)), room);
            }
            return merge_box(&mut self.other, Some(Box::new(shape)), room);
        }
        if take(room) {
            let mut new = Shape::default();
            new.merge(shape, room);
            self.members.insert(name, new);
        }
    }
}

fn merge_box(to: &mut Option<Box<Shape>>, from: Option<Box<Shape>>, room: &mut usize) {
    let Some(from) = from else { return };
    if to.is_some() || take(room) {
        to.get_or_insert_default().merge(*from, room);
    }
}

struct Frame {
    shape: Shape,
    /// Name of the member that comes next; `None` in an array.
    key: Option<String>,
}

/// Builds the shape of one JSON document from its tokens.
#[derive(Default)]
pub struct ShapeBuilder {
    root: Option<Shape>,
    open: Vec<Frame>,
    /// Containers inside the deepest one that is looked at.
    below: usize,
    nodes: usize,
}

impl ShapeBuilder {
    /// A key of the open object.
    pub fn key(&mut self, name: &str) {
        if self.below == 0
            && let Some(f) = self.open.last_mut()
        {
            f.key = Some(name.to_owned());
        }
    }

    /// A value that is no container.
    pub fn value(&mut self, shape: Shape) {
        if self.below > 0 {
            return;
        }
        let Some(f) = self.open.last_mut() else {
            self.root.get_or_insert(shape);
            return;
        };
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return;
        }
        let mut room = MAX_NODES;
        match f.key.take() {
            Some(k) => f.shape.member(k, shape, &mut room),
            None => merge_box(&mut f.shape.items, Some(Box::new(shape)), &mut room),
        }
    }

    /// The start of an object or an array.
    pub fn start(&mut self, object: bool) {
        if self.below > 0 || self.open.len() == MAX_DEPTH {
            self.below += 1;
            return;
        }
        self.open.push(Frame {
            shape: Shape {
                objects: u64::from(object),
                arrays: u64::from(!object),
                ..Shape::default()
            },
            key: None,
        });
    }

    /// The end of an object or an array.
    pub fn end(&mut self) {
        if self.below > 0 {
            self.below -= 1;
        } else if let Some(f) = self.open.pop() {
            self.value(f.shape);
        }
    }

    /// The shape, once the document is complete.
    pub fn finish(self) -> Option<Shape> {
        self.root.filter(|_| self.open.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(v: &serde_json::Value, b: &mut ShapeBuilder) {
        use serde_json::Value as V;
        match v {
            V::Object(m) => {
                b.start(true);
                for (k, v) in m {
                    b.key(k);
                    build(v, b);
                }
                b.end();
            }
            V::Array(a) => {
                b.start(false);
                a.iter().for_each(|v| build(v, b));
                b.end();
            }
            V::String(s) => b.value(Shape::string(s)),
            V::Number(n) => b.value(Shape::number(&n.to_string())),
            V::Bool(_) => b.value(Shape {
                booleans: 1,
                ..Shape::default()
            }),
            V::Null => b.value(Shape {
                nulls: 1,
                ..Shape::default()
            }),
        }
    }

    fn shape(v: serde_json::Value) -> Shape {
        let mut b = ShapeBuilder::default();
        build(&v, &mut b);
        b.finish().unwrap()
    }

    #[test]
    fn documents_add_up_without_their_values() {
        let mut s = shape(serde_json::json!(
            {"id": 7, "mail": "ann@example.com", "tags": ["secret", 1.5], "at": "2026-12-27T10:00:00Z"}));
        s.merge(
            shape(serde_json::json!({"id": 8, "mail": "none", "extra": {"deep": null}})),
            &mut 100,
        );
        assert_eq!((s.objects, s.members["id"].integers), (2, 2));
        assert_eq!(s.members["mail"].format, Some(TextFormat::Plain));
        assert_eq!(s.members["at"].format, Some(TextFormat::DateTime));
        assert_eq!((s.members["at"].seen(), s.members["extra"].objects), (1, 1));
        let items = s.members["tags"].items.as_ref().unwrap();
        assert_eq!((items.strings, items.numbers), (1, 1));
        let text = serde_json::to_string(&s).unwrap();
        for v in ["ann", "secret", "none", "2026", "1.5"] {
            assert!(!text.contains(v), "{v}: {text}");
        }
        assert_eq!(serde_json::from_str::<Shape>(&text).unwrap(), s);
    }

    #[test]
    fn names_that_are_data_are_not_kept_and_the_size_is_bounded() {
        let s = shape(serde_json::json!({"ann@example.com": 1, "bob": 2}));
        assert!(s.members.is_empty());
        assert_eq!(s.other.unwrap().integers, 2);
        let many: serde_json::Map<_, _> = (0..65)
            .map(|i| (format!("k{}", "x".repeat(i)), 1.into()))
            .collect();
        let s = shape(many.into());
        assert!(s.members.is_empty());
        assert_eq!(s.other.unwrap().integers, 65);
        let mut deep = serde_json::json!(1);
        for _ in 0..30 {
            deep = serde_json::json!({ "a": deep });
        }
        let mut s = &shape(deep);
        let mut depth = 1;
        while let Some(next) = s.members.get("a") {
            (s, depth) = (next, depth + 1);
        }
        assert_eq!(depth, MAX_DEPTH);
        let mut to = Shape::default();
        let mut room = 1;
        to.merge(shape(serde_json::json!({"a": 1, "b": 1})), &mut room);
        assert_eq!((to.members.len(), room), (1, 0));
        let mut b = ShapeBuilder::default();
        b.start(true);
        assert!(b.finish().is_none(), "cut off");
    }

    #[test]
    fn identifiers_and_query_values_are_recognized() {
        for id in [
            "7",
            "2026-12-27",
            "deadbeef1",
            "0b5a9f2e-6c1d-4e0f-9f0a-1b2c3d4e5f60",
            "01JFZK3V9Q8R7T6Y5X4W3V2U1T",
            "a@example.com",
            "%D0%B0",
            "203.0.113.77.json",
            "host-203.0.113.77",
            "2001:db8:12::7",
        ] {
            assert!(is_identifier(id), "{id}");
        }
        for word in [
            "users",
            "v1",
            "me",
            "my-product-2026",
            "oauth2",
            "decade",
            "index.html",
        ] {
            assert!(!is_identifier(word), "{word}");
        }
        let text = "/v1/203.0.113.77.js/é/[2001:db8::7]/1.2.3/a::b";
        let found: Vec<&str> = addresses(text).into_iter().map(|r| &text[r]).collect();
        assert_eq!(found, ["203.0.113.77", "2001:db8::7"]);
        assert_eq!(Shape::text("12").integers, 1);
        assert_eq!(Shape::text("-1.5").numbers, 1);
        assert_eq!(Shape::text("true").booleans, 1);
        for s in ["007", "", "1.2.3", "-", "1."] {
            assert_eq!(Shape::text(s).strings, 1, "{s}");
        }
    }
}
