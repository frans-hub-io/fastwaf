//! Writes small address databases in the MMDB format.

use std::collections::BTreeMap;
use std::net::IpAddr;

/// A value of a record.
#[derive(Clone, Debug)]
pub enum Value {
    /// UTF-8 text.
    Text(String),
    /// An unsigned 32-bit number.
    Number(u32),
    /// An unsigned 16-bit number.
    Short(u16),
    /// An unsigned 64-bit number.
    Long(u64),
    /// Fields.
    Map(BTreeMap<String, Value>),
}

fn encode(v: &Value, out: &mut Vec<u8>) {
    let control = |kind: u8, len: usize, out: &mut Vec<u8>| {
        if len < 29 {
            out.push(kind << 5 | u8::try_from(len).expect("short"));
        } else {
            out.push(kind << 5 | 29);
            out.push(u8::try_from(len - 29).expect("at most 284"));
        }
    };
    match v {
        Value::Text(t) => {
            control(2, t.len(), out);
            out.extend(t.as_bytes());
        }
        Value::Number(n) => {
            control(6, 4, out);
            out.extend(n.to_be_bytes());
        }
        Value::Short(n) => {
            control(5, 2, out);
            out.extend(n.to_be_bytes());
        }
        Value::Long(n) => {
            out.extend([8, 2]);
            out.extend(n.to_be_bytes());
        }
        Value::Map(m) => {
            control(7, m.len(), out);
            for (k, v) in m {
                encode(&Value::Text(k.clone()), out);
                encode(v, out);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Record {
    Empty,
    Node(usize),
    Data(usize),
}

/// A database with a record per network. Networks must not overlap.
pub fn database(records: &[(&str, Value)]) -> Vec<u8> {
    let mut nodes = vec![[Record::Empty; 2]];
    let mut data = Vec::new();
    for (network, value) in records {
        let (ip, bits) = network.split_once('/').expect("address/bits");
        let bits: usize = bits.parse().expect("bits");
        let (ip, bits) = match ip.parse().expect("address") {
            IpAddr::V4(ip) => (u128::from(ip.to_bits()), bits + 96),
            IpAddr::V6(ip) => (ip.to_bits(), bits),
        };
        let at = data.len();
        encode(value, &mut data);
        let mut node = 0;
        for i in 0..bits {
            let side = usize::from(ip >> (127 - i) & 1 == 1);
            if i + 1 == bits {
                nodes[node][side] = Record::Data(at);
            } else if let Record::Node(n) = nodes[node][side] {
                node = n;
            } else {
                nodes.push([Record::Empty; 2]);
                let new = nodes.len() - 1;
                nodes[node][side] = Record::Node(new);
                node = new;
            }
        }
    }
    let count = nodes.len();
    let mut out = Vec::new();
    for r in nodes.iter().flatten() {
        let v = match r {
            Record::Empty => count,
            Record::Node(n) => *n,
            Record::Data(at) => count + 16 + at,
        };
        out.extend(&u32::try_from(v).expect("small").to_be_bytes());
    }
    out.extend([0; 16]);
    out.extend(data);
    out.extend(b"\xab\xcd\xefMaxMind.com");
    let mut meta = Vec::new();
    let fields = BTreeMap::from([
        ("binary_format_major_version".to_owned(), Value::Short(2)),
        ("binary_format_minor_version".to_owned(), Value::Short(0)),
        ("build_epoch".to_owned(), Value::Long(1_700_000_000)),
        ("database_type".to_owned(), Value::Text("Test".into())),
        (
            "description".to_owned(),
            Value::Map(BTreeMap::from([(
                "en".to_owned(),
                Value::Text("Test".into()),
            )])),
        ),
        ("ip_version".to_owned(), Value::Short(6)),
        (
            "node_count".to_owned(),
            Value::Number(u32::try_from(count).expect("small")),
        ),
        ("record_size".to_owned(), Value::Short(32)),
    ]);
    encode(&Value::Map(fields), &mut meta);
    // An empty array of languages.
    meta[0] += 1;
    encode(&Value::Text("languages".into()), &mut meta);
    meta.extend([0x00, 0x04]);
    out.extend(meta);
    out
}
