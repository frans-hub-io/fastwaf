//! Canonical JSON (ADR-04): object keys sorted by their UTF-8 bytes, no insignificant
//! whitespace, `serde_json` string escaping and number formatting. The digest of an IR value is
//! the sha256 of these bytes.
//!
//! Keys are sorted here explicitly, so the output does not depend on `serde_json` features
//! (such as `preserve_order`) that another crate in the build might enable.

use fastwaf_core::Digest;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Deepest nesting the canonical writer accepts.
pub const MAX_CANONICAL_DEPTH: usize = 256;

/// A value that cannot be written as canonical JSON.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
    /// Serialization or parsing failed (e.g. a map with non-string keys).
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Nesting deeper than [`MAX_CANONICAL_DEPTH`].
    #[error("nesting deeper than {MAX_CANONICAL_DEPTH}")]
    Depth,
}

/// Serializes `value` as canonical JSON bytes.
pub fn to_canonical_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let value = serde_json::to_value(value)?;
    value_to_canonical_vec(&value)
}

/// Writes an already built `serde_json::Value` as canonical JSON bytes.
pub fn value_to_canonical_vec(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_value(value, &mut out, 0)?;
    Ok(out)
}

/// Re-encodes arbitrary JSON bytes canonically (duplicate keys: the last one wins, as in
/// `serde_json`).
pub fn canonicalize_bytes(bytes: &[u8]) -> Result<Vec<u8>, CanonicalError> {
    let value: Value = serde_json::from_slice(bytes)?;
    value_to_canonical_vec(&value)
}

/// Decodes an IR value from (canonical) JSON bytes.
pub fn from_canonical_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CanonicalError> {
    Ok(serde_json::from_slice(bytes)?)
}

fn write_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CanonicalError> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(CanonicalError::Depth);
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => serde_json::to_writer(&mut *out, s)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key)?;
                out.push(b':');
                write_value(item, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Canonical bytes and digest of any serializable IR value.
pub trait CanonicalJson: Serialize {
    /// Canonical JSON bytes.
    fn canonical_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        to_canonical_vec(self)
    }

    /// sha256 of [`CanonicalJson::canonical_bytes`] (ADR-04).
    fn digest(&self) -> Result<Digest, CanonicalError> {
        Ok(Digest::sha256(&self.canonical_bytes()?))
    }
}

impl<T: Serialize + ?Sized> CanonicalJson for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn sorted_compact_and_stable() {
        let a = canonicalize_bytes(br#"{ "b": [true, null], "a": 1 }"#).unwrap();
        let b = canonicalize_bytes(br#"{"a":1,"b":[true,null]}"#).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, br#"{"a":1,"b":[true,null]}"#);
        assert_eq!(
            Digest::sha256(&a).to_string(),
            "sha256:1cc69c7fa23616ca2ec3ee70d24390a6225c8832db8a4c814c7e0e7f942f8668"
        );
    }

    #[test]
    fn hash_map_order_does_not_matter() {
        let mut first = None;
        for round in 0..20_u32 {
            let mut m: HashMap<String, u32> = HashMap::new();
            for i in 0..64_u32 {
                let k = (i * 37 + round) % 64;
                m.insert(format!("k{k:02}"), k);
            }
            let bytes = m.canonical_bytes().unwrap();
            match &first {
                None => first = Some(bytes),
                Some(f) => assert_eq!(f, &bytes),
            }
        }
    }

    #[test]
    fn keys_sort_by_utf8_bytes_and_escape() {
        let v = canonicalize_bytes("{\"\u{e9}\":1,\"Z\":2,\"a\":\"x\\\"\\n\\u0001\"}".as_bytes())
            .unwrap();
        assert_eq!(
            v,
            "{\"Z\":2,\"a\":\"x\\\"\\n\\u0001\",\"\u{e9}\":1}".as_bytes()
        );
    }

    #[test]
    fn depth_is_bounded() {
        let mut value = Value::Null;
        for _ in 0..300 {
            value = Value::Array(vec![value]);
        }
        assert!(matches!(
            value_to_canonical_vec(&value),
            Err(CanonicalError::Depth)
        ));
    }
}
