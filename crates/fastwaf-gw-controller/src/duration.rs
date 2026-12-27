//! Durations of the gateway policies (`10m`, `1m30s`, `500ms`), for `#[serde(with)]`-style use.

use fastwaf_controller::crd::parse_duration_ms;
use serde::{Deserialize, Deserializer, de::Error};

fn read<'de, D: Deserializer<'de>>(d: D, unit_ms: u64) -> Result<Option<u32>, D::Error> {
    let Some(text) = Option::<String>::deserialize(d)? else {
        return Ok(None);
    };
    let ms = parse_duration_ms(&text)
        .ok_or_else(|| D::Error::custom(format!("{text:?} is not a duration, such as 30s")))?;
    if !ms.is_multiple_of(unit_ms) {
        return Err(D::Error::custom(format!("{text:?} must be whole seconds")));
    }
    u32::try_from(ms / unit_ms)
        .map(Some)
        .map_err(|_| D::Error::custom(format!("{text:?} is too long")))
}

/// Milliseconds.
pub(crate) fn millis<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    read(d, 1)
}

/// Whole seconds.
pub(crate) fn seconds<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    read(d, 1000)
}
