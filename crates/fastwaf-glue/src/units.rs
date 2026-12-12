//! Durations and sizes in the notations gateways expect.

use std::time::Duration;

/// One mebibyte.
pub const MIB: u64 = 1024 * 1024;
/// One kibibyte.
pub const KIB: u64 = 1024;
/// Headroom added to the largest body limit for the gateway's per-connection buffer (§7.4).
pub const BUFFER_HEADROOM: u64 = MIB;
/// Envoy Gateway's default per-connection buffer (spike: 413 above it before the WAF sees the body).
pub const EG_DEFAULT_BUFFER: u64 = 32 * KIB;
/// kgateway's default per-connection buffer.
pub const KGATEWAY_DEFAULT_BUFFER: u64 = MIB;

/// Kubernetes duration string (`200ms`, `5s`), as the gateway CRDs validate it
/// (`^([0-9]{1,5}(h|m|s|ms)){1,4}$`). Sub-millisecond parts round up to the next millisecond.
pub fn k8s_duration(d: Duration) -> String {
    let mut ms = d.as_millis();
    if !d.subsec_nanos().is_multiple_of(1_000_000) {
        ms += 1;
    }
    if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else if ms <= 99_999 {
        format!("{ms}ms")
    } else {
        format!("{}s", ms.div_ceil(1000))
    }
}

/// protobuf JSON `Duration` string (`0.2s`, `1s`), as Envoy filter configs in Istio take it.
pub fn proto_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let nanos = d.subsec_nanos();
    if nanos == 0 {
        return format!("{secs}s");
    }
    let frac = format!("{nanos:09}");
    format!("{secs}.{}s", frac.trim_end_matches('0'))
}

/// Kubernetes quantity in binary units where exact (`3Mi`, `1025Ki`, `1000`).
pub fn quantity(bytes: u64) -> String {
    if bytes != 0 && bytes.is_multiple_of(MIB) {
        format!("{}Mi", bytes / MIB)
    } else if bytes != 0 && bytes.is_multiple_of(KIB) {
        format!("{}Ki", bytes / KIB)
    } else {
        bytes.to_string()
    }
}

/// Per-connection buffer the gateway needs for a body limit: limit + [`BUFFER_HEADROOM`].
pub fn buffer_for(max_body_bytes: u64) -> u64 {
    max_body_bytes.saturating_add(BUFFER_HEADROOM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(k8s_duration(Duration::from_millis(200)), "200ms");
        assert_eq!(k8s_duration(Duration::from_millis(5000)), "5s");
        assert_eq!(k8s_duration(Duration::from_micros(50_500)), "51ms");
        assert_eq!(k8s_duration(Duration::from_millis(123_456)), "124s");
        assert_eq!(proto_duration(Duration::from_millis(200)), "0.2s");
        assert_eq!(proto_duration(Duration::from_millis(1050)), "1.05s");
        assert_eq!(proto_duration(Duration::from_secs(2)), "2s");
    }

    #[test]
    fn quantities() {
        assert_eq!(quantity(3 * MIB), "3Mi");
        assert_eq!(quantity(MIB + KIB), "1025Ki");
        assert_eq!(quantity(1000), "1000");
        assert_eq!(buffer_for(2 * MIB), 3 * MIB);
    }
}
