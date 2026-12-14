//! Local rate-limit metrics (contract §9.1, FW-R28): requests over a limit by policy, limit and
//! binding, and the key tables of the process (read from the engine at scrape time).

use fastwaf_core::names::metrics as m;
use fastwaf_engine::ratelimit::{evictions_total, no_client_total, overflow_total, tracked_keys};
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeLabelSet, EncodeMetric};
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::ConstGauge;
use prometheus_client::registry::Registry;

/// Labels of `fastwaf_rate_limited_total`. Every value comes from the snapshot (policy key,
/// limit name, binding reference), never from the request.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RateLimitedLabels {
    /// Most specific contributing policy.
    pub policy: String,
    /// `rateLimits[].name`.
    pub limit: String,
    /// Audit binding reference (`httproute/<ns>/<name>/rule/<n>`), `unmapped` without one.
    pub binding: String,
}

/// Rate-limit metric families.
#[derive(Debug, Default)]
pub struct RateLimitMetrics {
    /// `fastwaf_rate_limited_total`: requests a limit refused (also when monitor or shadow
    /// mode let them through).
    pub limited: Family<RateLimitedLabels, Counter>,
}

#[derive(Debug)]
struct KeyTables;

impl Collector for KeyTables {
    fn encode(&self, mut encoder: DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let keys = ConstGauge::new(i64::try_from(tracked_keys()).unwrap_or(i64::MAX));
        keys.encode(encoder.encode_descriptor(
            m::RATE_LIMIT_KEYS,
            "Keys held in the local rate-limit key tables",
            None,
            keys.metric_type(),
        )?)?;
        let evictions = ConstCounter::new(evictions_total());
        evictions.encode(
            encoder.encode_descriptor(
                m::RATE_LIMIT_EVICTIONS_TOTAL
                    .strip_suffix("_total")
                    .unwrap_or(m::RATE_LIMIT_EVICTIONS_TOTAL),
                "Keys dropped from a full local rate-limit key table while still counting",
                None,
                evictions.metric_type(),
            )?,
        )?;
        for (name, help, value) in [
            (
                m::RATE_LIMIT_OVERFLOW_TOTAL,
                "Requests counted in a shared overflow bucket because the pod's rate-limit key budget was spent",
                overflow_total(),
            ),
            (
                m::RATE_LIMIT_NO_CLIENT_TOTAL,
                "Requests without a client address counted under the shared unknown-client key of a client-keyed limit",
                no_client_total(),
            ),
        ] {
            let counter = ConstCounter::new(value);
            counter.encode(encoder.encode_descriptor(
                name.strip_suffix("_total").unwrap_or(name),
                help,
                None,
                counter.metric_type(),
            )?)?;
        }
        Ok(())
    }
}

impl RateLimitMetrics {
    /// Registers the families and the key-table collector.
    pub fn register(registry: &mut Registry) -> Self {
        let r = RateLimitMetrics::default();
        registry.register(
            m::RATE_LIMITED_TOTAL
                .strip_suffix("_total")
                .unwrap_or(m::RATE_LIMITED_TOTAL),
            "Requests over a local rate limit by policy, limit and binding",
            r.limited.clone(),
        );
        registry.register_collector(Box::new(KeyTables));
        r
    }

    /// Counts one request a limit refused.
    pub fn limited(&self, policy: &str, limit: &str, binding: Option<&str>) {
        self.limited
            .get_or_create(&RateLimitedLabels {
                policy: policy.to_owned(),
                limit: limit.to_owned(),
                binding: binding.unwrap_or("unmapped").to_owned(),
            })
            .inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_encode() {
        let mut registry = Registry::default();
        let r = RateLimitMetrics::register(&mut registry);
        r.limited(
            "shop/orders",
            "per-client",
            Some("httproute/shop/orders/rule/0"),
        );
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, &registry).unwrap();
        assert!(
            out.contains(
                r#"fastwaf_rate_limited_total{policy="shop/orders",limit="per-client",binding="httproute/shop/orders/rule/0"} 1"#
            ),
            "{out}"
        );
        assert!(
            out.contains("# TYPE fastwaf_rate_limit_keys gauge"),
            "{out}"
        );
        assert!(out.contains("fastwaf_rate_limit_evictions_total "), "{out}");
    }
}
