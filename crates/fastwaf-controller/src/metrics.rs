//! Controller metrics (contract §9.1). Labels are bounded (kinds, results, states, Gateway
//! names, glue kinds).

use std::sync::atomic::AtomicU64;

use fastwaf_core::names::metrics as m;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;

fn base(name: &str) -> &str {
    name.strip_suffix("_total").unwrap_or(name)
}

macro_rules! labels {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        /// Label set.
        #[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
        pub struct $name { $(
            /// Label.
            pub $field: $ty,
        )* }
    };
}

labels!(KindResultLabels { kind: &'static str, result: &'static str });
labels!(StateLabels { state: &'static str });
labels!(KindLabels { kind: &'static str });
labels!(GlueLabels {
    gateway: String,
    kind: String
});
labels!(FailOpenLabels { gateway: &'static str, filter: &'static str });
labels!(BuildLabels { version: &'static str, edition: &'static str, role: &'static str });

type HistFn = fn() -> Histogram;

/// `fastwaf_controller_client_ip_suspect_bindings` (gauge), see
/// [`fastwaf_core::names::metrics::CONTROLLER_CLIENT_IP_SUSPECT_BINDINGS`].
pub use fastwaf_core::names::metrics::CONTROLLER_CLIENT_IP_SUSPECT_BINDINGS;

fn reconcile_buckets() -> Histogram {
    Histogram::new([
        0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
    ])
}

/// Every controller metric family.
pub struct ControllerMetrics {
    registry: Registry,
    /// `fastwaf_controller_reconcile_total`.
    pub reconcile: Family<KindResultLabels, Counter>,
    /// `fastwaf_controller_reconcile_duration_seconds`.
    pub reconcile_duration: Family<KindResultLabels, Histogram, HistFn>,
    /// `fastwaf_policies`.
    pub policies: Family<StateLabels, Gauge>,
    /// `fastwaf_controller_compile_duration_seconds`.
    pub compile_duration: Family<KindLabels, Histogram, HistFn>,
    /// `fastwaf_controller_dataplanes`.
    pub dataplanes: Family<StateLabels, Gauge>,
    /// `fastwaf_controller_push_bytes_total` (uncompressed bytes of objects new to a manifest,
    /// per pod).
    pub push_bytes: Counter,
    /// `fastwaf_controller_glue_objects`.
    pub glue_objects: Family<GlueLabels, Gauge>,
    /// `fastwaf_controller_fail_open_extensions` (user gateway extensions that send traffic to
    /// the data plane fail-open).
    pub fail_open_extensions: Family<FailOpenLabels, Gauge>,
    /// [`CONTROLLER_CLIENT_IP_SUSPECT_BINDINGS`].
    pub client_ip_suspect_bindings: Gauge,
    /// `fastwaf_controller_feed_last_success_timestamp_seconds`.
    pub feed_last_success: Gauge,
    /// `fastwaf_controller_feed_problems`.
    pub feed_problems: Gauge,
    /// `fastwaf_controller_source_fetch_total`.
    pub source_fetch: Family<KindResultLabels, Counter>,
    /// `fastwaf_controller_source_fetch_duration_seconds` (remote sources).
    pub source_fetch_duration: Family<KindLabels, Histogram, HistFn>,
    /// `fastwaf_controller_leader`.
    pub leader: Gauge,
    /// `fastwaf_license_state`.
    pub license_state: Family<StateLabels, Gauge>,
    /// `fastwaf_license_expiry_timestamp_seconds`.
    pub license_expiry: Gauge<f64, AtomicU64>,
    /// `fastwaf_license_dev_keys`.
    pub license_dev_keys: Gauge,
    /// `fastwaf_build_info`.
    pub build_info: Family<BuildLabels, Gauge>,
}

impl ControllerMetrics {
    /// Registers every family.
    pub fn new(edition: &'static str) -> Self {
        let mut registry = Registry::default();
        let reconcile = Family::default();
        let reconcile_duration = Family::new_with_constructor(reconcile_buckets as HistFn);
        let policies = Family::default();
        let compile_duration = Family::new_with_constructor(reconcile_buckets as HistFn);
        let dataplanes = Family::default();
        let push_bytes = Counter::default();
        let glue_objects = Family::default();
        let source_fetch = Family::default();
        let source_fetch_duration = Family::new_with_constructor(reconcile_buckets as HistFn);
        let fail_open_extensions = Family::default();
        let client_ip_suspect_bindings = Gauge::default();
        let feed_last_success = Gauge::default();
        let feed_problems = Gauge::default();
        let leader = Gauge::default();
        let license_state = Family::default();
        let license_expiry = Gauge::<f64, AtomicU64>::default();
        let license_dev_keys = Gauge::default();
        let build_info: Family<BuildLabels, Gauge> = Family::default();
        registry.register(
            base(m::CONTROLLER_RECONCILE_TOTAL),
            "Controller reconciles",
            reconcile.clone(),
        );
        registry.register(
            base(m::CONTROLLER_RECONCILE_DURATION_SECONDS),
            "Controller reconcile duration",
            reconcile_duration.clone(),
        );
        registry.register(
            base(m::POLICIES),
            "FastWafPolicies by state",
            policies.clone(),
        );
        registry.register(
            base(m::CONTROLLER_COMPILE_DURATION_SECONDS),
            "Compile-check duration",
            compile_duration.clone(),
        );
        registry.register(
            base(m::CONTROLLER_DATAPLANES),
            "Data-plane pods by state",
            dataplanes.clone(),
        );
        registry.register(
            base(m::CONTROLLER_PUSH_BYTES_TOTAL),
            "Snapshot bytes pushed",
            push_bytes.clone(),
        );
        registry.register(
            base(m::CONTROLLER_GLUE_OBJECTS),
            "Glue objects by Gateway and kind",
            glue_objects.clone(),
        );
        registry.register(
            base(m::CONTROLLER_FAIL_OPEN_EXTENSIONS),
            "Gateway extensions not written by FastWAF that send traffic to the data plane fail-open",
            fail_open_extensions.clone(),
        );
        registry.register(
            CONTROLLER_CLIENT_IP_SUSPECT_BINDINGS,
            "Bindings whose requests come from a shared private gateway peer with forwarding headers FastWAF does not use",
            client_ip_suspect_bindings.clone(),
        );
        registry.register(
            m::CONTROLLER_FEED_LAST_SUCCESS_TIMESTAMP_SECONDS,
            "Time of the last check of the rule feed without a problem",
            feed_last_success.clone(),
        );
        registry.register(
            m::CONTROLLER_FEED_PROBLEMS,
            "Problems of the last check of the rule feed",
            feed_problems.clone(),
        );
        registry.register(
            base(m::CONTROLLER_SOURCE_FETCH_TOTAL),
            "Spec source fetches",
            source_fetch.clone(),
        );
        registry.register(
            base(m::CONTROLLER_SOURCE_FETCH_DURATION_SECONDS),
            "Remote spec source fetch duration",
            source_fetch_duration.clone(),
        );
        registry.register(
            base(m::CONTROLLER_LEADER),
            "1 when this replica leads",
            leader.clone(),
        );
        registry.register(
            base(m::LICENSE_STATE),
            "License state",
            license_state.clone(),
        );
        registry.register(
            base(m::LICENSE_EXPIRY_TIMESTAMP_SECONDS),
            "License expiry",
            license_expiry.clone(),
        );
        registry.register(
            base(m::LICENSE_DEV_KEYS),
            "1 when the build accepts development license keys",
            license_dev_keys.clone(),
        );
        registry.register(base(m::BUILD_INFO), "Build information", build_info.clone());
        build_info
            .get_or_create(&BuildLabels {
                version: env!("CARGO_PKG_VERSION"),
                edition,
                role: "controller",
            })
            .set(1);
        fastwaf_observe::register_metrics(&mut registry);
        ControllerMetrics {
            registry,
            reconcile,
            reconcile_duration,
            policies,
            compile_duration,
            dataplanes,
            push_bytes,
            glue_objects,
            fail_open_extensions,
            client_ip_suspect_bindings,
            feed_last_success,
            feed_problems,
            source_fetch,
            source_fetch_duration,
            leader,
            license_state,
            license_expiry,
            license_dev_keys,
            build_info,
        }
    }

    /// OpenMetrics text.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        if prometheus_client::encoding::text::encode(&mut out, &self.registry).is_err() {
            out.clear();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_contract() {
        let mt = ControllerMetrics::new("community");
        mt.reconcile
            .get_or_create(&KindResultLabels {
                kind: "full",
                result: "ok",
            })
            .inc();
        mt.leader.set(1);
        mt.policies
            .get_or_create(&StateLabels { state: "accepted" })
            .set(2);
        mt.fail_open_extensions
            .get_or_create(&FailOpenLabels {
                gateway: "kgateway",
                filter: "ext_proc",
            })
            .set(1);
        mt.client_ip_suspect_bindings.set(2);
        let text = mt.encode();
        for name in [
            "fastwaf_controller_reconcile_total",
            "fastwaf_controller_leader 1",
            "fastwaf_policies{state=\"accepted\"} 2",
            "fastwaf_build_info{version=",
            "fastwaf_controller_fail_open_extensions{gateway=\"kgateway\",filter=\"ext_proc\"} 1",
            "fastwaf_controller_client_ip_suspect_bindings 2",
        ] {
            assert!(text.contains(name), "{name} missing:\n{text}");
        }
    }
}
