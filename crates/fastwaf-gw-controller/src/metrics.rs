//! Prometheus metrics of the gateway controller, served on the admin address at `/metrics`.
//!
//! Only the leader reports overrides; a replica that is not leading reports none, so a sum
//! over the controller replicas counts each override once.

use std::sync::Mutex;

use fastwaf_gw_model::ir::ListenerMode;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

use crate::plan::{GatewayPlan, NsName};

type L3 = [(&'static str, String); 3];

/// One listener under an override: Gateway (`namespace/name`), listener name and mode label.
pub type OverrideSeries = (String, String, &'static str);

/// The metric label of a listener mode, as the proxy writes it.
pub fn mode_label(mode: ListenerMode) -> &'static str {
    match mode {
        ListenerMode::Enforce => "ENFORCE",
        ListenerMode::Observe => "OBSERVE",
        ListenerMode::Passthrough => "PASSTHROUGH",
    }
}

/// The listeners under an override in the snapshots of `plans`.
pub fn override_series<'a>(
    plans: impl IntoIterator<Item = (&'a NsName, &'a GatewayPlan)>,
) -> Vec<OverrideSeries> {
    let mut out = Vec::new();
    for (key, plan) in plans {
        let Some(s) = &plan.snapshot else { continue };
        for l in &s.topology.listeners {
            if l.mode != ListenerMode::Enforce {
                out.push((key.to_string(), l.name.clone(), mode_label(l.mode)));
            }
        }
    }
    out.sort();
    out
}

/// Every metric of the controller.
#[derive(Debug, Default)]
pub struct ControllerMetrics {
    override_active: Family<L3, Gauge>,
    leader: Gauge,
    gateways: Gauge,
    lock: Mutex<()>,
}

impl ControllerMetrics {
    /// Replaces the override series.
    pub fn set_overrides(&self, series: &[OverrideSeries]) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.override_active.clear();
        for (gateway, listener, mode) in series {
            self.override_active
                .get_or_create(&[
                    ("gateway", gateway.clone()),
                    ("listener", listener.clone()),
                    ("mode", (*mode).to_owned()),
                ])
                .set(1);
        }
    }

    /// Records whether this replica leads and how many Gateways it plans.
    pub fn set_leading(&self, leading: bool, gateways: usize) {
        self.leader.set(i64::from(leading));
        self.gateways
            .set(i64::try_from(gateways).unwrap_or(i64::MAX));
    }

    /// The text exposition.
    pub fn render(&self) -> String {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut registry = Registry::default();
        registry.register(
            "fastwaf_gw_override_active",
            "Listener under a FastWafListenerOverride",
            self.override_active.clone(),
        );
        registry.register(
            "fastwaf_gw_controller_leader",
            "1 on the replica that holds the gateway controller lease",
            self.leader.clone(),
        );
        registry.register(
            "fastwaf_gw_controller_gateways",
            "Gateways of a FastWAF GatewayClass the leader plans",
            self.gateways.clone(),
        );
        let mut out = String::new();
        let _ = encode(&mut out, &registry);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_series_are_replaced_and_rendered() {
        let m = ControllerMetrics::default();
        m.set_overrides(&[("app/gw".into(), "mqtt".into(), "OBSERVE")]);
        m.set_leading(true, 1);
        let text = m.render();
        assert!(
            text.contains(
                r#"fastwaf_gw_override_active{gateway="app/gw",listener="mqtt",mode="OBSERVE"} 1"#
            ),
            "{text}"
        );
        assert!(text.contains("fastwaf_gw_controller_leader 1"), "{text}");
        m.set_overrides(&[]);
        m.set_leading(false, 0);
        let text = m.render();
        assert!(!text.contains(r#"listener="mqtt""#), "{text}");
        assert!(text.contains("fastwaf_gw_controller_leader 0"), "{text}");
    }
}
