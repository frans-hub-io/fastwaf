//! The snapshot the data plane serves, instantiated with the engine's compiled policy
//! (contract §4.3), and its policy selection for [`fastwaf_engine::Engine`].

use std::sync::Arc;

use fastwaf_core::BindingResolution;
use fastwaf_engine::{CompiledPolicy, PolicySelection, PolicySource};
use fastwaf_ir::{BindingTableIr, UnmappedAction};

use crate::store::{Snapshot, Store};

/// The snapshot type the data plane loads: compiled policies by digest and the binding table.
pub type EngineSnapshot = Snapshot<CompiledPolicy, BindingTableIr>;

/// The store of [`EngineSnapshot`]s.
pub type EngineStore = Store<CompiledPolicy, BindingTableIr>;

impl PolicySource for Snapshot<CompiledPolicy, BindingTableIr> {
    /// Bound requests run their policy, requests of a route without a policy pass, refused ones
    /// get 503; unmapped requests follow the binding table's unmapped
    /// action (ADR-07): the baseline policy, 503, or allow. A bound digest without a compiled
    /// policy cannot pass [`Snapshot::new`]; if it happens anyway the request fails closed.
    fn select(&self, binding: &BindingResolution) -> PolicySelection {
        match binding {
            BindingResolution::Bound { policy, .. } => match self.policy(policy) {
                Some(p) => PolicySelection::Policy(Arc::clone(p)),
                None => PolicySelection::FailClosed,
            },
            BindingResolution::NoPolicy { .. } => PolicySelection::Allow,
            BindingResolution::Refused { .. } => PolicySelection::FailClosed,
            BindingResolution::Unmapped { .. } => match self.bindings.unmapped.action {
                UnmappedAction::Baseline => PolicySelection::Policy(Arc::clone(&self.unmapped)),
                UnmappedAction::FailClosed => PolicySelection::FailClosed,
                UnmappedAction::Allow => PolicySelection::Allow,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use fastwaf_core::{BindingKey, Digest, PluginRegistry, RouteKind, UnmappedReason};
    use fastwaf_engine::{CompileLimits, ObjectStore, compile_policy};
    use fastwaf_ir::{
        PolicyIr, RouteBindingIr, RuleSet, SettingsIr, TestModeIr, UnmappedAction,
        UnmappedBindingIr,
    };

    use super::*;
    use crate::manifest::tests::sample;

    #[test]
    fn selects_bound_baseline_and_unmapped_actions() {
        let ir = PolicyIr::with_defaults(Digest::sha256(b"crs"));
        let mut store = ObjectStore::new();
        store.insert_rule_set(
            Digest::sha256(b"crs"),
            RuleSet {
                name: "crs".into(),
                version: "0".into(),
                rules: vec![],
            },
        );
        let compile = || {
            Arc::new(
                compile_policy(
                    &ir,
                    &store,
                    &PluginRegistry::new(),
                    &CompileLimits::default(),
                )
                .unwrap(),
            )
        };
        let policy = compile();
        let digest = policy.digest;
        let mut table = BindingTableIr {
            routes: vec![RouteBindingIr {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
                rule: None,
                policy: digest,
            }],
            glue: vec![],
            unmapped: UnmappedBindingIr {
                action: UnmappedAction::Baseline,
                policy: None,
            },
        };
        let settings = Arc::new(SettingsIr {
            unmapped_action: UnmappedAction::FailClosed,
            baseline_policy: digest,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
            runtime: None,
        });
        let bound = BindingResolution::Bound {
            key: BindingKey::Route {
                kind: RouteKind::HttpRoute,
                namespace: "shop".into(),
                name: "orders".into(),
                rule: None,
            },
            policy: digest,
        };
        let unmapped = BindingResolution::Unmapped {
            reason: UnmappedReason::NotBound,
        };
        for (action, want) in [
            (UnmappedAction::Baseline, "policy"),
            (UnmappedAction::FailClosed, "failClosed"),
            (UnmappedAction::Allow, "allow"),
        ] {
            table.unmapped.action = action;
            let snap: EngineSnapshot = Snapshot::new(
                sample(1, 1),
                table.clone(),
                HashMap::from([(digest, compile())]),
                compile(),
                settings.clone(),
            )
            .unwrap();
            assert!(matches!(snap.select(&bound), PolicySelection::Policy(_)));
            let got = match snap.select(&unmapped) {
                PolicySelection::Policy(_) => "policy",
                PolicySelection::FailClosed => "failClosed",
                PolicySelection::Allow => "allow",
            };
            assert_eq!(got, want);
            let no_policy = BindingResolution::NoPolicy {
                key: BindingKey::Glue {
                    namespace: "infra".into(),
                    name: "fastwaf-public".into(),
                },
            };
            assert!(matches!(snap.select(&no_policy), PolicySelection::Allow));
            let refused = BindingResolution::Refused {
                reason: UnmappedReason::MappingError,
            };
            assert!(matches!(snap.select(&refused), PolicySelection::FailClosed));
        }
    }
}
