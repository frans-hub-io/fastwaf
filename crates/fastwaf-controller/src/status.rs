//! Policy status (contract §5.4, §6.5) and target conditions (FW-R61).

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_core::{Digest, PolicyKey};

use crate::analyze::Analysis;
use crate::build::{PolicyResolution, Resolution, summarize};
use crate::crd::{
    Condition, FastWafPolicyStatus, PackSourceStatus, ParentReference, PolicyAncestorStatus,
};
use crate::model::PolicyView;
use crate::plan::{Issue, Plan};

/// `Accepted`.
pub const ACCEPTED: &str = "Accepted";
/// `fastwaf.franshub.io/ResolvedRefs`.
pub const RESOLVED_REFS: &str = "fastwaf.franshub.io/ResolvedRefs";
/// `fastwaf.franshub.io/Programmed`.
pub const PROGRAMMED: &str = "fastwaf.franshub.io/Programmed";
/// `fastwaf.franshub.io/Licensed` (only on policies with Enterprise settings).
pub const LICENSED: &str = "fastwaf.franshub.io/Licensed";
/// `fastwaf.franshub.io/VirtualPatchPacks` (on policies with `virtualPatchRefs` or with packs
/// installed with FastWAF): always `True`; reason `Enabled`, `ReviewDue` (a rule is past its
/// `reviewBy` date and keeps applying) or `AllDisabled`.
pub const VIRTUAL_PATCH_PACKS: &str = "fastwaf.franshub.io/VirtualPatchPacks";
/// `fastwaf.franshub.io/GatewayFailMode` (only on Gateway ancestors where a kgateway
/// `GatewayExtension` that FastWAF did not write sends the policy's traffic to the data plane
/// fail-open): always `False`, reason [`crate::failopen::REASON`].
pub const GATEWAY_FAIL_MODE: &str = "fastwaf.franshub.io/GatewayFailMode";
/// `fastwaf.franshub.io/ClientIP` (only on ancestors whose traffic data-plane pods report as
/// arriving from a shared private peer with forwarding headers FastWAF does not use): always
/// `False`, reason [`crate::clientip::REASON`]; absent otherwise.
pub const CLIENT_IP: &str = "fastwaf.franshub.io/ClientIP";
/// `fastwaf.franshub.io/RoutePolicies` (only on Gateway ancestors of a Gateway or listener
/// policy that serves routes without their route-level policies because the merged policy
/// is invalid): always `False`, reason [`TENANT_MERGE_FAILED`]; absent otherwise.
pub const ROUTE_POLICIES: &str = "fastwaf.franshub.io/RoutePolicies";
/// Reason of [`ROUTE_POLICIES`].
pub const TENANT_MERGE_FAILED: &str = "TenantMergeFailed";
/// Largest number of routes named in a `RoutePolicies` message.
const MAX_FALLBACK_ROUTES: usize = 5;
/// Every policy condition type the controller writes.
pub const CONDITION_TYPES: [&str; 8] = [
    ACCEPTED,
    RESOLVED_REFS,
    PROGRAMMED,
    LICENSED,
    VIRTUAL_PATCH_PACKS,
    GATEWAY_FAIL_MODE,
    CLIENT_IP,
    ROUTE_POLICIES,
];
/// `fastwaf.franshub.io/FastWafPolicyAffected`.
pub const AFFECTED: &str = "fastwaf.franshub.io/FastWafPolicyAffected";
/// Largest number of ancestors reported.
pub const MAX_ANCESTORS: usize = 16;
/// Largest number of warnings reported.
pub const MAX_WARNINGS: usize = 10;
const MAX_MESSAGE: usize = 1024;

/// Delivery state of a set of `POLICY` contributions over the data-plane pods (§5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryState {
    /// Every counted pod applied a manifest containing every contribution.
    Programmed {
        /// `3/3 data-plane pods at sequence 1532`.
        message: String,
    },
    /// Some pods have not applied it yet.
    Pending {
        /// Which.
        message: String,
    },
    /// Some pods failed to apply.
    ApplyFailed {
        /// Count and first error code.
        message: String,
    },
    /// No data-plane pod.
    NoDataPlane,
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

fn cond(t: &str, ok: bool, reason: &str, message: impl Into<String>, generation: i64) -> Condition {
    Condition {
        r#type: t.to_owned(),
        status: if ok { "True" } else { "False" }.to_owned(),
        reason: reason.to_owned(),
        message: truncate(message.into(), MAX_MESSAGE),
        observed_generation: Some(generation),
        last_transition_time: String::new(),
    }
}

fn issue_rank(reason: &str) -> u8 {
    match reason {
        "GatewayUnsupported" => 0,
        "GlueConflict" => 1,
        "ApplyFailed" => 2,
        "ExtensionRefMissing" => 3,
        "BufferLimitTooSmall" => 4,
        "AmbiguousRoute" => 5,
        "FieldUnsupported" => 7,
        _ => 6,
    }
}

/// Everything [`policy_status`] reads.
pub struct StatusInput<'a> {
    /// `status.ancestors[].controllerName`.
    pub controller_name: &'a str,
    /// Targets and conflicts.
    pub analysis: &'a Analysis,
    /// Resolutions.
    pub resolutions: &'a BTreeMap<PolicyKey, PolicyResolution>,
    /// The plan.
    pub plan: &'a Plan,
    /// Delivery state of the contributions to an ancestor.
    pub delivery: &'a dyn Fn(&ParentReference, &BTreeSet<Digest>) -> DeliveryState,
    /// RFC 3339 now (new transitions).
    pub now: String,
    /// Packs installed with FastWAF apply by default (the pack condition then shows on every
    /// policy).
    pub installed_packs: bool,
    /// Client-address hint from the data-plane reports ([`crate::clientip::report`]).
    pub client_ip: &'a crate::clientip::ClientIpReport,
}

/// Computes a policy's status. `lastTransitionTime` is kept from the current status when the
/// condition's status and reason did not change.
pub fn policy_status(p: &PolicyView, input: &StatusInput<'_>) -> FastWafPolicyStatus {
    let res = input.resolutions.get(&p.key);
    let generation = p.generation;
    let serving_generation = res.and_then(|r| r.serving.as_ref()).map(|s| s.generation);
    let conflicts = input
        .analysis
        .conflicts
        .get(&p.key)
        .cloned()
        .unwrap_or_default();
    let mut warnings: Vec<String> = Vec::new();
    let ancestors_map = input
        .plan
        .ancestors
        .get(&p.key)
        .cloned()
        .unwrap_or_default();
    if ancestors_map.len() > MAX_ANCESTORS {
        warnings.push(format!(
            "{} ancestors; only the first {MAX_ANCESTORS} are reported",
            ancestors_map.len()
        ));
    }
    let merge_errors = input
        .plan
        .merge_errors
        .get(&p.key)
        .cloned()
        .unwrap_or_default();
    let serving = res.and_then(|r| r.serving.as_ref());
    let packs_cond = serving.and_then(|sv| {
        let has_refs = [&sv.spec.defaults, &sv.spec.overrides]
            .into_iter()
            .flatten()
            .any(|x| x.virtual_patch_refs.as_ref().is_some_and(|r| !r.is_empty()));
        (has_refs || !sv.packs.is_empty() || input.installed_packs)
            .then(|| packs_condition(&sv.packs, sv.generation))
    });
    let mut ancestors = Vec::new();
    for (anc, targets) in ancestors_map.iter().take(MAX_ANCESTORS) {
        let found: Vec<_> = targets.iter().filter_map(|t| t.key.as_ref().ok()).collect();
        let conflicted: Vec<&(crate::analyze::AttachKey, PolicyKey)> = conflicts
            .iter()
            .filter(|(k, _)| found.contains(&k))
            .collect();
        let accepted = if found.is_empty() {
            let msg = targets
                .iter()
                .filter_map(|t| t.key.as_ref().err().cloned())
                .collect::<Vec<_>>()
                .join("; ");
            cond(ACCEPTED, false, "TargetNotFound", msg, generation)
        } else if let Some(r) = res.filter(|r| !r.license_required.is_empty()) {
            let fields: Vec<String> = r.license_required.iter().map(|f| f.path.clone()).collect();
            let message = if !r.frozen {
                format!(
                    "Enterprise fields need a license and are ignored: {}; Community settings apply",
                    fields.join(", ")
                )
            } else if r.kept_stored {
                format!(
                    "Enterprise settings are frozen; new or changed fields need a license and are not applied: {}; the last accepted Enterprise settings and the Community settings apply",
                    fields.join(", ")
                )
            } else {
                format!(
                    "Enterprise settings are frozen; new fields need a license and are not applied: {}; Community settings apply",
                    fields.join(", ")
                )
            };
            cond(ACCEPTED, false, "LicenseRequired", message, generation)
        } else if let Some(Resolution::Invalid { diagnostics }) = res.map(|r| &r.current) {
            cond(
                ACCEPTED,
                false,
                "Invalid",
                summarize("spec", diagnostics),
                generation,
            )
        } else if !merge_errors.is_empty() {
            cond(
                ACCEPTED,
                false,
                "Invalid",
                merge_errors.join("; "),
                generation,
            )
        } else if !conflicted.is_empty() {
            let msg = conflicted
                .iter()
                .map(|(k, w)| {
                    format!(
                        "{} is already targeted by the older policy {}/{}",
                        k.display(),
                        w.namespace,
                        w.name
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            cond(ACCEPTED, false, "Conflicted", msg, generation)
        } else {
            cond(ACCEPTED, true, "Accepted", "", generation)
        };
        let resolved = match res.map(|r| &r.current) {
            Some(Resolution::RefsFailed { reason, message }) => {
                cond(RESOLVED_REFS, false, reason, message.clone(), generation)
            }
            _ => cond(RESOLVED_REFS, true, "ResolvedRefs", "", generation),
        };
        let prog_gen = serving_generation.unwrap_or(generation);
        let serving_note = match serving_generation {
            Some(n) if n != generation => format!(" (serving generation {n})"),
            _ => String::new(),
        };
        let issues: Vec<&Issue> = input
            .plan
            .issues
            .get(&p.key)
            .and_then(|m| m.get(anc))
            .map(|s| s.iter().collect())
            .unwrap_or_default();
        let contributions = input
            .plan
            .contributions
            .get(&p.key)
            .and_then(|m| m.get(anc));
        let programmed = if found.is_empty() {
            cond(PROGRAMMED, false, "Pending", "target not found", prog_gen)
        } else if res.is_some_and(|r| r.state_lost) {
            cond(
                PROGRAMMED,
                false,
                "EnterpriseStateLost",
                format!(
                    "the frozen Enterprise settings refer to content that is no longer fetchable and no data-plane pod holds it; data-plane pods keep the last published snapshot{serving_note}"
                ),
                prog_gen,
            )
        } else if !conflicted.is_empty() && conflicted.len() == found.len() {
            cond(
                PROGRAMMED,
                false,
                "Pending",
                "not applied: conflicted",
                prog_gen,
            )
        } else if serving_generation.is_none() {
            cond(
                PROGRAMMED,
                false,
                "Pending",
                "no valid generation to serve",
                generation,
            )
        } else if let Some(first) = issues.iter().min_by_key(|i| issue_rank(i.reason)) {
            // Every field without effect is named, also next to another problem.
            let fields: String = issues
                .iter()
                .filter(|i| i.reason == "FieldUnsupported" && i.message != first.message)
                .map(|i| format!("; {}", i.message))
                .collect();
            cond(
                PROGRAMMED,
                false,
                first.reason,
                format!("{}{fields}{serving_note}", first.message),
                prog_gen,
            )
        } else {
            match contributions.filter(|c| !c.is_empty()) {
                None => {
                    let msg = if anc.kind.as_deref() != Some("Gateway") {
                        "the route is not attached to a Gateway (no accepted parent)".to_owned()
                    } else {
                        "no effective policy for this ancestor yet".to_owned()
                    };
                    cond(PROGRAMMED, false, "Pending", msg, prog_gen)
                }
                Some(c) => match (input.delivery)(anc, c) {
                    DeliveryState::Programmed { message } => {
                        let message = if serving_note.is_empty() {
                            message
                        } else {
                            format!("serving generation {prog_gen}; {message}")
                        };
                        cond(PROGRAMMED, true, "Programmed", message, prog_gen)
                    }
                    DeliveryState::Pending { message } => cond(
                        PROGRAMMED,
                        false,
                        "Pending",
                        format!("{message}{serving_note}"),
                        prog_gen,
                    ),
                    DeliveryState::ApplyFailed { message } => cond(
                        PROGRAMMED,
                        false,
                        "ApplyFailed",
                        format!("{message}{serving_note}"),
                        prog_gen,
                    ),
                    DeliveryState::NoDataPlane => cond(
                        PROGRAMMED,
                        false,
                        "NoDataPlane",
                        format!("no data-plane pod{serving_note}"),
                        prog_gen,
                    ),
                },
            }
        };
        let old = p
            .status
            .as_ref()
            .and_then(|s| s.ancestors.iter().find(|a| a.ancestor_ref == *anc))
            .map(|a| a.conditions.clone())
            .unwrap_or_default();
        let licensed = res
            .and_then(|r| r.licensed.as_ref())
            .map(|(ok, reason, msg)| cond(LICENSED, *ok, reason, msg.clone(), generation));
        let fail_mode = input
            .plan
            .fail_mode
            .get(&p.key)
            .filter(|_| anc.kind.as_deref() == Some("Gateway"))
            .and_then(|m| m.get(&(anc.namespace.clone().unwrap_or_default(), anc.name.clone())))
            .filter(|m| !m.is_empty())
            .map(|m| {
                cond(
                    GATEWAY_FAIL_MODE,
                    false,
                    crate::failopen::REASON,
                    m.join("; "),
                    prog_gen,
                )
            });
        let client_ip = input
            .client_ip
            .conditions
            .get(&p.key)
            .and_then(|m| m.get(anc))
            .map(|m| {
                cond(
                    CLIENT_IP,
                    false,
                    crate::clientip::REASON,
                    m.clone(),
                    prog_gen,
                )
            });
        let route_policies = input
            .plan
            .merge_fallbacks
            .get(&p.key)
            .and_then(|m| m.get(anc))
            .filter(|m| !m.is_empty())
            .map(|m| {
                let more = m.len().saturating_sub(MAX_FALLBACK_ROUTES);
                let mut msg = m
                    .iter()
                    .take(MAX_FALLBACK_ROUTES)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ");
                if more > 0 {
                    msg.push_str(&format!(" (and {more} more routes)"));
                }
                cond(ROUTE_POLICIES, false, TENANT_MERGE_FAILED, msg, prog_gen)
            });
        let conditions = [
            Some(accepted),
            Some(resolved),
            Some(programmed),
            licensed,
            packs_cond.clone(),
            fail_mode,
            client_ip,
            route_policies,
        ]
        .into_iter()
        .flatten()
        .map(|mut c| {
            c.last_transition_time = old
                .iter()
                .find(|o| o.r#type == c.r#type && o.status == c.status && o.reason == c.reason)
                .map(|o| o.last_transition_time.clone())
                .unwrap_or_else(|| input.now.clone());
            c
        })
        .collect();
        ancestors.push(PolicyAncestorStatus {
            ancestor_ref: anc.clone(),
            controller_name: input.controller_name.to_owned(),
            conditions,
        });
    }
    if let Some(r) = res {
        if let Resolution::Invalid { diagnostics } = &r.current {
            warnings.extend(diagnostics.iter().map(ToString::to_string));
        }
        if let Some(s) = &r.serving {
            warnings.extend(s.warnings.iter().map(ToString::to_string));
        }
    }
    warnings.extend(input.plan.warnings.get(&p.key).cloned().unwrap_or_default());
    warnings.extend(
        input
            .client_ip
            .warnings
            .get(&p.key)
            .cloned()
            .unwrap_or_default(),
    );
    let mut seen = BTreeSet::new();
    warnings.retain(|w| seen.insert(w.clone()));
    let warnings: Vec<String> = warnings
        .into_iter()
        .take(MAX_WARNINGS)
        .map(|w| truncate(w, 256))
        .collect();
    FastWafPolicyStatus {
        ancestors,
        openapi: res
            .and_then(|r| r.serving.as_ref())
            .map(|s| s.openapi.clone())
            .unwrap_or_default(),
        virtual_patch_packs: serving.map(|s| s.packs.clone()).unwrap_or_default(),
        warnings,
    }
}

fn packs_condition(packs: &[crate::crd::VirtualPatchPackStatus], generation: i64) -> Condition {
    if packs.is_empty() {
        return cond(
            VIRTUAL_PATCH_PACKS,
            true,
            "AllDisabled",
            "no pack applies: referenced and installed packs are turned off (virtualPatchOverrides.disabledPacks, virtualPatchDefaults: false)",
            generation,
        );
    }
    let describe = |p: &crate::crd::VirtualPatchPackStatus| {
        let mut s = format!("{} {} ({} rules", p.pack, p.version, p.rules);
        if p.disabled_rules > 0 {
            s.push_str(&format!(", {} turned off", p.disabled_rules));
        }
        s.push(')');
        s
    };
    let of = |source: PackSourceStatus| {
        packs
            .iter()
            .filter(|p| p.source == source)
            .map(describe)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let list = [
        ("explicit", of(PackSourceStatus::Explicit)),
        ("default", of(PackSourceStatus::Default)),
    ]
    .into_iter()
    .filter(|(_, l)| !l.is_empty())
    .map(|(k, l)| format!("{k}: {l}"))
    .collect::<Vec<_>>()
    .join("; ");
    let due: i64 = packs.iter().map(|p| p.review_due).sum();
    if due > 0 {
        cond(
            VIRTUAL_PATCH_PACKS,
            true,
            "ReviewDue",
            format!(
                "{list}; {due} rules are past their reviewBy date and keep applying (update the pack)"
            ),
            generation,
        )
    } else {
        cond(VIRTUAL_PATCH_PACKS, true, "Enabled", list, generation)
    }
}

/// True when two statuses differ in anything but `lastTransitionTime`.
pub fn status_changed(old: Option<&FastWafPolicyStatus>, new: &FastWafPolicyStatus) -> bool {
    let strip = |s: &FastWafPolicyStatus| {
        let mut s = s.clone();
        for a in &mut s.ancestors {
            for c in &mut a.conditions {
                c.last_transition_time.clear();
            }
        }
        s
    };
    match old {
        None => true,
        Some(o) => strip(o) != strip(new),
    }
}

/// The reason of a condition of an ancestor, for tests and metrics.
pub fn condition<'a>(
    status: &'a FastWafPolicyStatus,
    ancestor: &ParentReference,
    t: &str,
) -> Option<&'a Condition> {
    status
        .ancestors
        .iter()
        .find(|a| a.ancestor_ref == *ancestor)
        .and_then(|a| a.conditions.iter().find(|c| c.r#type == t))
}

/// Policy state for `fastwaf_policies{state}`.
pub fn policy_state(status: &FastWafPolicyStatus) -> &'static str {
    let first = status.ancestors.first();
    let accepted = first.and_then(|a| a.conditions.iter().find(|c| c.r#type == ACCEPTED));
    match accepted.map(|c| (c.status.as_str(), c.reason.as_str())) {
        Some(("True", _)) => {
            let programmed = first
                .and_then(|a| a.conditions.iter().find(|c| c.r#type == PROGRAMMED))
                .is_some_and(|c| c.status == "True");
            if programmed { "programmed" } else { "accepted" }
        }
        Some((_, "Conflicted")) => "conflicted",
        Some((_, "TargetNotFound")) => "target_not_found",
        Some((_, "LicenseRequired")) => "license_required",
        _ => "invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::analyze;
    use crate::analyze::tests::{EG, add_route, policy, target, world_with};
    use crate::crd::PolicySettings;

    #[test]
    fn target_not_found_and_conflicted() {
        let mut w = world_with(EG);
        add_route(&mut w, "shop", "orders", &[None], true, EG);
        w.policies = vec![
            policy(
                "shop",
                "old",
                1,
                vec![target("HTTPRoute", "orders", None)],
                PolicySettings::default(),
            ),
            policy(
                "shop",
                "new",
                2,
                vec![
                    target("HTTPRoute", "orders", None),
                    target("HTTPRoute", "gone", None),
                ],
                PolicySettings::default(),
            ),
        ];
        let a = analyze(&w);
        let mut plan_ancestors = BTreeMap::new();
        for p in &w.policies {
            let mut m: BTreeMap<ParentReference, Vec<crate::analyze::TargetResult>> =
                BTreeMap::new();
            for t in &a.targets[&p.key] {
                let r = match &t.key {
                    Ok(_) => crate::plan::gateway_ref(&("infra".into(), "public".into()), None),
                    Err(_) => ParentReference {
                        name: t.target.name.clone(),
                        kind: Some("HTTPRoute".into()),
                        ..Default::default()
                    },
                };
                m.entry(r).or_default().push(t.clone());
            }
            plan_ancestors.insert(p.key.clone(), m);
        }
        let plan = crate::plan::Plan {
            ancestors: plan_ancestors,
            ..test_plan()
        };
        let resolutions = BTreeMap::new();
        let delivery = |_: &ParentReference, _: &BTreeSet<Digest>| DeliveryState::NoDataPlane;
        let input = StatusInput {
            controller_name: "c",
            analysis: &a,
            resolutions: &resolutions,
            plan: &plan,
            delivery: &delivery,
            now: "2026-12-12T00:00:00Z".into(),
            installed_packs: false,
            client_ip: &crate::clientip::ClientIpReport::default(),
        };
        let s = policy_status(&w.policies[1], &input);
        let gw = crate::plan::gateway_ref(&("infra".into(), "public".into()), None);
        assert_eq!(condition(&s, &gw, ACCEPTED).unwrap().reason, "Conflicted");
        let gone = ParentReference {
            name: "gone".into(),
            kind: Some("HTTPRoute".into()),
            ..Default::default()
        };
        assert_eq!(
            condition(&s, &gone, ACCEPTED).unwrap().reason,
            "TargetNotFound"
        );
        assert_eq!(policy_state(&s), "target_not_found");
        let old = policy_status(&w.policies[0], &input);
        assert_eq!(condition(&old, &gw, ACCEPTED).unwrap().reason, "Accepted");
        assert_eq!(condition(&old, &gw, PROGRAMMED).unwrap().reason, "Pending");
        assert!(!status_changed(Some(&old), &old));
        assert!(condition(&old, &gw, CLIENT_IP).is_none());

        let mut report = crate::clientip::ClientIpReport::default();
        report
            .conditions
            .entry(w.policies[0].key.clone())
            .or_default()
            .insert(
                gw.clone(),
                "requests through httproute/shop/orders ...".into(),
            );
        report.warnings.insert(
            w.policies[0].key.clone(),
            vec!["clientIp.sharedPeer: binding httproute/shop/orders".into()],
        );
        let with_hint = StatusInput {
            client_ip: &report,
            ..input
        };
        let hinted = policy_status(&w.policies[0], &with_hint);
        let c = condition(&hinted, &gw, CLIENT_IP).expect("ClientIP condition");
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", crate::clientip::REASON)
        );
        assert!(
            hinted
                .warnings
                .iter()
                .any(|w| w.starts_with(crate::clientip::WARNING_CODE))
        );
        assert!(CONDITION_TYPES.contains(&CLIENT_IP));
        assert!(condition(&policy_status(&w.policies[1], &with_hint), &gw, CLIENT_IP).is_none());
    }

    fn test_plan() -> crate::plan::Plan {
        crate::plan::Plan::empty()
    }
}
