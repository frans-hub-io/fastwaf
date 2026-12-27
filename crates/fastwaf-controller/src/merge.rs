//! GEP-713 hierarchical merge (contract §6.4, ADR-18).
//!
//! For a route rule R of route Rt attached to listener L of Gateway G:
//!
//! ```text
//! effective = builtin ⊕ G.defaults ⊕ L.defaults ⊕ Rt.defaults ⊕ R.defaults
//!                     ⊕ R.overrides ⊕ Rt.overrides ⊕ L.overrides ⊕ G.overrides   (right side wins)
//! ```
//!
//! [`merge_chain`] takes the layers in that order (builtin defaults are applied later, by
//! [`crate::lower`]). Field rules:
//!
//! | Field kind | Rule |
//! |---|---|
//! | scalars (including `virtualPatchDefaults`) | replace |
//! | objects (`blockResponse`, `bodyLimits`, `limits`, `normalization`, `signatures`, `openapi.violationScores`, `timeouts`, `audit`, `responseInspection`, `protocols`, `ipReputation`, `geo`, `ddosProtection`, `virtualPatchOverrides`, `payloadCapture`) | deep merge field by field |
//! | `openapi.sources` | the whole list is replaced |
//! | `staticRules` (`name`), `virtualPatches` (`id`), `virtualPatchRefs` (`pack`), `rateLimits` (`name`), `responseInspection.dlp.rules` (`name`), `geo.rules` (`name`), `webhooks.endpoints` (`name`), `pageScripts.scripts` (`name`), `protocols.ai.mcp.toolRules` (`name`), `protocols.ai.llm.tokenBudgets` (`name`), `signatures.ruleSetRefs` and `ipReputation.ruleSetRefs` (the reference) | concatenated; a later layer replaces an item with the same key in place |
//! | `loginProtection.endpoints`, `botProtection.rules` (`name`) | as above, but items of `overrides` come first: the first match decides |
//! | `enabled` of a protection | replace; a block in `overrides` without it counts as `true` |
//! | `virtualPatchOverrides.disabledPacks`, `virtualPatchOverrides.disabledRules`, `virtualPatchOverrides.enforcedPacks` | replaced as a whole (a later layer wins, so Gateway `overrides` decide them for every route) |
//! | `exclusions` | concatenated, keyed by (attachment level, position): `overrides[i]` of a level replaces `defaults[i]` of the same level |
//! | `signatures.disabledRules`, `payloadCapture.neverFields` | union |
//! | `signatures.families`, `openapi.violationActions`, `ipReputation.categories`, `protocols.graphql.fieldCosts` | key-wise replace |

//!
//! # Merge-code version
//!
//! [`MERGE_CODE_VERSION`] names the behaviour of the code that turns policies into effective
//! policies: attachment and chain building ([`crate::plan`], [`crate::analyze`]), this merge,
//! lowering ([`crate::lower`]) and the IR defaults it fills in. A reader that recomputes
//! effective settings with its own copy of this code (the Enterprise console) compares its
//! version with the one the controller publishes in the entitlement summary
//! ([`crate::summary`]) and refuses to show effective settings when they differ.
//!
//! It is a decimal counter, not the crate version: a controller release that leaves the
//! behaviour alone keeps it, so a console built on an earlier patch release still matches.
//! The test `merge_code_version` (`crates/fastwaf-controller/tests/merge_code_version.rs`)
//! runs a fixed corpus through the offline reconcile and compares a digest of the effective
//! policies with `tests/data/merge-code/golden.json`. When the output changes, the test fails
//! until the counter is incremented here and the golden file is regenerated with
//! `FASTWAF_UPDATE_MERGE_CODE=1 cargo test -p fastwaf-controller --test merge_code_version`;
//! regeneration refuses to record a changed output under an unchanged counter unless the corpus
//! itself changed.

use std::collections::BTreeMap;

use fastwaf_ir::Level;

use crate::crd::{
    AccessControlSpec, AiTrafficSpec, ApiDiscoverySpec, AuditSpec, BlockResponseSpec,
    BodyLimitsSpec, BotChallengeSpec, BotProtectionSpec, CsrfSpec, DdosProtectionSpec,
    DecompressionSpec, DlpSpec, ExclusionSpec, FileScanSpec, GeoSpec, GraphQlSpec, GrpcSpec,
    IpReputationSpec, JsonLimitsSpec, LeaksSpec, LimitsSpec, LlmSpec, LoginProtectionSpec, McpSpec,
    MultipartLimitsSpec, NormalizationSpec, OpenApiSpec, PageScriptsSpec, PayloadCaptureSpec,
    PolicySettings, ProtocolsSpec, ResponseInspectionSpec, ResponseValidationSpec,
    SecurityHeadersSpec, SignaturesSpec, TimeoutsSpec, TlsFingerprintSpec, ViolationScoresSpec,
    VirtualPatchOverridesSpec, WebSocketSpec, WebhooksSpec,
};

/// Version of the merge and lowering behaviour (see the module docs); incremented whenever the
/// effective policies computed from the same input change.
pub const MERGE_CODE_VERSION: &str = "6";

/// One layer of the merge chain.
#[derive(Clone, Copy, Debug)]
pub struct Layer<'a> {
    /// Attachment level of the contributing policy.
    pub level: Level,
    /// Its `defaults` or `overrides`.
    pub settings: &'a PolicySettings,
    /// They are `overrides`.
    pub overrides: bool,
}

/// Merges layers left to right (the right side wins) per the table in the module docs.
pub fn merge_chain(layers: &[Layer<'_>]) -> PolicySettings {
    let mut out = PolicySettings::default();
    let mut exclusions: Vec<((Level, usize), ExclusionSpec)> = Vec::new();
    for layer in layers {
        merge_into(&mut out, layer.settings, layer.overrides);
        if let Some(list) = &layer.settings.exclusions {
            for (i, e) in list.iter().enumerate() {
                let key = (layer.level, i);
                match exclusions.iter_mut().find(|(k, _)| *k == key) {
                    Some(slot) => slot.1 = e.clone(),
                    None => exclusions.push((key, e.clone())),
                }
            }
        }
    }
    out.exclusions =
        (!exclusions.is_empty()).then(|| exclusions.into_iter().map(|(_, e)| e).collect());
    out
}

fn set<T: Clone>(dst: &mut Option<T>, src: &Option<T>) {
    if let Some(v) = src {
        *dst = Some(v.clone());
    }
}

fn deep<T: Default, F: FnOnce(&mut T, &T)>(dst: &mut Option<T>, src: &Option<T>, f: F) {
    if let Some(s) = src {
        f(dst.get_or_insert_with(T::default), s);
    }
}

fn keyed<T: Clone, K: PartialEq>(
    dst: &mut Option<Vec<T>>,
    src: &Option<Vec<T>>,
    key: impl Fn(&T) -> K,
) {
    let Some(items) = src else {
        return;
    };
    let list = dst.get_or_insert_with(Vec::new);
    for item in items {
        let k = key(item);
        match list.iter_mut().find(|x| key(x) == k) {
            Some(slot) => *slot = item.clone(),
            None => list.push(item.clone()),
        }
    }
}

/// [`keyed`] for a list whose first match decides: items of `overrides` go before the others, or
/// a policy below could put an item of its own in front of them.
fn ordered<T: Clone, K: PartialEq>(
    dst: &mut Option<Vec<T>>,
    src: &Option<Vec<T>>,
    overrides: bool,
    key: impl Fn(&T) -> K,
) {
    let (true, Some(items)) = (overrides, src) else {
        return keyed(dst, src, key);
    };
    let mut list = items.clone();
    let rest = dst.take().unwrap_or_default();
    list.extend(
        rest.into_iter()
            .filter(|x| !items.iter().any(|i| key(i) == key(x))),
    );
    *dst = Some(list);
}

/// `enabled` of a block. A block in `overrides` is on unless it says otherwise: a policy below
/// cannot turn it off.
fn switch(dst: &mut Option<bool>, src: &Option<bool>, overrides: bool) {
    set(dst, &src.or(overrides.then_some(true)));
}

/// Merges `src` over `dst` (everything except `exclusions`, which [`merge_chain`] handles).
fn merge_into(dst: &mut PolicySettings, src: &PolicySettings, overrides: bool) {
    set(&mut dst.mode, &src.mode);
    set(&mut dst.shadow, &src.shadow);
    set(&mut dst.failure_mode, &src.failure_mode);
    deep(&mut dst.block_response, &src.block_response, block_response);
    deep(&mut dst.body_limits, &src.body_limits, body_limits);
    deep(&mut dst.limits, &src.limits, limits);
    deep(
        &mut dst.normalization,
        &src.normalization,
        |d: &mut NormalizationSpec, s| set(&mut d.strict, &s.strict),
    );
    deep(&mut dst.signatures, &src.signatures, |d, s| {
        signatures(d, s, overrides)
    });
    deep(&mut dst.openapi, &src.openapi, openapi);
    keyed(&mut dst.static_rules, &src.static_rules, |r| r.name.clone());
    keyed(&mut dst.virtual_patches, &src.virtual_patches, |p| {
        p.id.clone()
    });
    keyed(&mut dst.virtual_patch_refs, &src.virtual_patch_refs, |r| {
        r.name.clone()
    });
    deep(
        &mut dst.virtual_patch_overrides,
        &src.virtual_patch_overrides,
        |d: &mut VirtualPatchOverridesSpec, s| {
            set(&mut d.disabled_packs, &s.disabled_packs);
            set(&mut d.disabled_rules, &s.disabled_rules);
            set(&mut d.enforced_packs, &s.enforced_packs);
        },
    );
    set(&mut dst.virtual_patch_defaults, &src.virtual_patch_defaults);
    keyed(&mut dst.rate_limits, &src.rate_limits, |r| r.name.clone());
    deep(
        &mut dst.timeouts,
        &src.timeouts,
        |d: &mut TimeoutsSpec, s| {
            set(&mut d.message_timeout, &s.message_timeout);
            set(&mut d.request_cpu_budget, &s.request_cpu_budget);
        },
    );
    deep(&mut dst.audit, &src.audit, |d: &mut AuditSpec, s| {
        set(&mut d.allow_sample_permille, &s.allow_sample_permille)
    });
    deep(
        &mut dst.response_inspection,
        &src.response_inspection,
        |d, s| response_inspection(d, s, overrides),
    );
    deep(&mut dst.protocols, &src.protocols, |d, s| {
        protocols(d, s, overrides)
    });
    deep(
        &mut dst.ip_reputation,
        &src.ip_reputation,
        |d: &mut IpReputationSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            keyed(&mut d.rule_set_refs, &s.rule_set_refs, |r| r.clone());
            by_key(&mut d.categories, &s.categories);
        },
    );
    deep(&mut dst.geo, &src.geo, |d: &mut GeoSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        keyed(&mut d.rules, &s.rules, |r| r.name.clone());
    });
    deep(
        &mut dst.tls_fingerprint,
        &src.tls_fingerprint,
        |d: &mut TlsFingerprintSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            keyed(&mut d.rules, &s.rules, |r| r.name.clone());
        },
    );
    deep(
        &mut dst.login_protection,
        &src.login_protection,
        |d: &mut LoginProtectionSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            ordered(&mut d.endpoints, &s.endpoints, overrides, |e| {
                e.name.clone()
            });
            set(&mut d.per_client, &s.per_client);
            set(&mut d.per_account, &s.per_account);
            set(&mut d.per_endpoint, &s.per_endpoint);
        },
    );
    deep(
        &mut dst.webhooks,
        &src.webhooks,
        |d: &mut WebhooksSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            keyed(&mut d.endpoints, &s.endpoints, |e| e.name.clone());
        },
    );
    deep(
        &mut dst.page_scripts,
        &src.page_scripts,
        |d: &mut PageScriptsSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(&mut d.pages, &s.pages);
            keyed(&mut d.scripts, &s.scripts, |e| e.name.clone());
            set(&mut d.require_integrity, &s.require_integrity);
            set(&mut d.action, &s.action);
        },
    );
    deep(
        &mut dst.api_discovery,
        &src.api_discovery,
        |d: &mut ApiDiscoverySpec, s| switch(&mut d.enabled, &s.enabled, overrides),
    );
    deep(
        &mut dst.file_scan,
        &src.file_scan,
        |d: &mut FileScanSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(&mut d.action, &s.action);
        },
    );
    set(&mut dst.caller_identity, &src.caller_identity);
    deep(
        &mut dst.access_control,
        &src.access_control,
        |d: &mut AccessControlSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            keyed(&mut d.rules, &s.rules, |r| r.name.clone());
            set(&mut d.enumeration, &s.enumeration);
        },
    );
    deep(&mut dst.csrf, &src.csrf, |d: &mut CsrfSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        set(&mut d.trusted_origins, &s.trusted_origins);
        set(&mut d.exempt_paths, &s.exempt_paths);
        set(&mut d.action, &s.action);
    });
    deep(
        &mut dst.security_headers,
        &src.security_headers,
        |d: &mut SecurityHeadersSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(
                &mut d.strict_transport_security,
                &s.strict_transport_security,
            );
            set(&mut d.content_security_policy, &s.content_security_policy);
            set(
                &mut d.content_security_policy_report_only,
                &s.content_security_policy_report_only,
            );
            set(&mut d.no_sniff, &s.no_sniff);
            set(&mut d.frame_options, &s.frame_options);
            set(&mut d.referrer_policy, &s.referrer_policy);
            set(&mut d.permissions_policy, &s.permissions_policy);
            set(&mut d.remove, &s.remove);
            set(&mut d.replace, &s.replace);
        },
    );
    deep(
        &mut dst.bot_protection,
        &src.bot_protection,
        |d: &mut BotProtectionSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            deep(
                &mut d.challenge,
                &s.challenge,
                |d: &mut BotChallengeSpec, s| {
                    set(&mut d.difficulty, &s.difficulty);
                    set(&mut d.validity, &s.validity);
                },
            );
            ordered(&mut d.rules, &s.rules, overrides, |r| r.name.clone());
        },
    );
    deep(
        &mut dst.ddos_protection,
        &src.ddos_protection,
        |d: &mut DdosProtectionSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(&mut d.mode, &s.mode);
            set(&mut d.min_requests_per_second, &s.min_requests_per_second);
            set(&mut d.rate_percent, &s.rate_percent);
            set(&mut d.latency_percent, &s.latency_percent);
            set(&mut d.learning_seconds, &s.learning_seconds);
            set(&mut d.retry_after_seconds, &s.retry_after_seconds);
        },
    );
    deep(
        &mut dst.payload_capture,
        &src.payload_capture,
        |d: &mut PayloadCaptureSpec, s| {
            set(&mut d.enabled, &s.enabled);
            set(&mut d.max_bytes, &s.max_bytes);
            set(&mut d.max_snippets, &s.max_snippets);
            set(&mut d.key_id, &s.key_id);
            if let Some(extra) = &s.never_fields {
                let list = d.never_fields.get_or_insert_with(Vec::new);
                for f in extra {
                    if !list.contains(f) {
                        list.push(f.clone());
                    }
                }
            }
        },
    );
}

fn by_key<T: Clone>(dst: &mut Option<BTreeMap<String, T>>, src: &Option<BTreeMap<String, T>>) {
    if let Some(s) = src {
        let m = dst.get_or_insert_with(BTreeMap::new);
        m.extend(s.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
}

fn response_inspection(
    d: &mut ResponseInspectionSpec,
    s: &ResponseInspectionSpec,
    overrides: bool,
) {
    set(&mut d.body_mode, &s.body_mode);
    set(&mut d.max_body_bytes, &s.max_body_bytes);
    set(&mut d.oversize_action, &s.oversize_action);
    set(&mut d.content_types, &s.content_types);
    set(&mut d.max_ratio, &s.max_ratio);
    deep(
        &mut d.validation,
        &s.validation,
        |d: &mut ResponseValidationSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(&mut d.undocumented_status, &s.undocumented_status);
            set(&mut d.content_type, &s.content_type);
            set(&mut d.body, &s.body);
        },
    );
    deep(&mut d.dlp, &s.dlp, |d: &mut DlpSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        keyed(&mut d.rules, &s.rules, |r| r.name.clone());
        deep(&mut d.leaks, &s.leaks, |d: &mut LeaksSpec, s| {
            set(&mut d.stack_traces, &s.stack_traces);
            set(&mut d.database_errors, &s.database_errors);
            set(&mut d.any_status, &s.any_status);
            set(&mut d.action, &s.action);
        });
    });
}

fn protocols(d: &mut ProtocolsSpec, s: &ProtocolsSpec, overrides: bool) {
    deep(&mut d.graphql, &s.graphql, |d: &mut GraphQlSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        set(&mut d.paths, &s.paths);
        set(&mut d.schema_ref, &s.schema_ref);
        set(&mut d.max_depth, &s.max_depth);
        set(&mut d.max_cost, &s.max_cost);
        set(&mut d.max_aliases, &s.max_aliases);
        set(&mut d.max_batch, &s.max_batch);
        set(&mut d.max_tokens, &s.max_tokens);
        set(&mut d.default_list_size, &s.default_list_size);
        by_key(&mut d.field_costs, &s.field_costs);
        set(&mut d.introspection, &s.introspection);
        set(&mut d.persisted_queries, &s.persisted_queries);
        set(&mut d.unknown_field, &s.unknown_field);
    });
    deep(&mut d.grpc, &s.grpc, |d: &mut GrpcSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        set(&mut d.descriptor_set_ref, &s.descriptor_set_ref);
        set(&mut d.max_depth, &s.max_depth);
        set(&mut d.max_message_bytes, &s.max_message_bytes);
        set(&mut d.max_messages, &s.max_messages);
        set(&mut d.max_fields, &s.max_fields);
        set(&mut d.unknown_method, &s.unknown_method);
        set(&mut d.unknown_field, &s.unknown_field);
    });
    deep(
        &mut d.websocket,
        &s.websocket,
        |d: &mut WebSocketSpec, s| {
            switch(&mut d.enabled, &s.enabled, overrides);
            set(&mut d.max_message_bytes, &s.max_message_bytes);
            set(&mut d.max_messages_per_second, &s.max_messages_per_second);
            set(&mut d.binary, &s.binary);
            set(&mut d.to_client, &s.to_client);
            set(&mut d.require_json, &s.require_json);
        },
    );
    deep(&mut d.ai, &s.ai, |d: &mut AiTrafficSpec, s| {
        switch(&mut d.enabled, &s.enabled, overrides);
        deep(&mut d.mcp, &s.mcp, |d: &mut McpSpec, s| {
            set(&mut d.paths, &s.paths);
            set(&mut d.methods, &s.methods);
            set(&mut d.tools, &s.tools);
            set(&mut d.max_body_bytes, &s.max_body_bytes);
            set(&mut d.max_batch, &s.max_batch);
            set(&mut d.max_argument_bytes, &s.max_argument_bytes);
            set(&mut d.min_protocol_version, &s.min_protocol_version);
            keyed(&mut d.tool_rules, &s.tool_rules, |r| r.name.clone());
        });
        deep(&mut d.llm, &s.llm, |d: &mut LlmSpec, s| {
            set(&mut d.paths, &s.paths);
            set(&mut d.models, &s.models);
            set(&mut d.max_body_bytes, &s.max_body_bytes);
            set(&mut d.max_messages, &s.max_messages);
            set(&mut d.max_prompt_chars, &s.max_prompt_chars);
            set(&mut d.max_output_tokens, &s.max_output_tokens);
            keyed(&mut d.token_budgets, &s.token_budgets, |b| b.name.clone());
        });
        set(&mut d.prompt_injection, &s.prompt_injection);
    });
}

fn block_response(d: &mut BlockResponseSpec, s: &BlockResponseSpec) {
    set(&mut d.status, &s.status);
    set(&mut d.content_type, &s.content_type);
    set(&mut d.body, &s.body);
}

fn body_limits(d: &mut BodyLimitsSpec, s: &BodyLimitsSpec) {
    set(&mut d.max_body_bytes, &s.max_body_bytes);
    set(&mut d.body_mode, &s.body_mode);
    set(&mut d.oversize_action, &s.oversize_action);
    set(&mut d.oversize_comment, &s.oversize_comment);
    set(&mut d.allowed_content_types, &s.allowed_content_types);
    deep(
        &mut d.decompression,
        &s.decompression,
        |d: &mut DecompressionSpec, s| {
            set(&mut d.mode, &s.mode);
            set(&mut d.max_bytes, &s.max_bytes);
            set(&mut d.max_ratio, &s.max_ratio);
        },
    );
}

fn limits(d: &mut LimitsSpec, s: &LimitsSpec) {
    set(&mut d.max_headers, &s.max_headers);
    set(&mut d.max_header_bytes, &s.max_header_bytes);
    set(&mut d.max_total_header_bytes, &s.max_total_header_bytes);
    set(&mut d.max_args, &s.max_args);
    deep(&mut d.json, &s.json, |d: &mut JsonLimitsSpec, s| {
        set(&mut d.max_depth, &s.max_depth);
        set(&mut d.max_keys_per_object, &s.max_keys_per_object);
        set(&mut d.max_array_length, &s.max_array_length);
        set(&mut d.max_string_bytes, &s.max_string_bytes);
        set(&mut d.case_variant_keys, &s.case_variant_keys);
    });
    deep(
        &mut d.multipart,
        &s.multipart,
        |d: &mut MultipartLimitsSpec, s| {
            set(&mut d.max_parts, &s.max_parts);
            set(&mut d.max_part_header_bytes, &s.max_part_header_bytes);
            set(&mut d.max_filename_bytes, &s.max_filename_bytes);
        },
    );
}

fn signatures(d: &mut SignaturesSpec, s: &SignaturesSpec, overrides: bool) {
    switch(&mut d.enabled, &s.enabled, overrides);
    set(&mut d.rule_set, &s.rule_set);
    keyed(&mut d.rule_set_refs, &s.rule_set_refs, |r| r.clone());
    set(&mut d.detection_paranoia, &s.detection_paranoia);
    set(&mut d.blocking_paranoia, &s.blocking_paranoia);
    set(&mut d.inbound_threshold, &s.inbound_threshold);
    set(&mut d.early_blocking, &s.early_blocking);
    set(&mut d.type_aware, &s.type_aware);
    set(&mut d.inspect_vendor_cookies, &s.inspect_vendor_cookies);
    if let Some(f) = &s.families {
        let m: &mut BTreeMap<String, bool> = d.families.get_or_insert_with(BTreeMap::new);
        for (k, v) in f {
            m.insert(k.clone(), *v);
        }
    }
    if let Some(r) = &s.disabled_rules {
        let list = d.disabled_rules.get_or_insert_with(Vec::new);
        for id in r {
            if !list.contains(id) {
                list.push(id.clone());
            }
        }
    }
}

fn openapi(d: &mut OpenApiSpec, s: &OpenApiSpec) {
    set(&mut d.sources, &s.sources);
    deep(
        &mut d.violation_scores,
        &s.violation_scores,
        |d: &mut ViolationScoresSpec, s| {
            set(&mut d.undefined_endpoint, &s.undefined_endpoint);
            set(&mut d.undefined_parameter, &s.undefined_parameter);
            set(&mut d.type_mismatch, &s.type_mismatch);
            set(&mut d.required_missing, &s.required_missing);
            set(&mut d.body_schema, &s.body_schema);
            set(&mut d.content_type, &s.content_type);
            set(&mut d.auth_missing, &s.auth_missing);
        },
    );
    if let Some(a) = &s.violation_actions {
        let m = d.violation_actions.get_or_insert_with(BTreeMap::new);
        for (k, v) in a {
            m.insert(k.clone(), v.clone());
        }
    }
}

/// The attachment levels in merge order for a chain over the given levels: every `defaults`
/// from the least to the most specific, then every `overrides` back out.
pub fn chain_order<T: Copy>(levels: &[(Level, T, T)]) -> Vec<(Level, T)> {
    let mut sorted: Vec<&(Level, T, T)> = levels.iter().collect();
    sorted.sort_by_key(|(l, _, _)| *l);
    let mut out: Vec<(Level, T)> = sorted.iter().map(|(l, d, _)| (*l, *d)).collect();
    out.extend(sorted.iter().rev().map(|(l, _, o)| (*l, *o)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{
        ExclusionSpec, FailureModeSpec, ModeSpec, ObjectRef, OpenApiSourceSpec, Quantity,
        StaticActionSpec, StaticRuleSpec,
    };

    fn s() -> PolicySettings {
        PolicySettings::default()
    }

    fn chain(layers: &[(Level, PolicySettings)]) -> PolicySettings {
        let l: Vec<Layer<'_>> = layers
            .iter()
            .map(|(level, settings)| Layer {
                level: *level,
                settings,
                overrides: false,
            })
            .collect();
        merge_chain(&l)
    }

    fn rule(name: &str, comment: &str) -> StaticRuleSpec {
        StaticRuleSpec {
            name: name.into(),
            action: StaticActionSpec::Deny,
            comment: comment.into(),
            ..Default::default()
        }
    }

    #[test]
    fn scalar_replace_table() {
        type Case = (
            Option<ModeSpec>,
            Option<ModeSpec>,
            Option<ModeSpec>,
            Option<ModeSpec>,
        );
        let cases: Vec<Case> = vec![
            (None, None, None, None),
            (Some(ModeSpec::Monitor), None, None, Some(ModeSpec::Monitor)),
            (
                Some(ModeSpec::Monitor),
                Some(ModeSpec::Strict),
                None,
                Some(ModeSpec::Strict),
            ),
            (
                Some(ModeSpec::Monitor),
                Some(ModeSpec::Strict),
                Some(ModeSpec::EnforceKnown),
                Some(ModeSpec::EnforceKnown),
            ),
            (None, Some(ModeSpec::Strict), None, Some(ModeSpec::Strict)),
        ];
        for (g, r, o, want) in cases {
            let got = chain(&[
                (Level::Gateway, PolicySettings { mode: g, ..s() }),
                (Level::Route, PolicySettings { mode: r, ..s() }),
                (Level::Gateway, PolicySettings { mode: o, ..s() }),
            ]);
            assert_eq!(got.mode, want, "{g:?} {r:?} {o:?}");
        }
    }

    #[test]
    fn virtual_patch_defaults_replace_per_level() {
        let d = |v: Option<bool>| PolicySettings {
            virtual_patch_defaults: v,
            ..s()
        };
        let got = chain(&[
            (Level::Gateway, d(Some(true))),
            (Level::Route, d(Some(false))),
        ]);
        assert_eq!(got.virtual_patch_defaults, Some(false));
        let got = chain(&[(Level::Gateway, d(Some(false))), (Level::Route, d(None))]);
        assert_eq!(got.virtual_patch_defaults, Some(false));
        let got = chain(&[
            (Level::Route, d(Some(false))),
            (Level::Gateway, d(Some(true))),
        ]);
        assert_eq!(
            got.virtual_patch_defaults,
            Some(true),
            "Gateway overrides win"
        );
    }

    #[test]
    fn full_order_gateway_overrides_win_route_defaults_lose() {
        let levels = [
            (Level::Gateway, ("G.d", "G.o")),
            (Level::Listener, ("L.d", "L.o")),
            (Level::Route, ("Rt.d", "Rt.o")),
            (Level::RouteRule, ("R.d", "R.o")),
        ];
        let tuples: Vec<(Level, &str, &str)> =
            levels.iter().map(|(l, (d, o))| (*l, *d, *o)).collect();
        let order: Vec<&str> = chain_order(&tuples).into_iter().map(|(_, n)| n).collect();
        assert_eq!(
            order,
            ["G.d", "L.d", "Rt.d", "R.d", "R.o", "Rt.o", "L.o", "G.o"]
        );
    }

    #[test]
    fn objects_deep_merge() {
        let g = PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                max_body_bytes: Some(Quantity::Str("2Mi".into())),
                decompression: Some(DecompressionSpec {
                    max_ratio: Some(50),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            failure_mode: Some(FailureModeSpec::FailOpen),
            ..s()
        };
        let r = PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                oversize_action: Some(crate::crd::OversizeActionSpec::Block),
                decompression: Some(DecompressionSpec {
                    max_bytes: Some(Quantity::Int(1024)),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::Route, r)]);
        let b = m.body_limits.unwrap();
        assert_eq!(b.max_body_bytes, Some(Quantity::Str("2Mi".into())));
        assert_eq!(
            b.oversize_action,
            Some(crate::crd::OversizeActionSpec::Block)
        );
        let d = b.decompression.unwrap();
        assert_eq!(d.max_ratio, Some(50));
        assert_eq!(d.max_bytes, Some(Quantity::Int(1024)));
        assert_eq!(m.failure_mode, Some(FailureModeSpec::FailOpen));
    }

    #[test]
    fn content_types_replace_and_case_variant_keys_merge() {
        let g = PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                allowed_content_types: Some(vec!["text/*".into(), "application/json".into()]),
                ..Default::default()
            }),
            limits: Some(LimitsSpec {
                json: Some(JsonLimitsSpec {
                    max_depth: Some(8),
                    case_variant_keys: Some(crate::crd::CaseVariantKeysSpec::Score),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..s()
        };
        let r = PolicySettings {
            body_limits: Some(BodyLimitsSpec {
                allowed_content_types: Some(vec!["application/*+json".into()]),
                ..Default::default()
            }),
            limits: Some(LimitsSpec {
                json: Some(JsonLimitsSpec {
                    case_variant_keys: Some(crate::crd::CaseVariantKeysSpec::Reject),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::Route, r)]);
        assert_eq!(
            m.body_limits.unwrap().allowed_content_types,
            Some(vec!["application/*+json".to_owned()])
        );
        let j = m.limits.unwrap().json.unwrap();
        assert_eq!(j.max_depth, Some(8));
        assert_eq!(
            j.case_variant_keys,
            Some(crate::crd::CaseVariantKeysSpec::Reject)
        );
    }

    #[test]
    fn openapi_sources_replace_whole_list() {
        let src = |n: &str| OpenApiSourceSpec {
            name: n.into(),
            inline: Some("{}".into()),
            ..Default::default()
        };
        let g = PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![src("a"), src("b")]),
                violation_scores: Some(ViolationScoresSpec {
                    body_schema: Some(9),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..s()
        };
        let r = PolicySettings {
            openapi: Some(OpenApiSpec {
                sources: Some(vec![src("c")]),
                ..Default::default()
            }),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::Route, r)])
            .openapi
            .unwrap();
        let names: Vec<String> = m.sources.unwrap().into_iter().map(|x| x.name).collect();
        assert_eq!(names, ["c"]);
        assert_eq!(m.violation_scores.unwrap().body_schema, Some(9));
    }

    #[test]
    fn keyed_lists_concatenate_and_replace_in_place() {
        let g = PolicySettings {
            static_rules: Some(vec![rule("a", "g"), rule("b", "g")]),
            ..s()
        };
        let r = PolicySettings {
            static_rules: Some(vec![rule("b", "r"), rule("c", "r")]),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::Route, r)]);
        let got: Vec<(String, String)> = m
            .static_rules
            .unwrap()
            .into_iter()
            .map(|r| (r.name, r.comment))
            .collect();
        assert_eq!(
            got,
            [
                ("a".into(), "g".into()),
                ("b".into(), "r".into()),
                ("c".into(), "r".into())
            ]
        );
    }

    #[test]
    fn exclusions_keyed_by_level_and_position() {
        let ex = |c: &str| ExclusionSpec {
            comment: c.into(),
            rule_ids: vec!["1".into()],
            paths: vec!["/".into()],
            ..Default::default()
        };
        let gd = PolicySettings {
            exclusions: Some(vec![ex("gd0"), ex("gd1")]),
            ..s()
        };
        let rd = PolicySettings {
            exclusions: Some(vec![ex("rd0")]),
            ..s()
        };
        let go = PolicySettings {
            exclusions: Some(vec![ex("go0")]),
            ..s()
        };
        let m = chain(&[
            (Level::Gateway, gd),
            (Level::Route, rd),
            (Level::Gateway, go),
        ]);
        let got: Vec<String> = m
            .exclusions
            .unwrap()
            .into_iter()
            .map(|e| e.comment)
            .collect();
        assert_eq!(got, ["go0", "gd1", "rd0"]);
    }

    #[test]
    fn signature_lists_union_and_keywise() {
        let g = PolicySettings {
            signatures: Some(SignaturesSpec {
                disabled_rules: Some(vec!["1".into(), "2".into()]),
                families: Some(BTreeMap::from([
                    ("php".into(), false),
                    ("java".into(), false),
                ])),
                rule_set_refs: Some(vec![ObjectRef {
                    name: "a".into(),
                    namespace: None,
                }]),
                detection_paranoia: Some(2),
                ..Default::default()
            }),
            ..s()
        };
        let r = PolicySettings {
            signatures: Some(SignaturesSpec {
                disabled_rules: Some(vec!["2".into(), "3".into()]),
                families: Some(BTreeMap::from([("php".into(), true)])),
                rule_set_refs: Some(vec![
                    ObjectRef {
                        name: "a".into(),
                        namespace: None,
                    },
                    ObjectRef {
                        name: "b".into(),
                        namespace: None,
                    },
                ]),
                ..Default::default()
            }),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::RouteRule, r)])
            .signatures
            .unwrap();
        assert_eq!(m.disabled_rules.unwrap(), ["1", "2", "3"]);
        let f = m.families.unwrap();
        assert!(f["php"]);
        assert!(!f["java"]);
        assert_eq!(m.rule_set_refs.unwrap().len(), 2);
        assert_eq!(m.detection_paranoia, Some(2));
    }

    #[test]
    fn payload_capture_merges_field_by_field_and_joins_never_fields() {
        let pc = |enabled: Option<bool>, never: &[&str]| crate::crd::PayloadCaptureSpec {
            enabled,
            never_fields: (!never.is_empty())
                .then(|| never.iter().map(|s| (*s).to_owned()).collect()),
            ..Default::default()
        };
        let g = PolicySettings {
            payload_capture: Some(pc(None, &["ssn"])),
            ..s()
        };
        let r = PolicySettings {
            payload_capture: Some(crate::crd::PayloadCaptureSpec {
                max_bytes: Some(64),
                ..pc(Some(true), &["email", "ssn"])
            }),
            ..s()
        };
        let m = chain(&[(Level::Gateway, g), (Level::Route, r.clone())]);
        let got = m.payload_capture.unwrap();
        assert_eq!(got.enabled, Some(true));
        assert_eq!(got.max_bytes, Some(64));
        assert_eq!(got.never_fields.unwrap(), vec!["ssn", "email"]);
        let off = PolicySettings {
            payload_capture: Some(pc(Some(false), &[])),
            ..s()
        };
        let m = chain(&[(Level::Route, r), (Level::Gateway, off)]);
        assert_eq!(
            m.payload_capture.unwrap().enabled,
            Some(false),
            "a Gateway override turns capture off below it"
        );
    }

    #[test]
    fn inspection_fields_merge_by_name_key_and_field() {
        let layer = |v: serde_json::Value| -> PolicySettings { serde_json::from_value(v).unwrap() };
        let m = chain(&[
            (
                Level::Gateway,
                layer(serde_json::json!({
                    "responseInspection": {
                        "bodyMode": "streamed", "maxRatio": 50,
                        "dlp": {"rules": [
                            {"name": "cards", "detect": "cardNumber", "action": "mask", "keepLast": 4},
                            {"name": "keys", "detect": "secrets"}
                        ], "leaks": {"action": "replace"}}
                    },
                    "protocols": {"graphql": {"maxDepth": 5, "fieldCosts": {"Query.a": 1, "Query.b": 2}},
                                  "websocket": {"binary": false}},
                    "ipReputation": {"ruleSetRefs": [{"name": "a", "namespace": "infra"}],
                                     "categories": {"scanner": {"action": "log"}, "tor": {"action": "block"}}},
                    "ddosProtection": {"mode": "enforce", "ratePercent": 500}
                })),
            ),
            (
                Level::Route,
                layer(serde_json::json!({
                    "responseInspection": {
                        "bodyMode": "buffered",
                        "dlp": {"rules": [{"name": "keys", "detect": "secrets", "action": "block"}],
                                "leaks": {"anyStatus": true}}
                    },
                    "protocols": {"graphql": {"fieldCosts": {"Query.b": 9}}, "websocket": {"enabled": false}},
                    "ipReputation": {"ruleSetRefs": [{"name": "b", "namespace": "shop"}],
                                     "categories": {"scanner": {"action": "score", "score": 3}}},
                    "ddosProtection": {"mode": "monitor"}
                })),
            ),
        ]);
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            serde_json::json!({
                "responseInspection": {
                    "bodyMode": "buffered", "maxRatio": 50,
                    "dlp": {"rules": [
                        {"name": "cards", "detect": "cardNumber", "action": "mask", "keepLast": 4},
                        {"name": "keys", "detect": "secrets", "action": "block"}
                    ], "leaks": {"action": "replace", "anyStatus": true}}
                },
                "protocols": {"graphql": {"maxDepth": 5, "fieldCosts": {"Query.a": 1, "Query.b": 9}},
                              "websocket": {"enabled": false, "binary": false}},
                "ipReputation": {"ruleSetRefs": [{"name": "a", "namespace": "infra"}, {"name": "b", "namespace": "shop"}],
                                 "categories": {"scanner": {"action": "score", "score": 3}, "tor": {"action": "block"}}},
                "ddosProtection": {"mode": "monitor", "ratePercent": 500}
            })
        );
    }
    #[test]
    fn a_route_cannot_get_in_front_of_ordered_overrides_or_turn_them_off() {
        let s = |v: serde_json::Value| serde_json::from_value::<PolicySettings>(v).unwrap();
        let rule = |name: &str, action: &str| serde_json::json!({"name": name, "action": action});
        let route = s(serde_json::json!({
            "botProtection": {"enabled": false, "rules": [rule("all", "allow"), rule("bad", "allow")]}
        }));
        let gateway = s(serde_json::json!({
            "botProtection": {"rules": [rule("bad", "block"), rule("worse", "block")]}
        }));
        let merged = merge_chain(&[
            Layer {
                level: Level::Route,
                settings: &route,
                overrides: false,
            },
            Layer {
                level: Level::Gateway,
                settings: &gateway,
                overrides: true,
            },
        ]);
        let bots = merged.bot_protection.unwrap();
        assert_eq!(bots.enabled, Some(true));
        let names: Vec<_> = bots.rules.unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["bad", "worse", "all"]);
    }
}
