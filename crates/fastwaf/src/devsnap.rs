//! `fastwaf snapshot build`: compiles a small dev policy and OpenAPI specs into a snapshot
//! directory without a controller (tests, the go-ftw harness, `--snapshot-dir`).
//!
//! Dev policy file (YAML, unknown keys rejected, paths relative to the file):
//!
//! ```yaml
//! policy:
//!   name: shop/orders-api
//!   mode: enforce-known
//!   ruleSet: base
//!   detectionParanoia: 2
//!   blockingParanoia: 1
//!   failureMode: failClosed
//!   maxBodyBytes: 1048576
//!   allowedContentTypes: [application/json, text/plain]
//!   caseVariantKeys: score
//!   openapi: [orders.yaml]
//! bindings:
//!   routes: [{kind: HTTPRoute, namespace: shop, name: orders, rule: null}]
//!   glue: [{namespace: shop, name: fastwaf-orders, gatewayKind: traefik, glueKind: Middleware, forwardSource: xForwardedHeaders}]
//! unmapped: {action: baseline}
//! ```
//!
//! Every binding points at the one policy; the baseline policy (signatures PL1, default limits,
//! no OpenAPI, `failClosed`, ADR-07) is generated for unmapped requests.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use fastwaf_core::{Digest, GatewayKind, Mode, PluginRegistry, PolicyKey, RouteKind, Severity};
use fastwaf_dataplane::SnapshotBuilder;
use fastwaf_ir::{
    ApiModel, BindingTableIr, CaseVariantKeys, FailureMode, ForwardSource, GlueBindingIr, Level,
    OversizeAction, PolicyIr, PolicyOrigin, RouteBindingIr, SettingsIr, TestModeIr, UnmappedAction,
    UnmappedBindingIr,
};
use fastwaf_openapi::{ImportOptions, import};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};
use serde::Deserialize;

/// The dev policy file.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevFile {
    /// The policy every binding uses.
    pub policy: DevPolicy,
    /// Bindings.
    #[serde(default)]
    pub bindings: DevBindings,
    /// Unmapped action.
    #[serde(default)]
    pub unmapped: DevUnmapped,
    /// Test mode settings.
    #[serde(default)]
    pub test_mode: TestModeIr,
}

/// Policy settings (a subset of `FastWafPolicy`).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevPolicy {
    /// `<namespace>/<name>`.
    pub name: String,
    /// Mode.
    #[serde(default = "default_mode")]
    pub mode: Mode,
    /// Shadow.
    #[serde(default)]
    pub shadow: bool,
    /// Failure mode.
    #[serde(default = "default_failure")]
    pub failure_mode: FailureMode,
    /// Block status.
    #[serde(default)]
    pub block_status: Option<u16>,
    /// Body limit.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Oversize action.
    #[serde(default)]
    pub oversize_action: Option<OversizeAction>,
    /// Anomaly threshold.
    #[serde(default)]
    pub threshold: Option<u32>,
    /// Detection and blocking paranoia level.
    #[serde(default)]
    pub paranoia: Option<u8>,
    /// Detection paranoia level (overrides `paranoia`).
    #[serde(default)]
    pub detection_paranoia: Option<u8>,
    /// Blocking paranoia level (overrides `paranoia`; at most the detection level).
    #[serde(default)]
    pub blocking_paranoia: Option<u8>,
    /// Strict path normalization.
    #[serde(default)]
    pub strict_normalization: Option<bool>,
    /// Body `Content-Type` ranges accepted without an OpenAPI declaration (empty: built-in list).
    #[serde(default)]
    pub allowed_content_types: Vec<String>,
    /// JSON keys equal under case folding: `ignore`, `score` or `reject` (default by mode).
    #[serde(default)]
    pub case_variant_keys: Option<CaseVariantKeys>,
    /// ext_proc message timeout (ms).
    #[serde(default)]
    pub message_timeout_ms: Option<u64>,
    /// Per-request CPU budget (ms).
    #[serde(default)]
    pub request_cpu_budget_ms: Option<u64>,
    /// Sampled allows per mille.
    #[serde(default)]
    pub allow_sample_permille: Option<u16>,
    /// `signatures.inspectVendorCookies` (default false).
    #[serde(default)]
    pub inspect_vendor_cookies: Option<bool>,
    /// `signatures.scoreTextPlainBodies` (default false).
    #[serde(default)]
    pub score_text_plain_bodies: Option<bool>,
    /// Native rule file; default: the embedded rule set of `ruleSet`.
    #[serde(default)]
    pub rules: Option<PathBuf>,
    /// Embedded rule set used when `rules` is not set (default `base`).
    #[serde(default)]
    pub rule_set: Option<DevRuleSet>,
    /// OpenAPI specs.
    #[serde(default)]
    pub openapi: Vec<PathBuf>,
    /// Static rules, in IR form (`staticRules` of the policy IR).
    #[serde(default)]
    pub static_rules: Vec<fastwaf_ir::StaticRuleIr>,
    /// Rate limits, in IR form (`rateLimits` of the policy IR).
    #[serde(default)]
    pub rate_limits: Vec<fastwaf_core::RateLimitIr>,
}

/// Embedded rule sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum DevRuleSet {
    /// The built-in base rules.
    #[serde(rename = "base")]
    Base,
    /// OWASP CRS v4.31.0 as translated (`fastwaf_rules::crs::load_crs_v4_31_0`).
    #[serde(rename = "crs-v4.31.0")]
    CrsV4_31_0,
}

fn default_mode() -> Mode {
    Mode::EnforceKnown
}

fn default_failure() -> FailureMode {
    FailureMode::FailClosed
}

/// Bindings to the policy.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevBindings {
    /// Route bindings.
    #[serde(default)]
    pub routes: Vec<DevRoute>,
    /// Glue bindings.
    #[serde(default)]
    pub glue: Vec<DevGlue>,
}

/// A route binding.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevRoute {
    /// Route kind.
    pub kind: RouteKind,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Rule index.
    #[serde(default)]
    pub rule: Option<u32>,
}

/// A glue binding.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevGlue {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Gateway kind.
    pub gateway_kind: GatewayKind,
    /// Glue kind.
    pub glue_kind: String,
    /// Forward source (forward-auth only).
    #[serde(default)]
    pub forward_source: Option<ForwardSource>,
}

/// Unmapped action.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevUnmapped {
    /// Action.
    pub action: UnmappedAction,
}

impl Default for DevUnmapped {
    fn default() -> Self {
        DevUnmapped {
            action: UnmappedAction::Baseline,
        }
    }
}

/// What was written.
#[derive(Clone, Debug)]
pub struct BuildSummary {
    /// Manifest digest.
    pub manifest: Digest,
    /// Manifest sequence.
    pub sequence: u64,
    /// Policy digest.
    pub policy: Digest,
    /// Baseline digest.
    pub baseline: Digest,
    /// Object count.
    pub objects: usize,
}

const MAX_FILE: u64 = 64 * 1024 * 1024;

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?;
    if meta.len() > MAX_FILE {
        bail!("{} is larger than 64 MiB", path.display());
    }
    std::fs::read(path).with_context(|| format!("{}", path.display()))
}

fn report(diags: &[fastwaf_core::Diagnostic]) -> anyhow::Result<()> {
    let mut errors = 0;
    for d in diags {
        let sev = match d.severity {
            Severity::Error => {
                errors += 1;
                "error"
            }
            Severity::Warning => "warning",
        };
        eprintln!(
            "{sev}: {} {}{} {}",
            d.code,
            d.source.as_deref().unwrap_or(""),
            d.pointer.as_deref().unwrap_or(""),
            d.message
        );
    }
    if errors > 0 {
        bail!("{errors} error(s)");
    }
    Ok(())
}

fn policy_key(name: &str) -> anyhow::Result<PolicyKey> {
    match name.split_once('/') {
        Some((ns, n)) if !ns.is_empty() && !n.is_empty() && !n.contains('/') => {
            Ok(PolicyKey::new(ns, n))
        }
        _ => bail!("policy.name must be <namespace>/<name>"),
    }
}

/// Parses a dev policy file.
pub fn parse_dev_file(bytes: &[u8]) -> anyhow::Result<DevFile> {
    let text = std::str::from_utf8(bytes).context("policy file is not UTF-8")?;
    let mut options = serde_saphyr::Options::default();
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.with_snippet = false;
    serde_saphyr::from_str_with_options(text, options)
        .map_err(|e| anyhow::anyhow!("policy file: {e}"))
}

/// Compiles `policy_file` (plus `extra_openapi` specs) and writes the snapshot into `out`.
pub fn build_snapshot(
    policy_file: &Path,
    extra_openapi: &[PathBuf],
    out: &Path,
) -> anyhow::Result<BuildSummary> {
    let dev = parse_dev_file(&read(policy_file)?)?;
    let base = policy_file.parent().unwrap_or_else(|| Path::new("."));
    let resolve = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        }
    };
    let mut builder = SnapshotBuilder::new();

    let loaded = match (&dev.policy.rules, dev.policy.rule_set) {
        (Some(_), Some(_)) => bail!("policy.rules and policy.ruleSet are exclusive"),
        (Some(p), None) => load_rule_set_yaml(&read(&resolve(p))?, &LoadLimits::default()),
        (None, None | Some(DevRuleSet::Base)) => {
            load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        }
        (None, Some(DevRuleSet::CrsV4_31_0)) => fastwaf_rules::crs::load_crs_v4_31_0(),
    }
    .map_err(|e| anyhow::anyhow!("rules: {e}"))?;
    report(&loaded.diagnostics)?;
    let rule_set = builder.add_rule_set(&loaded.rule_set)?;

    let mut specs = Vec::new();
    let spec_paths: Vec<PathBuf> = dev
        .policy
        .openapi
        .iter()
        .map(|p| resolve(p))
        .chain(extra_openapi.iter().cloned())
        .collect();
    for (i, path) in spec_paths.iter().enumerate() {
        let name = path
            .file_stem()
            .map_or_else(|| format!("spec{i}"), |s| s.to_string_lossy().into_owned());
        let imported = import(&read(path)?, &ImportOptions::new(name))
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        report(&imported.diagnostics)?;
        specs.push(imported.spec);
    }
    let api = if specs.is_empty() {
        None
    } else {
        Some(builder.add_api_model(&ApiModel { specs })?)
    };

    let p = &dev.policy;
    let mut ir = PolicyIr::with_defaults(rule_set);
    ir.origins = vec![PolicyOrigin {
        key: policy_key(&p.name)?,
        uid: "dev".into(),
        generation: 1,
        level: Level::Route,
    }];
    ir.mode = p.mode;
    ir.shadow = p.shadow;
    ir.failure_mode = p.failure_mode;
    ir.api = api;
    if let Some(s) = p.block_status {
        ir.block_response.status = s;
    }
    if let Some(b) = p.max_body_bytes {
        ir.body.max_body_bytes = b;
    }
    if let Some(a) = p.oversize_action {
        ir.body.oversize_action = a;
    }
    if let Some(t) = p.threshold {
        ir.signatures.threshold = t;
    }
    if let Some(pl) = p.paranoia {
        ir.signatures.detection_pl = pl;
        ir.signatures.blocking_pl = pl;
    }
    if let Some(pl) = p.detection_paranoia {
        ir.signatures.detection_pl = pl;
    }
    if let Some(pl) = p.blocking_paranoia {
        ir.signatures.blocking_pl = pl;
    }
    if let Some(s) = p.strict_normalization {
        ir.normalization.strict = s;
    }
    if let Some(ms) = p.message_timeout_ms {
        ir.timeouts.message_timeout_ms = ms;
    }
    if let Some(ms) = p.request_cpu_budget_ms {
        ir.timeouts.request_cpu_budget_ms = ms;
    }
    ir.body.allowed_content_types = p.allowed_content_types.clone();
    ir.static_rules = p.static_rules.clone();
    ir.rate_limits = p.rate_limits.clone();
    ir.limits.json.case_variant_keys = p.case_variant_keys;
    if let Some(s) = p.allow_sample_permille {
        ir.audit.allow_sample_permille = s;
    }
    if let Some(v) = p.inspect_vendor_cookies {
        ir.signatures.inspect_vendor_cookies = v;
    }
    if let Some(v) = p.score_text_plain_bodies {
        ir.signatures.score_text_plain_bodies = v;
    }
    let policy = builder.add_policy(&ir)?;
    let baseline_ir = PolicyIr::with_defaults(rule_set);
    let baseline = builder.add_policy(&baseline_ir)?;

    let table = BindingTableIr {
        routes: dev
            .bindings
            .routes
            .iter()
            .map(|r| RouteBindingIr {
                kind: r.kind,
                namespace: r.namespace.clone(),
                name: r.name.clone(),
                rule: r.rule,
                policy,
            })
            .collect(),
        glue: dev
            .bindings
            .glue
            .iter()
            .map(|g| GlueBindingIr {
                namespace: g.namespace.clone(),
                name: g.name.clone(),
                gateway_kind: g.gateway_kind,
                glue_kind: g.glue_kind.clone(),
                forward_source: g.forward_source,
                policy,
            })
            .collect(),
        unmapped: UnmappedBindingIr {
            action: dev.unmapped.action,
            policy: (dev.unmapped.action == UnmappedAction::Baseline).then_some(baseline),
        },
    };
    builder.set_bindings(&table)?;
    builder.set_settings(&SettingsIr {
        unmapped_action: dev.unmapped.action,
        baseline_policy: baseline,
        allow_sample_permille: p.allow_sample_permille.unwrap_or(0),
        test_mode: dev.test_mode.clone(),
    })?;
    let sequence = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    builder
        .build(0, sequence, &PluginRegistry::new())
        .map_err(|e| anyhow::anyhow!("snapshot does not compile: {e}"))?;
    let manifest = builder
        .write_dir(out, 0, sequence)
        .with_context(|| format!("writing {}", out.display()))?;
    Ok(BuildSummary {
        manifest: manifest.digest,
        sequence,
        policy,
        baseline,
        objects: manifest.objects.len(),
    })
}
