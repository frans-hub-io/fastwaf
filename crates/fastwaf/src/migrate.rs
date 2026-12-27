//! `fastwaf migrate ingress-nginx` (FW-R100): reads Ingress objects and the ingress-nginx
//! controller ConfigMap (from files, or from a cluster), translates the ModSecurity settings into
//! one `FastWafPolicy` per Ingress that has ModSecurity on, and reports everything it did not
//! translate.
//!
//! Inputs: the annotations `nginx.ingress.kubernetes.io/enable-modsecurity`,
//! `enable-owasp-core-rules`, `modsecurity-snippet` (and `modsecurity-transaction-id`, reported)
//! and the ConfigMap keys `enable-modsecurity`, `enable-owasp-modsecurity-crs`,
//! `modsecurity-snippet`. An annotation wins over the ConfigMap key; the ConfigMap snippet
//! applies first and the Ingress snippet after it, as nginx loads them.
//!
//! Directives ([`translate_snippet`]): `SecRuleEngine`, `SecRuleRemoveById` (ids and ranges,
//! ranges expanded over the embedded CRS), `SecRuleRemoveByTag`, `SecRuleUpdateTargetById` and
//! `SecRuleUpdateTargetByTag` with excluded targets, `SecAction` setting paranoia levels and the
//! inbound threshold, simple `SecRule` exclusions on the request path with `ctl:ruleRemoveById`,
//! `ctl:ruleRemoveByTag`, `ctl:ruleRemoveTargetById`, `ctl:ruleRemoveTargetByTag`,
//! `SecRequestBodyLimit`, `SecRequestBodyLimitAction`, and the CRS `Include`.
//!
//! The bundled `modsecurity.conf` of ingress-nginx runs `SecRuleEngine DetectionOnly`, so an
//! Ingress without `SecRuleEngine On` becomes `mode: Monitor`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use fastwaf_controller::FastWafPolicy;
use fastwaf_controller::crd::{
    BodyLimitsSpec, ExclusionSpec, FastWafPolicySpec, ModeSpec, OversizeActionSpec, PolicySettings,
    PolicyTargetRef, Quantity, SignaturesSpec,
};
use fastwaf_crs::seclang::{
    Directive, DirectiveKind, SecRule, Selector, Variable, logical_lines, parse_file,
    parse_variables,
};
use serde::Serialize;
use serde_json::Value;

use crate::tooling::read_document_files;

/// Annotation prefix of ingress-nginx.
pub const ANNOTATION_PREFIX: &str = "nginx.ingress.kubernetes.io/";
/// Default ConfigMap of the ingress-nginx controller (Helm chart release `ingress-nginx`).
pub const DEFAULT_CONFIGMAP: &str = "ingress-nginx/ingress-nginx-controller";
const CM_KEYS: [&str; 4] = [
    "enable-modsecurity",
    "enable-owasp-modsecurity-crs",
    "global-auth-url",
    "modsecurity-snippet",
];

/// `fastwaf migrate …`.
#[derive(Debug, Subcommand)]
pub enum MigrateCommand {
    /// Translate ingress-nginx ModSecurity settings into FastWafPolicy objects.
    IngressNginx(IngressNginxArgs),
    /// Turn manifests that keep documents in ConfigMaps into FastWafApiSpec and FastWafRuleSet
    /// objects.
    ConfigMaps(crate::migrate_objects::ConfigMapsArgs),
    /// Rewrite FastWAF manifests of 0.4 (v1alpha1) into the current format (v1beta1).
    V1beta1(crate::migrate_v1beta1::V1beta1Args),
}

/// How generated policies name their HTTPRoutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum RouteNaming {
    /// One HTTPRoute per Ingress, with the Ingress's namespace and name.
    #[default]
    Ingress,
    /// One HTTPRoute per Ingress host, `<ingress>-<host>` with dots replaced by dashes
    /// (`*` becomes `wildcard`, no host becomes `all-hosts`).
    IngressHost,
}

/// `fastwaf migrate ingress-nginx` flags.
#[derive(Debug, Clone, Args)]
pub struct IngressNginxArgs {
    /// YAML file or directory with Ingress objects and the controller ConfigMap (multi-document,
    /// `List` objects allowed). Repeatable.
    #[arg(long = "file")]
    pub files: Vec<PathBuf>,
    /// Read the Ingresses and the ConfigMap from the cluster of the kubeconfig instead.
    #[arg(long)]
    pub from_cluster: bool,
    /// Kubeconfig (default: `KUBECONFIG` or `~/.kube/config`, then in-cluster).
    #[arg(long)]
    pub kubeconfig: Option<PathBuf>,
    /// Kubeconfig context.
    #[arg(long)]
    pub context: Option<String>,
    /// Only Ingresses of this namespace.
    #[arg(long)]
    pub namespace: Option<String>,
    /// The controller ConfigMap, `<namespace>/<name>`; default with files: the ConfigMap that
    /// carries ModSecurity keys, with `--from-cluster`: ingress-nginx/ingress-nginx-controller.
    #[arg(long)]
    pub configmap: Option<String>,
    /// Only Ingresses of this class (`spec.ingressClassName` or the `kubernetes.io/ingress.class`
    /// annotation).
    #[arg(long)]
    pub ingress_class: Option<String>,
    /// HTTPRoute names the policies target.
    #[arg(long, value_enum, default_value_t = RouteNaming::Ingress)]
    pub route_name: RouteNaming,
    /// Write the policies here instead of stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Also translate authentication and session affinity into FastWafRoutePolicy objects for
    /// FastWAF's own gateway, and write them here.
    #[arg(long)]
    pub route_policies: Option<PathBuf>,
    /// Write the report as JSON here (the text report always goes to stderr).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Do not compile the generated policies with the controller's checks.
    #[arg(long)]
    pub no_check: bool,
}

/// What the report says about one item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ReportKind {
    /// Not translated: the policy does not carry it.
    NotTranslated,
    /// Translated with a difference worth knowing.
    Note,
}

/// One report entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportItem {
    /// Kind.
    pub kind: ReportKind,
    /// `Ingress ns/name`, `ConfigMap ns/name` (plus `snippet` when from a snippet).
    pub source: String,
    /// Line in the snippet (1-based).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The directive or setting.
    pub item: String,
    /// Why.
    pub reason: String,
}

/// `SecRuleEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    /// `On`.
    On,
    /// `DetectionOnly`.
    DetectionOnly,
    /// `Off`.
    Off,
}

/// Settings collected from directives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// `SecRuleEngine`.
    pub engine: Option<Engine>,
    /// The CRS was included by the snippet.
    pub crs_included: bool,
    /// Detection paranoia.
    pub detection_paranoia: Option<i64>,
    /// Blocking paranoia.
    pub blocking_paranoia: Option<i64>,
    /// Inbound threshold.
    pub inbound_threshold: Option<i64>,
    /// Disabled rule ids.
    pub disabled_rules: Vec<String>,
    /// Exclusions.
    pub exclusions: Vec<ExclusionSpec>,
    /// Body limit.
    pub max_body_bytes: Option<i64>,
    /// Oversize action.
    pub oversize: Option<OversizeActionSpec>,
}

/// Rule ids known to the translation (for `SecRuleRemoveById` ranges).
pub trait RuleIds {
    /// Ids of the embedded rule set.
    fn ids(&self) -> &[String];
}

/// The embedded CRS v4.31.0, loaded on first use.
#[derive(Default)]
pub struct CrsIds(std::sync::OnceLock<Vec<String>>);

impl RuleIds for CrsIds {
    fn ids(&self) -> &[String] {
        self.0.get_or_init(|| {
            fastwaf_rules::load_crs_v4_31_0()
                .map(|l| l.rule_set.rules.into_iter().map(|r| r.id).collect())
                .unwrap_or_default()
        })
    }
}

impl RuleIds for Vec<String> {
    fn ids(&self) -> &[String] {
        self
    }
}

struct Ctx<'a> {
    source: String,
    report: &'a mut Vec<ReportItem>,
}

impl Ctx<'_> {
    fn not(&mut self, line: usize, item: &str, reason: &str) {
        self.report.push(ReportItem {
            kind: ReportKind::NotTranslated,
            source: self.source.clone(),
            line: Some(line),
            item: item.to_owned(),
            reason: reason.to_owned(),
        });
    }

    fn note(&mut self, line: usize, item: &str, reason: &str) {
        self.report.push(ReportItem {
            kind: ReportKind::Note,
            source: self.source.clone(),
            line: Some(line),
            item: item.to_owned(),
            reason: reason.to_owned(),
        });
    }
}

fn base_id(id: &str) -> Option<u64> {
    id.split('.').next()?.parse().ok()
}

/// Expands `SecRuleRemoveById` arguments: ids stay, `a-b` ranges become the known ids inside.
fn remove_ids(args: &[String], ids: &dyn RuleIds) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        for part in a.split([' ', ',']).filter(|p| !p.is_empty()) {
            match part.split_once('-') {
                Some((lo, hi)) => {
                    let (Ok(lo), Ok(hi)) = (lo.parse::<u64>(), hi.parse::<u64>()) else {
                        return Err(format!("{part} is not an id range"));
                    };
                    let mut found: Vec<String> = ids
                        .ids()
                        .iter()
                        .filter(|id| !id.contains('.'))
                        .filter(|id| base_id(id).is_some_and(|n| (lo..=hi).contains(&n)))
                        .cloned()
                        .collect();
                    found.sort();
                    found.dedup();
                    out.extend(found);
                }
                None if part.bytes().all(|b| b.is_ascii_digit()) => out.push(part.to_owned()),
                None => return Err(format!("{part} is not a rule id")),
            }
        }
    }
    Ok(out)
}

/// The exclusion field of an excluded SecLang target, or why there is none.
pub fn field_of(v: &Variable) -> Result<String, String> {
    let name = match &v.selector {
        Some(Selector::Name(n)) => n.clone(),
        Some(Selector::Regex(_)) => return Err("regex selectors have no FastWAF field".into()),
        None => {
            return Err(format!(
                "{} without a name excludes a whole collection",
                v.name
            ));
        }
    };
    match v.name.as_str() {
        "ARGS" => Ok(name),
        "ARGS_GET" => Ok(format!("/query/{name}")),
        "ARGS_POST" => Ok(format!("/body/{name}")),
        "REQUEST_COOKIES" => Ok(format!("/cookies/{name}")),
        "REQUEST_HEADERS" => Ok(format!("/headers/{}", name.to_ascii_lowercase())),
        other => Err(format!("{other} has no FastWAF field")),
    }
}

fn exclusion(
    comment: String,
    rule_ids: Vec<String>,
    tags: Vec<String>,
    paths: Vec<String>,
    fields: Vec<String>,
) -> ExclusionSpec {
    let parts: Vec<&str> = [&rule_ids, &tags, &paths, &fields]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    ExclusionSpec {
        name: crate::explain::exclusion_name(&parts),
        comment,
        rule_ids,
        tags,
        families: Vec::new(),
        operations: Vec::new(),
        paths: if paths.is_empty() && fields.is_empty() {
            vec!["/*".to_owned()]
        } else {
            paths
        },
        fields,
    }
}

/// Paths of a simple path condition (`REQUEST_URI`, `REQUEST_FILENAME` with `@beginsWith`,
/// `@streq`, `@rx ^/literal` or `^/literal$`).
pub fn path_condition(rule: &SecRule) -> Result<String, String> {
    let [v] = rule.variables.as_slice() else {
        return Err("more than one variable".into());
    };
    if v.negated || v.count || v.selector.is_some() {
        return Err(format!("variable {v} is not a plain path"));
    }
    if !matches!(v.name.as_str(), "REQUEST_URI" | "REQUEST_FILENAME") {
        return Err(format!("condition on {} is not a path condition", v.name));
    }
    let op = &rule.operator;
    if op.negated {
        return Err("negated operator".into());
    }
    let arg = op.argument.trim();
    let literal = |s: &str| {
        s.starts_with('/')
            && !s
                .bytes()
                .any(|b| b"\\.^$|?*+()[]{}".contains(&b) || b.is_ascii_whitespace())
    };
    let below = |s: &str| format!("{}/*", s.trim_end_matches('/'));
    match op.name.as_str() {
        "beginsWith" if literal(arg) => Ok(below(arg)),
        "streq" if literal(arg) => Ok(arg.to_owned()),
        "rx" => {
            let body = arg
                .strip_prefix('^')
                .ok_or_else(|| "regex is not anchored with ^".to_owned())?;
            match body.strip_suffix('$') {
                Some(exact) if literal(exact) => Ok(exact.to_owned()),
                None if literal(body) => Ok(below(body)),
                _ => Err("regex is not a literal path".into()),
            }
        }
        other => Err(format!("operator @{other} on the path")),
    }
}

const QUIET_ACTIONS: [&str; 11] = [
    "id",
    "phase",
    "pass",
    "nolog",
    "log",
    "t",
    "msg",
    "ver",
    "tag",
    "auditlog",
    "noauditlog",
];

fn translate_rule(
    rule: &SecRule,
    line: usize,
    text: &str,
    c: &mut Collected,
    ctx: &mut Ctx<'_>,
    ids: &dyn RuleIds,
) {
    let path = match path_condition(rule) {
        Ok(p) => p,
        Err(e) => {
            ctx.not(line, text, &format!("custom rule: {e}"));
            return;
        }
    };
    let mut ctls = Vec::new();
    for a in &rule.actions {
        match a.name.as_str() {
            "ctl" => ctls.push(a.value.clone().unwrap_or_default()),
            n if QUIET_ACTIONS.contains(&n) => {}
            n => {
                ctx.not(line, text, &format!("custom rule: action {n}"));
                return;
            }
        }
    }
    if ctls.is_empty() {
        ctx.not(line, text, "custom rule without ctl actions");
        return;
    }
    let id = rule
        .actions
        .iter()
        .find(|a| a.name == "id")
        .and_then(|a| a.value.clone())
        .unwrap_or_default();
    let comment = format!("migrated from ingress-nginx {} rule {id}", ctx.source);
    let mut translated = Vec::new();
    for ctl in ctls {
        let Some((what, value)) = ctl.split_once('=') else {
            ctx.not(line, &ctl, "ctl without a value");
            continue;
        };
        let (target, field) = match value.split_once(';') {
            Some((t, f)) => (t.trim().to_owned(), Some(f.trim().to_owned())),
            None => (value.trim().to_owned(), None),
        };
        let fields = match &field {
            None => Ok(Vec::new()),
            Some(f) => parse_variables(f)
                .and_then(|vs| vs.iter().map(field_of).collect::<Result<Vec<_>, _>>()),
        };
        let fields = match fields {
            Ok(f) => f,
            Err(e) => {
                ctx.not(line, &format!("ctl:{ctl}"), &e);
                continue;
            }
        };
        match what {
            "ruleRemoveById" | "ruleRemoveTargetById" => {
                if (what == "ruleRemoveById") != field.is_none() {
                    ctx.not(line, &format!("ctl:{ctl}"), "malformed ctl");
                    continue;
                }
                match remove_ids(std::slice::from_ref(&target), ids) {
                    Ok(list) if !list.is_empty() => {
                        translated.push(exclusion(comment.clone(), list, Vec::new(), vec![path.clone()], fields));
                    }
                    Ok(_) => ctx.not(line, &format!("ctl:{ctl}"), "the range holds no rule of the embedded CRS"),
                    Err(e) => ctx.not(line, &format!("ctl:{ctl}"), &e),
                }
            }
            "ruleRemoveByTag" | "ruleRemoveTargetByTag" => {
                if (what == "ruleRemoveByTag") != field.is_none() {
                    ctx.not(line, &format!("ctl:{ctl}"), "malformed ctl");
                    continue;
                }
                translated.push(exclusion(comment.clone(), Vec::new(), vec![target], vec![path.clone()], fields));
            }
            "ruleEngine" => ctx.not(line, &format!("ctl:{ctl}"), "a per-path rule engine has no FastWAF setting; split the route or use a route-rule policy"),
            _ => ctx.not(line, &format!("ctl:{ctl}"), "unsupported ctl"),
        }
    }
    if !translated.is_empty() {
        if rule
            .variables
            .first()
            .is_some_and(|v| v.name == "REQUEST_URI")
        {
            ctx.note(
                line,
                text,
                "REQUEST_URI is matched as the normalized path without the query string",
            );
        }
        if path.ends_with("/*") {
            ctx.note(
                line,
                text,
                &format!(
                    "the exclusion covers {} and everything below it, not longer names that begin so",
                    path.trim_end_matches("/*")
                ),
            );
        }
        c.exclusions.extend(translated);
    }
}

fn setvar(c: &mut Collected, ctx: &mut Ctx<'_>, line: usize, text: &str, value: &str) {
    let Some((var, v)) = value.split_once('=') else {
        ctx.not(line, value, "setvar without a value");
        return;
    };
    let var = var.trim().to_ascii_lowercase();
    let var = var.strip_prefix("tx.").unwrap_or(&var);
    let num = v.trim().trim_matches('\'').parse::<i64>();
    match (var, num) {
        ("paranoia_level" | "blocking_paranoia_level", Ok(n)) if (1..=4).contains(&n) => {
            c.blocking_paranoia = Some(n);
            if var == "paranoia_level" && c.detection_paranoia.is_none() {
                c.detection_paranoia = Some(n);
            }
        }
        ("executing_paranoia_level" | "detection_paranoia_level", Ok(n))
            if (1..=4).contains(&n) =>
        {
            c.detection_paranoia = Some(n);
        }
        ("inbound_anomaly_score_threshold", Ok(n)) if (1..=1000).contains(&n) => {
            c.inbound_threshold = Some(n);
        }
        ("outbound_anomaly_score_threshold", _) => {
            ctx.not(line, text, "FastWAF does not inspect responses")
        }
        _ => ctx.not(line, &format!("setvar:{value}"), "no FastWAF setting"),
    }
}

fn is_crs_include(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("owasp-modsecurity-crs") || p.contains("coreruleset") || p.contains("crs-setup")
}

/// Translates one ModSecurity snippet into `c`, reporting what it leaves out.
pub fn translate_snippet(
    text: &str,
    source: &str,
    c: &mut Collected,
    report: &mut Vec<ReportItem>,
    ids: &dyn RuleIds,
) {
    let mut ctx = Ctx {
        source: source.to_owned(),
        report,
    };
    for (line, logical) in logical_lines(text) {
        let shown: String = logical.trim().chars().take(200).collect();
        let directives: Vec<Directive> = match parse_file(source, &logical) {
            Ok(d) => d,
            Err(e) => {
                ctx.not(line, &shown, &format!("does not parse: {}", e.message));
                continue;
            }
        };
        for d in directives {
            match &d.kind {
                DirectiveKind::Rule(rule) => translate_rule(rule, line, &shown, c, &mut ctx, ids),
                DirectiveKind::Action(actions) => {
                    let mut any = false;
                    for a in actions {
                        match a.name.as_str() {
                            "setvar" => {
                                any = true;
                                setvar(c, &mut ctx, line, &shown, a.value.as_deref().unwrap_or(""));
                            }
                            n if QUIET_ACTIONS.contains(&n) => {}
                            n => ctx.not(line, &shown, &format!("SecAction with action {n}")),
                        }
                    }
                    if !any {
                        ctx.not(line, &shown, "SecAction without setvar");
                    }
                }
                DirectiveKind::Marker(_) => {}
                DirectiveKind::UpdateTarget { id, targets } => {
                    update_target(c, &mut ctx, line, &shown, Some(id), None, targets, ids)
                }
                DirectiveKind::Other { name, args } => {
                    other(c, &mut ctx, line, &shown, name, args, ids)
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn update_target(
    c: &mut Collected,
    ctx: &mut Ctx<'_>,
    line: usize,
    shown: &str,
    id: Option<&str>,
    tag: Option<&str>,
    targets: &[Variable],
    ids: &dyn RuleIds,
) {
    let mut fields = Vec::new();
    for t in targets {
        if !t.negated {
            ctx.not(
                line,
                &t.to_string(),
                "adding targets to a rule has no FastWAF setting",
            );
            continue;
        }
        match field_of(t) {
            Ok(f) => fields.push(f),
            Err(e) => ctx.not(line, &t.to_string(), &e),
        }
    }
    if fields.is_empty() {
        return;
    }
    let comment = format!("migrated from ingress-nginx {}: {shown}", ctx.source)
        .chars()
        .take(1024)
        .collect();
    match (id, tag) {
        (Some(id), _) => match remove_ids(&[id.to_owned()], ids) {
            Ok(list) if !list.is_empty() => {
                c.exclusions
                    .push(exclusion(comment, list, Vec::new(), Vec::new(), fields))
            }
            Ok(_) => ctx.not(line, shown, "the range holds no rule of the embedded CRS"),
            Err(e) => ctx.not(line, shown, &e),
        },
        (None, Some(tag)) => c.exclusions.push(exclusion(
            comment,
            Vec::new(),
            vec![tag.to_owned()],
            Vec::new(),
            fields,
        )),
        (None, None) => {}
    }
}

fn other(
    c: &mut Collected,
    ctx: &mut Ctx<'_>,
    line: usize,
    shown: &str,
    name: &str,
    args: &[String],
    ids: &dyn RuleIds,
) {
    match name.to_ascii_lowercase().as_str() {
        "secruleengine" => match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
            Some("on") => c.engine = Some(Engine::On),
            Some("detectiononly") => c.engine = Some(Engine::DetectionOnly),
            Some("off") => c.engine = Some(Engine::Off),
            _ => ctx.not(line, shown, "unknown SecRuleEngine value"),
        },
        "secruleremovebyid" => match remove_ids(args, ids) {
            Ok(list) => {
                for id in list {
                    if !c.disabled_rules.contains(&id) {
                        c.disabled_rules.push(id);
                    }
                }
            }
            Err(e) => ctx.not(line, shown, &e),
        },
        "secruleremovebytag" => {
            for tag in args {
                let comment = format!("migrated from ingress-nginx {}: SecRuleRemoveByTag {tag}", ctx.source);
                c.exclusions.push(exclusion(comment, Vec::new(), vec![tag.clone()], Vec::new(), Vec::new()));
            }
        }
        "secruleupdatetargetbytag" => match (args.first(), args.get(1).map(|t| parse_variables(t))) {
            (Some(tag), Some(Ok(targets))) => {
                update_target(c, ctx, line, shown, None, Some(tag), &targets, ids)
            }
            _ => ctx.not(line, shown, "malformed SecRuleUpdateTargetByTag"),
        },
        "secrequestbodylimit" => match args.first().and_then(|a| a.parse::<i64>().ok()) {
            Some(n) if (1024..=16 * 1024 * 1024).contains(&n) => c.max_body_bytes = Some(n),
            Some(n) => {
                let clamped = n.clamp(1024, 16 * 1024 * 1024);
                c.max_body_bytes = Some(clamped);
                ctx.note(line, shown, &format!("bodyLimits.maxBodyBytes is limited to 1Ki..16Mi; set to {clamped}"));
            }
            None => ctx.not(line, shown, "not a number"),
        },
        "secrequestbodylimitaction" => match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
            Some("reject") => c.oversize = Some(OversizeActionSpec::Block),
            Some("processpartial") => {
                c.oversize = Some(OversizeActionSpec::AllowUninspected);
                ctx.note(line, shown, "FastWAF lets oversize bodies through uninspected instead of inspecting a prefix");
            }
            _ => ctx.not(line, shown, "unknown SecRequestBodyLimitAction value"),
        },
        "include" if args.first().is_some_and(|a| is_crs_include(a)) => c.crs_included = true,
        "secauditengine" | "secauditlog" | "secauditlogparts" | "secauditlogtype"
        | "secauditlogformat" | "secauditlogstoragedir" | "secauditlogrelevantstatus"
        | "secdebuglog" | "secdebugloglevel" => {
            ctx.not(line, shown, "audit and debug logging: FastWAF writes its own JSON audit log")
        }
        "secrequestbodyaccess" | "secresponsebodyaccess" | "secresponsebodymimetype"
        | "secresponsebodylimit" | "secresponsebodylimitaction" => {
            ctx.not(line, shown, "body access is not configurable; FastWAF inspects request bodies within bodyLimits, and responses with responseInspection")
        }
        _ => ctx.not(line, shown, "unsupported directive"),
    }
}

pub(crate) fn annotation<'a>(ing: &'a Value, key: &str) -> Option<&'a str> {
    ing.pointer("/metadata/annotations")
        .and_then(|a| a.get(format!("{ANNOTATION_PREFIX}{key}")))
        .and_then(Value::as_str)
}

pub(crate) fn cm_value<'a>(cm: Option<&'a Value>, key: &str) -> Option<&'a str> {
    cm?.pointer("/data")?.get(key)?.as_str()
}

fn truthy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

pub(crate) fn host_route_name(ingress: &str, host: &str) -> String {
    let h = if host.is_empty() {
        "all-hosts".to_owned()
    } else {
        host.replace('*', "wildcard").replace('.', "-")
    };
    fastwaf_glue::names::truncate_name(&format!("{ingress}-{h}"))
}

/// The hosts of an Ingress in order; one empty name when it has none.
pub(crate) fn hosts(ing: &Value) -> Vec<String> {
    let rules = ing.pointer("/spec/rules").and_then(Value::as_array);
    let hosts: BTreeSet<&str> = rules
        .into_iter()
        .flatten()
        .map(|r| r.get("host").and_then(Value::as_str).unwrap_or(""))
        .collect();
    if hosts.is_empty() {
        return vec![String::new()];
    }
    hosts.into_iter().map(str::to_owned).collect()
}

/// The HTTPRoutes that stand for an Ingress.
pub(crate) fn route_names(ing: &Value, name: &str, naming: RouteNaming) -> Vec<String> {
    match naming {
        RouteNaming::Ingress => vec![name.to_owned()],
        RouteNaming::IngressHost => hosts(ing)
            .iter()
            .map(|h| host_route_name(name, h))
            .collect(),
    }
}

/// Translation options.
#[derive(Clone, Debug, Default)]
pub struct TranslateOptions {
    /// Route naming.
    pub route_naming: RouteNaming,
    /// Only this class.
    pub ingress_class: Option<String>,
}

/// The result of a translation.
#[derive(Clone, Debug, Default)]
pub struct Translation {
    /// Generated policies.
    pub policies: Vec<FastWafPolicy>,
    /// What was left out.
    pub report: Vec<ReportItem>,
}

pub(crate) fn class_of(ing: &Value) -> Option<&str> {
    ing.pointer("/spec/ingressClassName")
        .and_then(Value::as_str)
        .or_else(|| {
            ing.pointer("/metadata/annotations")
                .and_then(|a| a.get("kubernetes.io/ingress.class"))
                .and_then(Value::as_str)
        })
}

/// Translates Ingresses with the controller ConfigMap (`None`: ingress-nginx defaults).
pub fn translate(
    ingresses: &[Value],
    config_map: Option<&Value>,
    opts: &TranslateOptions,
    ids: &dyn RuleIds,
) -> Translation {
    let mut out = Translation::default();
    let cm_source = config_map
        .map(|cm| {
            format!(
                "ConfigMap {}/{}",
                cm.pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                cm.pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            )
        })
        .unwrap_or_else(|| "ConfigMap (none)".to_owned());
    let mut global = Collected::default();
    let mut global_report = Vec::new();
    if let Some(s) = cm_value(config_map, "modsecurity-snippet") {
        translate_snippet(
            s,
            &format!("{cm_source} modsecurity-snippet"),
            &mut global,
            &mut global_report,
            ids,
        );
    }
    let mut global_used = false;
    for ing in ingresses {
        let ns = ing
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let name = ing
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let source = format!("Ingress {ns}/{name}");
        if let Some(want) = &opts.ingress_class
            && class_of(ing) != Some(want.as_str())
        {
            continue;
        }
        let enabled = annotation(ing, "enable-modsecurity")
            .or_else(|| cm_value(config_map, "enable-modsecurity"))
            .is_some_and(truthy);
        if !enabled {
            continue;
        }
        let crs_setting = annotation(ing, "enable-owasp-core-rules")
            .or_else(|| cm_value(config_map, "enable-owasp-modsecurity-crs"))
            .is_some_and(truthy);
        global_used = true;
        let mut c = global.clone();
        let mut report = Vec::new();
        if let Some(s) = annotation(ing, "modsecurity-snippet") {
            translate_snippet(
                s,
                &format!("{source} modsecurity-snippet"),
                &mut c,
                &mut report,
                ids,
            );
        }
        if let Some(t) = annotation(ing, "modsecurity-transaction-id") {
            report.push(ReportItem {
                kind: ReportKind::NotTranslated,
                source: source.clone(),
                line: None,
                item: format!("modsecurity-transaction-id: {t}"),
                reason: "FastWAF uses the gateway's x-request-id as the request id".into(),
            });
        }
        let engine = c.engine.unwrap_or(Engine::DetectionOnly);
        if engine == Engine::Off {
            report.push(ReportItem {
                kind: ReportKind::NotTranslated,
                source: source.clone(),
                line: None,
                item: "SecRuleEngine Off".into(),
                reason: "ModSecurity is off for this Ingress; no policy generated".into(),
            });
            out.report.extend(report);
            continue;
        }
        if c.engine.is_none() {
            report.push(ReportItem {
                kind: ReportKind::Note,
                source: source.clone(),
                line: None,
                item: "SecRuleEngine (not set)".into(),
                reason: "the modsecurity.conf bundled with ingress-nginx runs DetectionOnly; translated as mode: Monitor".into(),
            });
        }
        let crs = crs_setting || c.crs_included;
        if !crs {
            report.push(ReportItem {
                kind: ReportKind::Note,
                source: source.clone(),
                line: None,
                item: "enable-owasp-core-rules: false".into(),
                reason: "ModSecurity runs without the CRS; the policy turns signatures off".into(),
            });
        }
        let routes = route_names(ing, name, opts.route_naming);
        let signatures = SignaturesSpec {
            enabled: (!crs).then_some(false),
            detection_paranoia: c.detection_paranoia.max(c.blocking_paranoia),
            blocking_paranoia: c.blocking_paranoia,
            inbound_threshold: c.inbound_threshold,
            disabled_rules: (!c.disabled_rules.is_empty()).then(|| c.disabled_rules.clone()),
            ..SignaturesSpec::default()
        };
        let body = (c.max_body_bytes.is_some() || c.oversize.is_some()).then(|| BodyLimitsSpec {
            max_body_bytes: c.max_body_bytes.map(Quantity::Int),
            oversize_action: c.oversize,
            ..BodyLimitsSpec::default()
        });
        let settings = PolicySettings {
            mode: Some(if engine == Engine::On {
                ModeSpec::EnforceKnown
            } else {
                ModeSpec::Monitor
            }),
            signatures: (signatures != SignaturesSpec::default()).then_some(signatures),
            exclusions: (!c.exclusions.is_empty()).then(|| {
                let mut seen = BTreeSet::new();
                let mut list = c.exclusions.clone();
                list.retain(|e| seen.insert(e.name.clone()));
                list
            }),
            body_limits: body,
            ..PolicySettings::default()
        };
        let spec = FastWafPolicySpec {
            target_refs: routes
                .iter()
                .map(|r| PolicyTargetRef {
                    group: fastwaf_controller::model::GATEWAY_GROUP.to_owned(),
                    kind: "HTTPRoute".to_owned(),
                    name: r.clone(),
                    section_name: None,
                })
                .collect(),
            defaults: Some(settings),
            overrides: None,
        };
        let mut p = FastWafPolicy::new(&fastwaf_glue::names::truncate_name(name), spec);
        p.metadata.namespace = Some(ns.to_owned());
        p.metadata.annotations = Some(
            [(
                "fastwaf.franshub.io/migrated-from".to_owned(),
                format!("ingress-nginx {source}"),
            )]
            .into(),
        );
        out.policies.push(p);
        out.report.extend(report);
    }
    if global_used {
        let mut items = global_report;
        items.append(&mut out.report);
        out.report = items;
    }
    out
}

fn pick_config_map<'a>(
    docs: &'a [Value],
    wanted: Option<&str>,
) -> Result<Option<&'a Value>, String> {
    let cms: Vec<&Value> = docs
        .iter()
        .filter(|d| d.get("kind").and_then(Value::as_str) == Some("ConfigMap"))
        .collect();
    let key = |d: &Value| {
        format!(
            "{}/{}",
            d.pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or("default"),
            d.pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("")
        )
    };
    if let Some(w) = wanted {
        return cms
            .into_iter()
            .find(|d| key(d) == w)
            .map(Some)
            .ok_or_else(|| format!("ConfigMap {w} is not in the input"));
    }
    let with_keys: Vec<&Value> = cms
        .into_iter()
        .filter(|d| {
            CM_KEYS
                .iter()
                .any(|k| d.pointer("/data").and_then(|x| x.get(*k)).is_some())
        })
        .collect();
    match with_keys.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(format!(
            "several ConfigMaps carry controller keys ({}); name the controller's with --configmap",
            many.iter().map(|d| key(d)).collect::<Vec<_>>().join(", ")
        )),
    }
}

fn is_ingress(d: &Value) -> bool {
    d.get("kind").and_then(Value::as_str) == Some("Ingress")
        && d.get("apiVersion")
            .and_then(Value::as_str)
            .is_some_and(|a| a.starts_with("networking.k8s.io/") || a.starts_with("extensions/"))
}

fn read_cluster(args: &IngressNginxArgs) -> Result<Vec<Value>, String> {
    use k8s_openapi::api::core::v1::ConfigMap;
    use k8s_openapi::api::networking::v1::Ingress;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let _ = rustls_provider();
        let options = kube::config::KubeConfigOptions {
            context: args.context.clone(),
            ..Default::default()
        };
        let config = match &args.kubeconfig {
            Some(p) => {
                let kc = kube::config::Kubeconfig::read_from(p).map_err(|e| e.to_string())?;
                kube::Config::from_custom_kubeconfig(kc, &options)
                    .await
                    .map_err(|e| e.to_string())?
            }
            None if args.context.is_some() => kube::Config::from_kubeconfig(&options)
                .await
                .map_err(|e| e.to_string())?,
            None => kube::Config::infer().await.map_err(|e| e.to_string())?,
        };
        let client = kube::Client::try_from(config).map_err(|e| e.to_string())?;
        let api: kube::Api<Ingress> = match &args.namespace {
            Some(ns) => kube::Api::namespaced(client.clone(), ns),
            None => kube::Api::all(client.clone()),
        };
        let list = api
            .list(&kube::api::ListParams::default())
            .await
            .map_err(|e| format!("listing Ingresses: {e}"))?;
        let mut docs: Vec<Value> = Vec::new();
        for i in list.items {
            let mut v = serde_json::to_value(&i).map_err(|e| e.to_string())?;
            v["apiVersion"] = Value::String("networking.k8s.io/v1".into());
            v["kind"] = Value::String("Ingress".into());
            docs.push(v);
        }
        let cm_ref = args
            .configmap
            .clone()
            .unwrap_or_else(|| DEFAULT_CONFIGMAP.to_owned());
        let (ns, name) = cm_ref
            .split_once('/')
            .ok_or_else(|| format!("--configmap {cm_ref}: expected <namespace>/<name>"))?;
        let cms: kube::Api<ConfigMap> = kube::Api::namespaced(client, ns);
        match cms
            .get_opt(name)
            .await
            .map_err(|e| format!("reading ConfigMap {cm_ref}: {e}"))?
        {
            Some(cm) => {
                let mut v = serde_json::to_value(&cm).map_err(|e| e.to_string())?;
                v["apiVersion"] = Value::String("v1".into());
                v["kind"] = Value::String("ConfigMap".into());
                docs.push(v);
            }
            None => eprintln!("note: ConfigMap {cm_ref} not found; ingress-nginx defaults apply"),
        }
        Ok(docs)
    })
}

fn rustls_provider() -> Option<()> {
    fastwaf_snapshot::tls::ensure_crypto_provider();
    Some(())
}

/// The policy as written: empty lists of exclusions left out.
pub fn policy_document(p: &FastWafPolicy) -> Value {
    let mut v = serde_json::to_value(p).unwrap_or(Value::Null);
    if let Some(list) = v
        .pointer_mut("/spec/defaults/exclusions")
        .and_then(Value::as_array_mut)
    {
        for e in list.iter_mut().filter_map(Value::as_object_mut) {
            e.retain(|_, x| x.as_array().is_none_or(|a| !a.is_empty()));
        }
    }
    v
}

pub(crate) fn report_text(items: &[ReportItem]) -> String {
    let mut out = String::new();
    for i in items {
        let kind = match i.kind {
            ReportKind::NotTranslated => "not translated",
            ReportKind::Note => "note",
        };
        let line = i.line.map(|l| format!(" line {l}")).unwrap_or_default();
        out.push_str(&format!(
            "{kind}: {}{line}: {}: {}\n",
            crate::tooling::printable(&i.source),
            crate::tooling::printable(&i.item),
            crate::tooling::printable(&i.reason)
        ));
    }
    out
}

pub(crate) fn yaml(documents: &[Value]) -> Result<String, String> {
    let mut text = String::new();
    for d in documents {
        text.push_str("---\n");
        text.push_str(&serde_saphyr::to_string(d).map_err(|e| e.to_string())?);
    }
    Ok(text)
}

/// Runs `fastwaf migrate ingress-nginx`: 0 when policies were written (or nothing had
/// ModSecurity on), 1 when a generated policy fails the controller's checks, 2 for an input
/// error.
pub fn run_ingress_nginx(args: &IngressNginxArgs) -> ExitCode {
    if args.files.is_empty() && !args.from_cluster {
        eprintln!("migrate: give --file or --from-cluster");
        return ExitCode::from(2);
    }
    let mut docs = match read_document_files(&args.files) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("migrate: {e}");
            return ExitCode::from(2);
        }
    };
    if args.from_cluster {
        match read_cluster(args) {
            Ok(d) => docs.extend(d),
            Err(e) => {
                eprintln!("migrate: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let cm = match pick_config_map(&docs, args.configmap.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("migrate: {e}");
            return ExitCode::from(2);
        }
    };
    let ingresses: Vec<Value> = docs
        .iter()
        .filter(|d| is_ingress(d))
        .filter(|d| {
            args.namespace.as_deref().is_none_or(|ns| {
                d.pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    == ns
            })
        })
        .cloned()
        .collect();
    let opts = TranslateOptions {
        route_naming: args.route_name,
        ingress_class: args.ingress_class.clone(),
    };
    let mut t = translate(&ingresses, cm, &opts, &CrsIds::default());
    let write = args.route_policies.is_some();
    let routes =
        crate::migrate_routes::translate_routes(&ingresses, cm, &opts, write, &mut t.report);
    let documents: Vec<Value> = t.policies.iter().map(policy_document).collect();
    let (text, route_text) = match (yaml(&documents), yaml(&routes)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("migrate: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut code = ExitCode::SUCCESS;
    if !args.no_check && !t.policies.is_empty() {
        let input = crate::tooling::new_input(documents);
        match crate::tooling::run_offline(input) {
            Ok(r) => {
                for (k, list) in r.failures() {
                    code = ExitCode::FAILURE;
                    for (ty, reason, message) in list {
                        eprintln!(
                            "error: generated {}: {} {reason}: {}",
                            crate::tooling::printable(&k.to_string()),
                            crate::tooling::printable(&ty),
                            crate::tooling::printable(&message)
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("migrate: checking the generated policies: {e}");
                code = ExitCode::FAILURE;
            }
        }
    }
    match &args.out {
        Some(p) => {
            if let Err(e) = std::fs::write(p, &text) {
                eprintln!("migrate: {}: {e}", p.display());
                return ExitCode::from(2);
            }
        }
        None => print!("{text}"),
    }
    if let Some(p) = &args.route_policies {
        if let Err(e) = std::fs::write(p, &route_text) {
            eprintln!("migrate: {}: {e}", p.display());
            return ExitCode::from(2);
        }
        eprintln!("{} route policy(ies) generated", routes.len());
    }
    eprint!("{}", report_text(&t.report));
    eprintln!(
        "{} Ingress(es) read, {} policy(ies) generated targeting HTTPRoutes named {}; {} item(s) not translated",
        ingresses.len(),
        t.policies.len(),
        match args.route_name {
            RouteNaming::Ingress => "like the Ingress",
            RouteNaming::IngressHost => "<ingress>-<host>",
        },
        t.report
            .iter()
            .filter(|r| r.kind == ReportKind::NotTranslated)
            .count()
    );
    if let Some(p) = &args.report {
        let body = serde_json::json!({"policies": t.policies.len(), "routePolicies": routes.len(), "items": t.report});
        if let Err(e) = std::fs::write(p, body.to_string()) {
            eprintln!("migrate: {}: {e}", p.display());
            return ExitCode::from(2);
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> Vec<String> {
        [
            "942100",
            "942110",
            "942110.full",
            "942200",
            "920100",
            "949110",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn snippet(text: &str) -> (Collected, Vec<ReportItem>) {
        let mut c = Collected::default();
        let mut r = Vec::new();
        translate_snippet(text, "test", &mut c, &mut r, &ids());
        (c, r)
    }

    fn not_translated(r: &[ReportItem]) -> Vec<&str> {
        r.iter()
            .filter(|i| i.kind == ReportKind::NotTranslated)
            .map(|i| i.reason.as_str())
            .collect()
    }

    fn excl(rule_ids: &[&str], tags: &[&str], paths: &[&str], fields: &[&str]) -> Shape {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        (v(rule_ids), v(tags), v(paths), v(fields))
    }

    type Shape = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

    fn shape(c: &Collected) -> Vec<Shape> {
        c.exclusions
            .iter()
            .map(|e| {
                (
                    e.rule_ids.clone(),
                    e.tags.clone(),
                    e.paths.clone(),
                    e.fields.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn rule_engine() {
        for (text, want) in [
            ("SecRuleEngine On", Some(Engine::On)),
            ("SecRuleEngine DetectionOnly", Some(Engine::DetectionOnly)),
            ("SecRuleEngine Off", Some(Engine::Off)),
            ("secruleengine on", Some(Engine::On)),
            ("SecRuleEngine Maybe", None),
        ] {
            let (c, r) = snippet(text);
            assert_eq!(c.engine, want, "{text}");
            assert_eq!(r.is_empty(), want.is_some(), "{text}: {r:?}");
        }
    }

    #[test]
    fn remove_by_id() {
        for (text, want, bad) in [
            ("SecRuleRemoveById 942100", vec!["942100"], 0),
            (
                "SecRuleRemoveById 942100 920100",
                vec!["942100", "920100"],
                0,
            ),
            (
                "SecRuleRemoveById \"942100,942200\"",
                vec!["942100", "942200"],
                0,
            ),
            (
                "SecRuleRemoveById 942100-942199",
                vec!["942100", "942110"],
                0,
            ),
            ("SecRuleRemoveById abc", vec![], 1),
        ] {
            let (c, r) = snippet(text);
            assert_eq!(c.disabled_rules, want, "{text}");
            assert_eq!(not_translated(&r).len(), bad, "{text}: {r:?}");
        }
    }

    #[test]
    fn remove_by_tag() {
        let (c, r) = snippet("SecRuleRemoveByTag attack-sqli");
        assert!(r.is_empty());
        assert_eq!(shape(&c), vec![excl(&[], &["attack-sqli"], &["/*"], &[])]);
    }

    #[test]
    fn update_target_by_id_and_tag() {
        for (text, want, bad) in [
            (
                "SecRuleUpdateTargetById 942100 \"!ARGS:password\"",
                vec![excl(&["942100"], &[], &[], &["password"])],
                0,
            ),
            (
                "SecRuleUpdateTargetById 942100 \"!ARGS_GET:q|!ARGS_POST:body|!REQUEST_COOKIES:sid|!REQUEST_HEADERS:User-Agent\"",
                vec![excl(
                    &["942100"],
                    &[],
                    &[],
                    &[
                        "/query/q",
                        "/body/body",
                        "/cookies/sid",
                        "/headers/user-agent",
                    ],
                )],
                0,
            ),
            (
                "SecRuleUpdateTargetById 942100 \"!ARGS:/^json\\./\"",
                vec![],
                1,
            ),
            ("SecRuleUpdateTargetById 942100 ARGS:extra", vec![], 1),
            ("SecRuleUpdateTargetById 942100 !ARGS", vec![], 1),
            (
                "SecRuleUpdateTargetByTag attack-xss \"!ARGS:html\"",
                vec![excl(&[], &["attack-xss"], &[], &["html"])],
                0,
            ),
        ] {
            let (c, r) = snippet(text);
            assert_eq!(shape(&c), want, "{text}");
            assert_eq!(not_translated(&r).len(), bad, "{text}: {r:?}");
        }
    }

    #[test]
    fn paranoia_and_thresholds() {
        for (text, det, block, thr, bad) in [
            (
                "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=2\"",
                None,
                Some(2),
                None,
                0,
            ),
            (
                "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.paranoia_level=3\"",
                Some(3),
                Some(3),
                None,
                0,
            ),
            (
                "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.detection_paranoia_level=4\"",
                Some(4),
                None,
                None,
                0,
            ),
            (
                "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.executing_paranoia_level=2\"",
                Some(2),
                None,
                None,
                0,
            ),
            (
                "SecAction \"id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=10,setvar:tx.outbound_anomaly_score_threshold=8\"",
                None,
                None,
                Some(10),
                1,
            ),
            (
                "SecAction \"id:900200,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET POST'\"",
                None,
                None,
                None,
                1,
            ),
            (
                "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=9\"",
                None,
                None,
                None,
                1,
            ),
        ] {
            let (c, r) = snippet(text);
            assert_eq!(
                (
                    c.detection_paranoia,
                    c.blocking_paranoia,
                    c.inbound_threshold
                ),
                (det, block, thr),
                "{text}"
            );
            assert_eq!(not_translated(&r).len(), bad, "{text}: {r:?}");
        }
    }

    #[test]
    fn simple_rule_exclusions() {
        for (text, want, bad) in [
            (
                "SecRule REQUEST_URI \"@beginsWith /api/upload\" \"id:1001,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"",
                vec![excl(&["942100"], &[], &["/api/upload/*"], &[])],
                0,
            ),
            (
                "SecRule REQUEST_FILENAME \"@streq /login\" \"id:1002,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:password\"",
                vec![excl(&["942100"], &[], &["/login"], &["password"])],
                0,
            ),
            (
                "SecRule REQUEST_URI \"^/admin/\" \"id:1003,phase:1,pass,nolog,ctl:ruleRemoveByTag=attack-xss\"",
                vec![excl(&[], &["attack-xss"], &["/admin/*"], &[])],
                0,
            ),
            (
                "SecRule REQUEST_URI \"@rx ^/exact$\" \"id:1004,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS_POST:q\"",
                vec![excl(&[], &["attack-sqli"], &["/exact"], &["/body/q"])],
                0,
            ),
            (
                "SecRule REQUEST_URI \"@beginsWith /x\" \"id:1005,phase:1,pass,nolog,ctl:ruleRemoveById=942100-942199\"",
                vec![excl(&["942100", "942110"], &[], &["/x/*"], &[])],
                0,
            ),
            (
                "SecRule REQUEST_URI \"@beginsWith /x\" \"id:1006,phase:1,pass,nolog,ctl:ruleEngine=Off\"",
                vec![],
                1,
            ),
            (
                "SecRule REQUEST_URI \"@rx ^/(a|b)\" \"id:1007,phase:1,pass,nolog,ctl:ruleRemoveById=942100\"",
                vec![],
                1,
            ),
            (
                "SecRule ARGS \"@contains evil\" \"id:1008,phase:2,deny,status:403\"",
                vec![],
                1,
            ),
            (
                "SecRule REQUEST_URI \"@beginsWith /x\" \"id:1009,phase:1,deny,ctl:ruleRemoveById=942100\"",
                vec![],
                1,
            ),
            (
                "SecRule REQUEST_HEADERS:Host \"@streq a\" \"id:1010,phase:1,pass,ctl:ruleRemoveById=942100\"",
                vec![],
                1,
            ),
        ] {
            let (c, r) = snippet(text);
            assert_eq!(shape(&c), want, "{text}");
            assert_eq!(not_translated(&r).len(), bad, "{text}: {r:?}");
        }
    }

    #[test]
    fn body_limits_include_and_others() {
        let (c, r) = snippet(
            "SecRequestBodyLimit 2097152\nSecRequestBodyLimitAction ProcessPartial\nInclude /etc/nginx/owasp-modsecurity-crs/nginx-modsecurity.conf\nSecAuditEngine RelevantOnly\nSecResponseBodyAccess On\nSecFoo bar\nSecRule ARGS \"unterminated",
        );
        assert_eq!(c.max_body_bytes, Some(2_097_152));
        assert_eq!(c.oversize, Some(OversizeActionSpec::AllowUninspected));
        assert!(c.crs_included);
        let nt = not_translated(&r);
        assert_eq!(nt.len(), 4, "{r:?}");
        assert!(nt.iter().any(|x| x.contains("audit")));
        assert!(nt.iter().any(|x| x.contains("unsupported directive")));
        assert!(nt.iter().any(|x| x.contains("does not parse")));
        let (c, r) = snippet("SecRequestBodyLimit 104857600\nSecRequestBodyLimitAction Reject");
        assert_eq!(c.max_body_bytes, Some(16 * 1024 * 1024));
        assert_eq!(c.oversize, Some(OversizeActionSpec::Block));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, ReportKind::Note);
    }

    fn ingress(name: &str, annotations: &[(&str, &str)], hosts: &[&str]) -> Value {
        let mut a = serde_json::Map::new();
        for (k, v) in annotations {
            a.insert(
                format!("{ANNOTATION_PREFIX}{k}"),
                Value::String((*v).to_owned()),
            );
        }
        let rules: Vec<Value> = hosts
            .iter()
            .map(|h| serde_json::json!({"host": h}))
            .collect();
        serde_json::json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
            "metadata": {"name": name, "namespace": "shop", "annotations": a},
            "spec": {"ingressClassName": "nginx", "rules": rules},
        })
    }

    #[test]
    fn ingress_annotations_and_config_map() {
        let cm = serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "ingress-nginx-controller", "namespace": "ingress-nginx"},
            "data": {"enable-modsecurity": "true", "enable-owasp-modsecurity-crs": "true",
                     "modsecurity-snippet": "SecRuleEngine On\nSecRuleRemoveById 920100"},
        });
        let ings = vec![
            ingress(
                "orders",
                &[(
                    "modsecurity-snippet",
                    "SecRuleRemoveById 942100\nSecRuleEngine DetectionOnly",
                )],
                &["shop.example.com"],
            ),
            ingress("off", &[("enable-modsecurity", "false")], &[]),
            ingress(
                "plain",
                &[
                    ("enable-owasp-core-rules", "false"),
                    ("modsecurity-transaction-id", "$request_id"),
                ],
                &["a.example.com", "b.example.com"],
            ),
        ];
        let t = translate(&ings, Some(&cm), &TranslateOptions::default(), &ids());
        assert_eq!(t.policies.len(), 2);
        let orders = &t.policies[0];
        assert_eq!(orders.metadata.name.as_deref(), Some("orders"));
        assert_eq!(orders.spec.target_refs[0].name, "orders");
        let d = orders.spec.defaults.as_ref().unwrap();
        assert_eq!(
            d.mode,
            Some(ModeSpec::Monitor),
            "the Ingress snippet runs after the ConfigMap's"
        );
        assert_eq!(
            d.signatures.as_ref().unwrap().disabled_rules.as_deref(),
            Some(&["920100".to_owned(), "942100".to_owned()][..])
        );
        let plain = &t.policies[1];
        let d = plain.spec.defaults.as_ref().unwrap();
        assert_eq!(d.mode, Some(ModeSpec::EnforceKnown));
        assert_eq!(d.signatures.as_ref().unwrap().enabled, Some(false));
        assert!(
            t.report
                .iter()
                .any(|i| i.item.starts_with("modsecurity-transaction-id"))
        );

        let t = translate(
            &ings,
            Some(&cm),
            &TranslateOptions {
                route_naming: RouteNaming::IngressHost,
                ingress_class: None,
            },
            &ids(),
        );
        let names: Vec<&str> = t.policies[1]
            .spec
            .target_refs
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, vec!["plain-a-example-com", "plain-b-example-com"]);

        let t = translate(&ings, None, &TranslateOptions::default(), &ids());
        assert!(t.policies.is_empty(), "ModSecurity is off by default");

        let only = vec![ingress("orders", &[("enable-modsecurity", "true")], &[])];
        let t = translate(&only, None, &TranslateOptions::default(), &ids());
        let d = t.policies[0].spec.defaults.as_ref().unwrap();
        assert_eq!(
            d.mode,
            Some(ModeSpec::Monitor),
            "DetectionOnly is the bundled default"
        );
        assert!(t.report.iter().any(|i| i.reason.contains("DetectionOnly")));
        let t = translate(
            &only,
            None,
            &TranslateOptions {
                route_naming: RouteNaming::IngressHost,
                ingress_class: Some("other".into()),
            },
            &ids(),
        );
        assert!(t.policies.is_empty(), "class filter");
    }

    #[test]
    fn engine_off_generates_no_policy() {
        let ings = vec![ingress(
            "x",
            &[
                ("enable-modsecurity", "true"),
                ("modsecurity-snippet", "SecRuleEngine Off"),
            ],
            &[],
        )];
        let t = translate(&ings, None, &TranslateOptions::default(), &ids());
        assert!(t.policies.is_empty());
        assert!(t.report.iter().any(|i| i.item == "SecRuleEngine Off"));
    }

    #[test]
    fn picks_the_config_map_with_modsecurity_keys() {
        let docs = vec![
            serde_json::json!({"kind": "ConfigMap", "metadata": {"name": "a", "namespace": "x"}, "data": {"other": "1"}}),
            serde_json::json!({"kind": "ConfigMap", "metadata": {"name": "b", "namespace": "y"}, "data": {"enable-modsecurity": "true"}}),
        ];
        let cm = pick_config_map(&docs, None).unwrap().unwrap();
        assert_eq!(cm["metadata"]["name"], "b");
        assert!(pick_config_map(&docs, Some("x/a")).unwrap().is_some());
        assert!(pick_config_map(&docs, Some("x/zz")).is_err());
    }
}
