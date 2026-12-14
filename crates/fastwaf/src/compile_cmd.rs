//! `fastwaf compile` and `fastwaf glue`: the controller's offline reconcile
//! ([`fastwaf_controller::offline`]) printed as diagnostics, glue and a snapshot.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use fastwaf_controller::build::Resolution;
use fastwaf_controller::offline::OfflineResult;
use fastwaf_core::{Diagnostic, Severity};
use fastwaf_dataplane::source::write_snapshot_dir;
use serde_json::{Value, json};

use crate::tooling::{
    OfflineArgs, engine_snapshot, offline_input, print_notes, printable, run_offline,
};

/// `fastwaf compile` flags.
#[derive(Debug, Clone, Args)]
pub struct CompileArgs {
    /// Inputs.
    #[command(flatten)]
    pub input: OfflineArgs,
    /// Write the snapshot directory the data plane would receive (load it with
    /// `fastwaf dataplane --snapshot-dir`).
    #[arg(long)]
    pub snapshot_out: Option<PathBuf>,
    /// Print one JSON document instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `fastwaf glue` flags. `--policy` takes the input files and, as `<namespace>/<name>` (a value
/// that is not an existing path), the policy whose glue is printed; default: every policy.
#[derive(Debug, Clone, Args)]
pub struct GlueArgs {
    /// Inputs.
    #[command(flatten)]
    pub input: OfflineArgs,
}

/// True for `<namespace>/<name>` with DNS-1123 parts.
fn is_policy_name(s: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 253
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    };
    matches!(s.split_once('/'), Some((a, b)) if part(a) && part(b) && !b.contains('/'))
}

/// Splits `--policy` values into input paths and the selected policy name.
pub fn split_glue_args(args: &GlueArgs) -> Result<(OfflineArgs, Option<String>), String> {
    let mut input = args.input.clone();
    let mut name = None;
    input.policies.clear();
    for p in &args.input.policies {
        let text = p.to_string_lossy();
        if !p.exists() && is_policy_name(&text) {
            if name.replace(text.into_owned()).is_some() {
                return Err("name one policy (<namespace>/<name>) at most".to_owned());
            }
        } else {
            input.policies.push(p.clone());
        }
    }
    if input.policies.is_empty() {
        return Err("--policy needs at least one policy file".to_owned());
    }
    Ok((input, name))
}

fn diag_json(d: &Diagnostic) -> Value {
    json!({
        "severity": match d.severity { Severity::Error => "error", Severity::Warning => "warning" },
        "code": d.code,
        "source": d.source,
        "pointer": d.pointer,
        "message": d.message,
    })
}

fn diag_line(d: &Diagnostic) -> String {
    let sev = match d.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let at = format!(
        "{}{}",
        d.source.as_deref().unwrap_or(""),
        d.pointer.as_deref().unwrap_or("")
    );
    if at.is_empty() {
        format!("{sev}: {} {}", d.code, d.message)
    } else {
        format!("{sev}: {} {at}: {}", d.code, d.message)
    }
}

/// Every diagnostic of a policy's resolution: the errors of an invalid generation, or the
/// import and lowering warnings of a resolved one.
fn diagnostics(result: &OfflineResult, key: &fastwaf_core::PolicyKey) -> Vec<Diagnostic> {
    match result.resolutions.get(key).map(|r| &r.current) {
        Some(Resolution::Invalid { diagnostics }) => diagnostics.clone(),
        Some(Resolution::Ok(rp)) => rp.warnings.clone(),
        _ => Vec::new(),
    }
}

/// The JSON report of `fastwaf compile --json`.
pub fn compile_report(result: &OfflineResult) -> Value {
    let failures = result.failures();
    let policies: Vec<Value> = result
        .statuses
        .iter()
        .map(|(k, s)| {
            json!({
                "name": k.to_string(),
                "state": fastwaf_controller::status::policy_state(s),
                "ok": !failures.iter().any(|(f, _)| f == k),
                "status": s,
                "diagnostics": diagnostics(result, k).iter().map(diag_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "ok": failures.is_empty(),
        "policies": policies,
        "notes": result.notes,
        "bindings": result.plan.bindings,
        "glue": result.plan.glue_objects.iter().map(|o| format!(
            "{}/{}/{}",
            o.types.as_ref().map(|t| t.kind.as_str()).unwrap_or(""),
            o.metadata.namespace.as_deref().unwrap_or(""),
            o.metadata.name.as_deref().unwrap_or(""),
        )).collect::<Vec<_>>(),
        "snapshot": {
            "digest": result.manifest.digest.to_string(),
            "objects": result.manifest.objects.len(),
        },
        "failOpenExtensions": result.plan.fail_open_extensions.iter().map(|f| json!({
            "kind": "GatewayExtension",
            "namespace": f.extension.namespace,
            "name": f.extension.name,
            "filter": f.extension.filter.field(),
            "failOpen": f.extension.fail_open,
            "policies": f.policies.keys().map(ToString::to_string).collect::<Vec<_>>(),
            "message": f.message(),
        })).collect::<Vec<_>>(),
    })
}

fn print_text(result: &OfflineResult) {
    let failures = result.failures();
    for (k, s) in &result.statuses {
        println!(
            "FastWafPolicy {}: {}",
            printable(&k.to_string()),
            fastwaf_controller::status::policy_state(s)
        );
        for a in &s.ancestors {
            let r = &a.ancestor_ref;
            println!(
                "  ancestor {}/{}/{}{}",
                printable(r.kind.as_deref().unwrap_or("Gateway")),
                printable(r.namespace.as_deref().unwrap_or("")),
                printable(&r.name),
                r.section_name
                    .as_ref()
                    .map(|x| format!("/{}", printable(x)))
                    .unwrap_or_default()
            );
            for c in &a.conditions {
                if c.message.is_empty() {
                    println!("    {} {} {}", c.r#type, c.status, c.reason);
                } else {
                    println!(
                        "    {} {} {}: {}",
                        c.r#type,
                        c.status,
                        c.reason,
                        printable(&c.message)
                    );
                }
            }
        }
        for o in &s.openapi {
            println!(
                "  openapi {}: {} operations, {} warnings ({})",
                printable(&o.name),
                o.operations,
                o.warnings,
                o.digest
            );
        }
        for w in &s.warnings {
            println!("  warning: {}", printable(w));
        }
        for d in diagnostics(result, k) {
            println!("  {}", printable(&diag_line(&d)));
        }
    }
    for f in &result.plan.fail_open_extensions {
        println!("warning: {}", printable(&f.message()));
    }
    println!(
        "bindings: {} route, {} glue; glue objects: {}; snapshot {} ({} objects)",
        result.plan.bindings.routes.len(),
        result.plan.bindings.glue.len(),
        result.plan.glue_objects.len(),
        result.manifest.digest,
        result.manifest.objects.len()
    );
    if !failures.is_empty() {
        println!("{} policy(ies) with errors", failures.len());
    }
}

/// Runs `fastwaf compile`: 0 when every policy is accepted with resolved references, 1 when
/// one is not, 2 for an input error.
pub fn run_compile(args: &CompileArgs) -> ExitCode {
    let result = match offline_input(&args.input, false).and_then(run_offline) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("compile: {e}");
            return ExitCode::from(2);
        }
    };
    print_notes(&result);
    if let Err(e) = engine_snapshot(&result) {
        eprintln!("compile: {e}");
        return ExitCode::FAILURE;
    }
    if let Some(dir) = &args.snapshot_out
        && let Err(e) = write_snapshot_dir(dir, &result.manifest, &result.objects)
    {
        eprintln!("compile: cannot write {}: {e}", dir.display());
        return ExitCode::from(2);
    }
    if args.json {
        println!("{}", compile_report(&result));
    } else {
        print_text(&result);
    }
    if result.failures().is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn yaml(v: &impl serde::Serialize) -> Result<String, String> {
    serde_saphyr::to_string(v).map_err(|e| e.to_string())
}

/// The text `fastwaf glue` prints: the glue objects as YAML documents, then the manual steps.
pub fn glue_text(result: &OfflineResult, only: Option<&str>) -> Result<String, String> {
    let selected = match only {
        Some(p) => Some(
            result
                .world
                .policies
                .iter()
                .find(|v| v.key.to_string() == p)
                .ok_or_else(|| format!("no FastWafPolicy {p} in the input"))?,
        ),
        None => None,
    };
    let wanted = |o: &kube::core::DynamicObject| -> bool {
        let Some(view) = selected else {
            return true;
        };
        let labels = o.metadata.labels.clone().unwrap_or_default();
        if let Some(uid) = labels.get(fastwaf_glue::names::LABEL_POLICY_UID) {
            return *uid == fastwaf_glue::names::truncate_name(&view.uid);
        }
        let Some(gw) = labels.get(fastwaf_glue::names::LABEL_GATEWAY) else {
            return true;
        };
        result
            .plan
            .ancestors
            .get(&view.key)
            .into_iter()
            .flat_map(|m| m.keys())
            .any(|a| {
                a.kind.as_deref() == Some("Gateway")
                    && fastwaf_glue::names::truncate_name(&a.name) == *gw
                    && a.namespace.as_deref() == o.metadata.namespace.as_deref()
            })
    };
    let mut out = String::new();
    let mut count = 0;
    for o in &result.plan.glue_objects {
        if !wanted(o) {
            continue;
        }
        out.push_str("---\n");
        out.push_str(&yaml(o)?);
        count += 1;
    }
    for o in &result.plan.route_patches {
        out.push_str(
            "# HTTPRoute patch the controller applies (traefik.routeAttachment: patch)\n---\n",
        );
        out.push_str(&yaml(o)?);
    }
    let mut manual = String::new();
    for m in &result.manual {
        manual.push_str(&format!(
            "# Add to spec.rules[{}].filters of HTTPRoute {}/{} (first filter):\n",
            m.rules
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            printable(&m.route.namespace),
            printable(&m.route.name)
        ));
        let snippet = yaml(&vec![m.filter.clone()])?;
        for line in snippet.lines() {
            manual.push_str(&format!("#   {}\n", printable(line)));
        }
    }
    for (k, issues) in &result.plan.issues {
        if only.is_some_and(|p| p != k.to_string()) {
            continue;
        }
        for (anc, set) in issues {
            for i in set {
                if i.reason == "ExtensionRefMissing" {
                    continue;
                }
                manual.push_str(&format!(
                    "# {} on {}/{}/{}: {} {}\n",
                    printable(&k.to_string()),
                    printable(anc.kind.as_deref().unwrap_or("Gateway")),
                    printable(anc.namespace.as_deref().unwrap_or("")),
                    printable(&anc.name),
                    i.reason,
                    printable(&i.message)
                ));
            }
        }
    }
    for f in &result.plan.fail_open_extensions {
        if only.is_some_and(|p| !f.policies.keys().any(|k| k.to_string() == p)) {
            continue;
        }
        manual.push_str(&format!(
            "# {} {}\n",
            fastwaf_controller::failopen::REASON,
            printable(&f.message())
        ));
    }
    if !manual.is_empty() {
        out.push_str("# Manual steps\n");
        out.push_str(&manual);
    }
    if count == 0 && result.plan.route_patches.is_empty() && manual.is_empty() {
        out.push_str("# no glue: the policy targets nothing that a gateway integration covers\n");
    }
    Ok(out)
}

/// Runs `fastwaf glue`.
pub fn run_glue(args: &GlueArgs) -> ExitCode {
    let (input, name) = match split_glue_args(args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("glue: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match offline_input(&input, false).and_then(run_offline) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("glue: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(p) = &name
        && !result.statuses.iter().any(|(k, _)| k.to_string() == *p)
    {
        eprintln!("glue: no FastWafPolicy {p} in the input");
        return ExitCode::from(2);
    }
    print_notes(&result);
    for (k, list) in result.failures() {
        for (t, reason, message) in list {
            eprintln!(
                "error: {}: {} {reason}: {}",
                printable(&k.to_string()),
                printable(&t),
                printable(&message)
            );
        }
    }
    match glue_text(&result, name.as_deref()) {
        Ok(t) => {
            print!("{t}");
            if result.failures().is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("glue: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_controller::build::BuiltinRules;
    use fastwaf_controller::offline::{OfflineInput, read_documents};
    use fastwaf_ir::RuleSet;

    const POLICIES: &str = r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults: {mode: monitor}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: billing-api, namespace: billing}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: billing}]
  defaults: {mode: monitor}
"#;

    fn result(kind: fastwaf_core::GatewayKind) -> OfflineResult {
        let mut input = OfflineInput::new(read_documents(POLICIES).unwrap());
        input.gateway_kind = kind;
        input.builtin = Some(
            BuiltinRules::from_rule_set(RuleSet {
                name: "crs".into(),
                version: "0".into(),
                rules: vec![],
            })
            .unwrap(),
        );
        crate::tooling::run_offline(input).unwrap()
    }

    #[test]
    fn glue_of_one_policy_only() {
        let r = result(fastwaf_core::GatewayKind::Kgateway);
        let all = glue_text(&r, None).unwrap();
        assert!(all.contains("fastwaf-orders-api") && all.contains("fastwaf-billing-api"));
        let one = glue_text(&r, Some("shop/orders-api")).unwrap();
        assert!(one.contains("fastwaf-orders-api"), "{one}");
        assert!(!one.contains("fastwaf-billing-api"), "{one}");
        assert!(glue_text(&r, Some("shop/none")).is_err());
        let report = compile_report(&r);
        assert_eq!(report["ok"], true);
        assert_eq!(report["policies"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn glue_reports_user_extensions_that_fail_open() {
        let text = format!(
            "{POLICIES}---\n{}",
            r#"apiVersion: gateway.kgateway.dev/v1alpha1
kind: GatewayExtension
metadata: {name: my-waf, namespace: shop}
spec:
  extProc:
    failOpen: true
    grpcService:
      backendRef: {name: fastwaf-dataplane, namespace: fastwaf-system, port: 9002}
---
apiVersion: gateway.kgateway.dev/v1alpha1
kind: TrafficPolicy
metadata: {name: my-waf, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  extProc:
    extensionRef: {name: my-waf}
"#
        );
        let mut input = OfflineInput::new(read_documents(&text).unwrap());
        input.gateway_kind = fastwaf_core::GatewayKind::Kgateway;
        input.builtin = Some(
            BuiltinRules::from_rule_set(RuleSet {
                name: "crs".into(),
                version: "0".into(),
                rules: vec![],
            })
            .unwrap(),
        );
        let r = crate::tooling::run_offline(input).unwrap();
        let all = glue_text(&r, None).unwrap();
        assert!(
            all.contains("# GatewayFailOpen GatewayExtension shop/my-waf sends extProc"),
            "{all}"
        );
        assert!(all.contains("FastWafPolicy shop/orders-api"), "{all}");
        let other = glue_text(&r, Some("billing/billing-api")).unwrap();
        assert!(!other.contains("GatewayFailOpen"), "{other}");
        let report = compile_report(&r);
        assert_eq!(report["ok"], true);
        assert_eq!(report["failOpenExtensions"][0]["name"], "my-waf");
        assert_eq!(report["failOpenExtensions"][0]["failOpen"], true);
        assert_eq!(
            report["failOpenExtensions"][0]["policies"],
            json!(["shop/orders-api"])
        );
    }

    #[test]
    fn glue_policy_names_and_files() {
        assert!(is_policy_name("shop/orders-api"));
        assert!(!is_policy_name("shop/orders/x"));
        assert!(!is_policy_name("Shop/orders"));
        assert!(!is_policy_name("orders.yaml"));
        let args = GlueArgs {
            input: crate::tooling::OfflineArgs {
                policies: vec!["Cargo.toml".into(), "shop/orders-api".into()],
                specs: vec![],
                config: None,
                gateway_kind: fastwaf_core::GatewayKind::EnvoyGateway,
                namespace: "default".into(),
                dataplane_namespace: "fastwaf-system".into(),
                file_root: None,
                cve_packs: vec![],
            },
        };
        let (input, name) = split_glue_args(&args).unwrap();
        assert_eq!(input.policies, vec![PathBuf::from("Cargo.toml")]);
        assert_eq!(name.as_deref(), Some("shop/orders-api"));
    }
}
