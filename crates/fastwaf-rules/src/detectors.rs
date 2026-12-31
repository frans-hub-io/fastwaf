//! Built-in field-level detectors `sqli` and `xss` over `fastwaf-libinjection` (ADR-12,
//! FW-R42), implementing the core [`Detector`] / [`CompiledDetector`] traits.
//!
//! Rules use them through `match: {detect: sqli}`; the rule evaluator treats any finding a
//! detector pushes for a field as "the rule matched" and reports the rule's own finding (id,
//! family, paranoia, severity score). The detector's own finding (kind `detector`, score 0,
//! not counted) is only visible to callers that invoke a detector directly.

use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledDetector, Detector, Diagnostic, Feature, FieldRef, Finding, FindingKind,
    Findings, InspectError, MatchMeta, MediaRange, TxView, XssMeta,
};
use fastwaf_libinjection::{Stopped, detect_sqli_span_until, detect_xss_reason_until};

/// The `sqli` detector (libinjection SQLi tokenizer and fingerprints).
#[derive(Clone, Copy, Debug, Default)]
pub struct SqliDetector;

/// The `xss` detector (libinjection HTML5 tokenizer XSS check).
#[derive(Clone, Copy, Debug, Default)]
pub struct XssDetector;

/// The built-in detectors, for the Community plugin registry.
pub fn builtin_detectors() -> Vec<Arc<dyn Detector>> {
    vec![Arc::new(SqliDetector), Arc::new(XssDetector)]
}

fn check_config(id: &str, config: &serde_json::Value) -> Result<(), CompileError> {
    match config {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::Object(m) if m.is_empty() => Ok(()),
        _ => Err(CompileError::from_diagnostic(Diagnostic::error(
            codes::RULE_INVALID,
            format!("detector {id} takes no configuration"),
        ))),
    }
}

impl Detector for SqliDetector {
    fn id(&self) -> &'static str {
        "sqli"
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        check_config(self.id(), config)?;
        Ok(Box::new(CompiledLibinjection { kind: Kind::Sqli }))
    }
}

impl Detector for XssDetector {
    fn id(&self) -> &'static str {
        "xss"
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        check_config(self.id(), config)?;
        Ok(Box::new(CompiledLibinjection { kind: Kind::Xss }))
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Sqli,
    Xss,
}

struct CompiledLibinjection {
    kind: Kind,
}

impl CompiledDetector for CompiledLibinjection {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn value_only(&self) -> bool {
        true
    }

    fn inspect_field(&self, field: &FieldRef<'_>, out: &mut Findings) {
        self.inspect_field_until(field, &|| false, out);
    }

    fn inspect_field_until(
        &self,
        field: &FieldRef<'_>,
        stop: &(dyn Fn() -> bool + Sync),
        out: &mut Findings,
    ) -> bool {
        let (meta, id) = match self.kind {
            Kind::Sqli => (
                match detect_sqli_span_until(field.value, stop) {
                    Ok(found) => found,
                    Err(Stopped) => return false,
                }
                .map(|s| MatchMeta {
                    fingerprint: Some(s.matched.as_str().to_owned()),
                    offset: u32::try_from(s.offset).ok(),
                    length: u32::try_from(s.length).ok(),
                    ..MatchMeta::default()
                }),
                "sqli",
            ),
            Kind::Xss => (
                match detect_xss_reason_until(field.value, stop) {
                    Ok(found) => found,
                    Err(Stopped) => return false,
                }
                .map(|x| MatchMeta {
                    xss: Some(XssMeta {
                        context: x.context.as_str().to_owned(),
                        trigger: x.trigger.as_str().to_owned(),
                        entry: x.entry,
                    }),
                    offset: u32::try_from(x.offset).ok(),
                    length: u32::try_from(x.length).ok(),
                    ..MatchMeta::default()
                }),
                "xss",
            ),
        };
        if let Some(meta) = meta {
            out.push(Finding {
                kind: FindingKind::Detector,
                rule: Some(id.to_owned()),
                family: Some(id.to_owned()),
                paranoia: None,
                class: None,
                keyword: None,
                score: 0,
                counted: false,
                location: field.location,
                field: (!field.name.is_empty()).then(|| field.name.to_owned()),
                transforms: Vec::new(),
                excluded_by: None,
                severity: None,
                above_blocking_paranoia: false,
                match_meta: Some(Box::new(meta)),
            });
        }
        true
    }

    fn inspect_body(
        &self,
        _body: &[u8],
        _ctx: &TxView<'_>,
        _out: &mut Findings,
    ) -> Result<(), InspectError> {
        Ok(())
    }
}
