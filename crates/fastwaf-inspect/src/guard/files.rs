//! Uploaded files through an external scanner (`file-scan`). The scanner belongs to the
//! installation ([`fastwaf_core::FileScanner`]); a policy only turns it on.

use std::sync::Arc;

use bytes::Bytes;
use fastwaf_core::{
    BoxFut, CompileError, CompiledGuard, Feature, FileScanner, GuardDecision, GuardHit, GuardVisit,
    HeadFacts, PluginContext, Reason, RequestGuard, ResponseHead, ScanOutcome,
};
use fastwaf_ir::plugins::{FileScanIr, ids};

use crate::guard::invalid_rule;

/// Longest name of a finding that is kept.
const MAX_NAME: usize = 80;

/// The `file-scan` plugin.
pub struct FileScan;

struct Compiled {
    block: bool,
}

struct Visit {
    scanner: Arc<dyn FileScanner>,
    block: bool,
}

impl RequestGuard for FileScan {
    fn id(&self) -> &'static str {
        ids::FILE_SCAN
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let ir: FileScanIr = serde_json::from_value(cx.config().clone())
            .map_err(|e| invalid_rule(ids::FILE_SCAN, e.to_string()))?;
        Ok(Box::new(Compiled { block: ir.block }))
    }
}

impl CompiledGuard for Compiled {
    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        // Offline tools have no scanner.
        let visit = head.tx.file_scanner.map(|s| {
            Box::new(Visit {
                scanner: Arc::clone(s),
                block: self.block,
            }) as Box<dyn GuardVisit>
        });
        (GuardDecision::Pass, visit)
    }
}

/// The scanner's name for a finding as a part of a rule id.
fn rule(name: &str) -> String {
    let clean: String = name
        .chars()
        .take(MAX_NAME)
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || "-_.".contains(c) => c,
            _ => '-',
        })
        .collect();
    format!("{}.{clean}", ids::FILE_SCAN)
}

fn decide(outcome: ScanOutcome, block: bool) -> GuardDecision {
    let name = match outcome {
        ScanOutcome::Clean => return GuardDecision::Pass,
        ScanOutcome::Failed => {
            return GuardDecision::Fail {
                code: "fileScan.unavailable",
            };
        }
        ScanOutcome::Found(name) => name,
    };
    let hit = GuardHit {
        rule: rule(&name),
        family: ids::FILE_SCAN,
        score: 0,
        tag: None,
    };
    if block {
        GuardDecision::Deny {
            hit,
            reason: Reason::FileScan,
            code: "fileScan.found",
            retry_after: None,
        }
    } else {
        GuardDecision::Note(vec![hit])
    }
}

impl GuardVisit for Visit {
    fn wants_body(&self) -> bool {
        false
    }

    fn on_body(&mut self, _fields: &[(&[u8], &[u8])]) -> GuardDecision {
        GuardDecision::Pass
    }

    fn wants_files(&self) -> bool {
        true
    }

    fn on_files(&mut self, files: Vec<Bytes>) -> Option<BoxFut<'static, GuardDecision>> {
        let (work, block) = (self.scanner.scan(files), self.block);
        Some(Box::pin(async move { decide(work.await, block) }))
    }

    fn on_response(&mut self, _head: &ResponseHead<'_>, _documented: Option<bool>) {}

    fn on_refused(&mut self) {}

    fn wants_response(&self) -> bool {
        false
    }
}
