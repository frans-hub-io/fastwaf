//! MCP servers and LLM APIs (`ai-traffic`).
//!
//! Bodies to the configured endpoints must be JSON. The engine scans their strings with the
//! policy's signatures like those of any JSON body; this plugin checks what the protocol means:
//! JSON-RPC structure, methods, tools and the size of tool arguments for MCP; model, messages,
//! prompt size and output tokens for LLM APIs (OpenAI, Anthropic and Gemini request shapes).

use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    BodySession, CompileError, CompiledDetector, Decoded, Detector, Diagnostic, Feature, FieldRef,
    Finding, FindingKind, Findings, InspectError, Location, Reason, TxView,
};
use fastwaf_engine::bounded::{StopFn, Stopped};
use fastwaf_ir::MediaRange;
use fastwaf_ir::plugins::{AiTrafficIr, LlmIr, McpIr, PromptInjectionIr, ids};

use crate::endpoints::Endpoints;
use crate::json::{self, Ambiguous, Json, Unreadable};
use crate::traffic::{mcp, signals};

/// The `ai-traffic` plugin.
pub struct AiTraffic;

struct Compiled {
    ir: Arc<AiTrafficIr>,
    mcp: Endpoints,
    llm: Endpoints,
}

pub(super) type Refusal = (Reason, &'static str);

impl Detector for AiTraffic {
    fn id(&self) -> &'static str {
        ids::AI_TRAFFIC
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        signals::prepare();
        serde_json::from_value(config.clone())
            .map_err(|e| e.to_string())
            .and_then(|ir: AiTrafficIr| {
                let none: &[String] = &[];
                Ok(Box::new(Compiled {
                    mcp: Endpoints::new(ir.mcp.as_ref().map_or(none, |m| &m.paths))?,
                    llm: Endpoints::new(ir.llm.as_ref().map_or(none, |l| &l.paths))?,
                    ir: Arc::new(ir),
                }) as Box<dyn CompiledDetector>)
            })
            .map_err(|e| {
                CompileError::from_diagnostic(Diagnostic::error(
                    codes::POLICY_INVALID,
                    format!("ai: {e}"),
                ))
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Mcp,
    Llm,
}

/// `*` at the end of an entry makes it a prefix; an empty list allows everything.
fn listed(list: &[String], name: &str) -> bool {
    list.is_empty()
        || list.iter().any(|e| match e.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => e == name,
        })
}

impl CompiledDetector for Compiled {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}

    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
        Ok(())
    }

    fn decodes_bodies(&self) -> bool {
        true
    }

    fn begin_body(
        &self,
        tx: &TxView<'_>,
        media: Option<&MediaRange>,
    ) -> Option<Box<dyn BodySession>> {
        let ir = &self.ir;
        let at = |e: &Endpoints| e.covers(tx);
        let (protocol, max) = match (&ir.mcp, &ir.llm) {
            (Some(m), _) if at(&self.mcp) => (Protocol::Mcp, m.max_body_bytes),
            (_, Some(l)) if at(&self.llm) => (Protocol::Llm, l.max_body_bytes),
            _ => return None,
        };
        Some(Box::new(Session {
            ir: Arc::clone(ir),
            protocol,
            json: media.is_some_and(|m| m.subtype() == "json" || m.subtype().ends_with("+json")),
            max: usize::try_from(max).unwrap_or(usize::MAX),
            head: match (&ir.mcp, protocol) {
                (Some(m), Protocol::Mcp) => Some(mcp::Head::new(m, tx)),
                _ => None,
            },
            body: Vec::new(),
        }))
    }
}

struct Session {
    ir: Arc<AiTrafficIr>,
    protocol: Protocol,
    json: bool,
    max: usize,
    /// For MCP.
    head: Option<mcp::Head>,
    body: Vec<u8>,
}

impl BodySession for Session {
    fn must_read(&self) -> bool {
        true
    }

    fn feed(&mut self, data: &[u8], end: bool, out: &mut Decoded) -> Result<(), InspectError> {
        self.feed_until(data, end, &|| false, out)
    }

    fn feed_until(
        &mut self,
        data: &[u8],
        end: bool,
        stop: &dyn Fn() -> bool,
        out: &mut Decoded,
    ) -> Result<(), InspectError> {
        let mcp = self.protocol == Protocol::Mcp;
        if !self.json && !data.is_empty() {
            let code = if mcp {
                "mcp.contentType"
            } else {
                "llm.contentType"
            };
            out.deny(Reason::ContentPolicy, code);
            return Ok(());
        }
        if data.len() > self.max.saturating_sub(self.body.len()) {
            let code = if mcp { "mcp.size" } else { "llm.size" };
            out.deny(Reason::LimitExceeded, code);
            return Ok(());
        }
        self.body.extend_from_slice(data);
        if !end || self.body.is_empty() {
            return Ok(());
        }
        let mut found = Vec::new();
        let r = match json::parse(&std::mem::take(&mut self.body)) {
            Ok(v) => {
                let r = match (&self.head, &self.ir.mcp, &self.ir.llm) {
                    (Some(head), Some(ir), _) => mcp_body(ir, head, &v),
                    (None, _, Some(ir)) => llm_body(ir, &v),
                    _ => Ok(()),
                };
                if self.ir.prompt_injection != PromptInjectionIr::Off {
                    look(self.protocol, &v, stop, &mut found)
                        .map_err(|_| InspectError::BudgetExceeded)?;
                }
                r
            }
            Err(Unreadable::Syntax) => Err((
                Reason::ParseError,
                if mcp { "mcp.json" } else { "llm.json" },
            )),
            Err(Unreadable::TooMany) => Err((
                Reason::LimitExceeded,
                if mcp { "mcp.values" } else { "llm.values" },
            )),
        };
        let score = match self.ir.prompt_injection {
            PromptInjectionIr::Score(n) => n,
            _ => 0,
        };
        for name in found {
            let mut f = Finding::new(FindingKind::Detector, Location::Body, score);
            f.rule = Some(format!("prompt-injection.{name}"));
            f.family = Some("prompt-injection".into());
            out.finding(f);
        }
        if let Err((reason, code)) = r {
            out.deny(reason, code);
        }
        Ok(())
    }
}

/// Looks for signals in what a user or a tool may have written; the application's own system
/// prompt is left out.
fn look(
    protocol: Protocol,
    v: &Json,
    stop: StopFn<'_>,
    found: &mut Vec<&'static str>,
) -> Result<(), Stopped> {
    let mut over = Ok(());
    let mut text = |s: &str| {
        if over.is_ok() {
            over = signals::find(s, stop, found);
        }
    };
    match (protocol, v) {
        (Protocol::Mcp, v) => v.each_text(&mut text),
        (Protocol::Llm, Json::Object(all)) => {
            for (k, v) in all {
                match (k.to_ascii_lowercase().as_str(), v) {
                    ("system" | "instructions" | "system_instruction" | "systeminstruction", _) => {
                    }
                    (_, Json::List(items)) => {
                        for i in items {
                            let role = i.get("role").ok().flatten().and_then(Json::text);
                            if !matches!(role, Some("system" | "developer")) {
                                i.each_text(&mut text);
                            }
                        }
                    }
                    (_, v) => v.each_text(&mut text),
                }
            }
        }
        (Protocol::Llm, v) => v.each_text(&mut text),
    }
    over
}

fn mcp_body(ir: &McpIr, head: &mcp::Head, v: &Json) -> Result<(), Refusal> {
    head.body(ir, matches!(v, Json::List(_)))?;
    match v {
        Json::List(all) => {
            if all.is_empty() {
                return Err((Reason::ParseError, "mcp.jsonrpc"));
            }
            if all.len() > usize::try_from(ir.max_batch).unwrap_or(usize::MAX) {
                return Err((Reason::LimitExceeded, "mcp.batch"));
            }
            all.iter().try_for_each(|m| mcp_message(ir, head, m))
        }
        one => mcp_message(ir, head, one),
    }
}

fn mcp_message(ir: &McpIr, head: &mcp::Head, m: &Json) -> Result<(), Refusal> {
    const BAD: Refusal = (Reason::ParseError, "mcp.jsonrpc");
    let member = |k: &str| m.get(k).map_err(|Ambiguous| BAD);
    if member("jsonrpc")?.and_then(Json::text) != Some("2.0") {
        return Err(BAD);
    }
    let id = member("id")?;
    if matches!(id, Some(Json::List(_) | Json::Object(_))) {
        return Err(BAD);
    }
    let Some(method) = member("method")? else {
        let answers = [member("result")?, member("error")?];
        return if answers.iter().flatten().count() == 1 {
            head.answer()
        } else {
            Err(BAD)
        };
    };
    let method = method.text().ok_or(BAD)?;
    if !listed(&ir.methods, method) {
        return Err((Reason::ContentPolicy, "mcp.method"));
    }
    let params = member("params")?;
    if matches!(params, Some(Json::Text(_) | Json::Number(_))) {
        return Err(BAD);
    }
    head.message(method, params, id.is_some())?;
    if method != "tools/call" {
        return Ok(());
    }
    let params = params.ok_or(BAD)?;
    let member = |k: &str| params.get(k).map_err(|Ambiguous| BAD);
    let tool = member("name")?.and_then(Json::text).ok_or(BAD)?;
    if !listed(&ir.tools, tool) {
        return Err((Reason::ContentPolicy, "mcp.tool"));
    }
    head.tool(ir, tool)?;
    if let Some(args) = member("arguments")? {
        if !matches!(args, Json::Object(_) | Json::Other) {
            return Err(BAD);
        }
        if args.size() > usize::try_from(ir.max_argument_bytes).unwrap_or(usize::MAX) {
            return Err((Reason::LimitExceeded, "mcp.arguments"));
        }
    }
    Ok(())
}

fn llm_body(ir: &LlmIr, v: &Json) -> Result<(), Refusal> {
    const BAD: Refusal = (Reason::ParseError, "llm.json");
    if !matches!(v, Json::Object(_)) {
        return Err(BAD);
    }
    let member = |k: &str| v.get(k).map_err(|Ambiguous| BAD);
    let model = member("model")?.and_then(Json::text);
    if !ir.models.is_empty() && !model.is_some_and(|m| listed(&ir.models, m)) {
        return Err((Reason::ContentPolicy, "llm.model"));
    }
    let mut messages = 0;
    for k in ["messages", "input", "contents"] {
        if let Some(Json::List(all)) = member(k)? {
            messages += all.len();
        }
    }
    if messages > usize::try_from(ir.max_messages).unwrap_or(usize::MAX) {
        return Err((Reason::LimitExceeded, "llm.messages"));
    }
    let mut chars = 0_usize;
    v.each_text(&mut |s| chars = chars.saturating_add(s.chars().count()));
    if chars > usize::try_from(ir.max_prompt_chars).unwrap_or(usize::MAX) {
        return Err((Reason::LimitExceeded, "llm.prompt"));
    }
    if ir.max_output_tokens == 0 {
        return Ok(());
    }
    let mut asked = Vec::new();
    for k in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
        asked.push(member(k)?);
    }
    for k in ["generationConfig", "generation_config"] {
        if let Some(c) = member(k)? {
            for k in ["maxOutputTokens", "max_output_tokens"] {
                asked.push(c.get(k).map_err(|Ambiguous| BAD)?);
            }
        }
    }
    // Every requested answer may use the limit.
    let mut answers = 1.0_f64;
    for k in ["n", "best_of"] {
        if let Some(Json::Number(n)) = member(k)? {
            answers = answers.max(*n);
        }
    }
    let over = |v: &&Json| match v {
        Json::Number(n) => *n * answers > f64::from(ir.max_output_tokens),
        Json::Other => false,
        _ => true,
    };
    if asked.iter().flatten().any(over) {
        return Err((Reason::LimitExceeded, "llm.outputTokens"));
    }
    Ok(())
}
