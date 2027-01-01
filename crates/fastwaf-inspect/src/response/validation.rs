//! Responses against the documented responses of the matched operation: status, media type and
//! JSON body. The body is validated while it streams, so nothing is held back for it.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use fastwaf_core::{
    CompileError, CompiledResponseProcessor, Feature, Finding, FindingKind, InspectError, Location,
    MediaRange, PluginContext, Reason, ResponseHead, ResponseNeeds, ResponseOutput,
    ResponseProcessor, ResponseSession, TxView, ViolationClass,
};
use fastwaf_engine::normalize::MediaType;
use fastwaf_engine::schema::{PatternLimits, ValidatorLimit};
use fastwaf_engine::{
    CompileLimits, CompiledSchemas, JsonErrorKind, JsonLimits, JsonTokenizer, ValidatorConfig,
    ValidatorState,
};
use fastwaf_ir::SchemaNode;
use fastwaf_ir::plugins::{CheckAction, ResponseValidationIr, ids};

use crate::response::invalid;

/// Violations reported per response.
const MAX_VIOLATIONS: usize = 16;

/// The `response-validation` plugin.
pub struct ResponseValidation;

struct Entry {
    status: String,
    content: Vec<(MediaRange, u32)>,
}

struct Model {
    schemas: CompiledSchemas,
    operations: BTreeMap<String, Vec<Entry>>,
    /// Property names the document has. Other names are data of the response.
    names: HashSet<String>,
}

impl Model {
    /// A JSON pointer with the names that the document does not have replaced by `*`.
    fn shown(&self, pointer: &str) -> String {
        let known = |s: &str| {
            s.bytes().all(|b| b.is_ascii_digit()) && s.len() < 8
                || self
                    .names
                    .contains(s.replace("~1", "/").replace("~0", "~").as_str())
        };
        let parts: Vec<&str> = pointer
            .split('/')
            .map(|s| if s.is_empty() || known(s) { s } else { "*" })
            .collect();
        parts.join("/")
    }
}

struct Compiled {
    models: Vec<Model>,
    undocumented_status: CheckAction,
    content_type: CheckAction,
    body: CheckAction,
    max_number_bytes: u32,
}

struct Processor(Arc<Compiled>);

struct Session {
    policy: Arc<Compiled>,
    body: Option<Body>,
}

struct Body {
    model: usize,
    tokens: JsonTokenizer,
    validator: ValidatorState,
}

impl ResponseProcessor for ResponseValidation {
    fn id(&self) -> &'static str {
        ids::RESPONSE_VALIDATION
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        let ir: ResponseValidationIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| invalid(e.to_string()))?;
        let limits = CompileLimits::default();
        let mut diagnostics = Vec::new();
        let mut models = Vec::with_capacity(ir.models.len());
        for (i, m) in ir.models.into_iter().enumerate() {
            if !m.is_consistent() {
                return Err(invalid("a response names a schema outside the model"));
            }
            let objects = m.schemas.iter().filter_map(|n| match n {
                SchemaNode::Schema(s) => s.object.as_ref(),
                _ => None,
            });
            let names = objects.flat_map(|o| o.properties.keys().cloned()).collect();
            let schemas = CompiledSchemas::compile(
                &m.schemas,
                &m.patterns,
                PatternLimits {
                    size_limit: limits.pattern_size_limit,
                    dfa_size_limit: limits.pattern_dfa_size_limit,
                },
                &format!("responses/{i}"),
                &mut diagnostics,
            );
            let operations = m
                .operations
                .into_iter()
                .map(|(id, entries)| {
                    let entries = entries
                        .into_iter()
                        .map(|e| Entry {
                            status: e.status,
                            content: e.content.into_iter().map(|(m, s)| (m, s.0)).collect(),
                        })
                        .collect();
                    (id, entries)
                })
                .collect();
            models.push(Model {
                names,
                schemas,
                operations,
            });
        }
        if diagnostics
            .iter()
            .any(|d| d.severity == fastwaf_core::Severity::Error)
        {
            return Err(CompileError { diagnostics });
        }
        Ok(Box::new(Processor(Arc::new(Compiled {
            models,
            undocumented_status: ir.undocumented_status,
            content_type: ir.content_type,
            body: ir.body,
            max_number_bytes: limits.max_number_bytes,
        }))))
    }
}

impl CompiledResponseProcessor for Processor {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds {
            body: true,
            edits: false,
        }
    }

    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(Session {
            policy: Arc::clone(&self.0),
            body: None,
        })
    }
}

/// The documented response for a status: the status itself, its class, then `default`.
fn documented(entries: &[Entry], status: u16) -> Option<&Entry> {
    let exact = status.to_string();
    let class = format!("{}XX", status / 100);
    [exact.as_str(), class.as_str(), "default"]
        .into_iter()
        .find_map(|s| entries.iter().find(|e| e.status == s))
}

/// The most specific documented media range that contains `media`.
fn select(content: &[(MediaRange, u32)], media: &MediaRange) -> Option<u32> {
    let rank = |r: &MediaRange| match (r.main_type(), r.subtype()) {
        ("*", _) => 3,
        (_, "*") => 2,
        (_, s) if s.starts_with('*') => 1,
        _ => 0,
    };
    content
        .iter()
        .filter(|(r, _)| r.matches(media))
        .min_by_key(|(r, _)| rank(r))
        .map(|(_, s)| *s)
}

fn report(
    out: &mut ResponseOutput,
    action: CheckAction,
    class: Option<ViolationClass>,
    keyword: &str,
    pointer: Option<String>,
    code: &'static str,
) {
    let location = if pointer.is_some() {
        Location::ResponseBody
    } else {
        Location::ResponseHeader
    };
    let mut f = Finding::new(FindingKind::Openapi, location, 0);
    f.rule = Some(code.to_owned());
    f.class = class;
    f.keyword = Some(keyword.to_owned());
    f.field = pointer;
    out.finding(f);
    if action == CheckAction::Block {
        out.deny(Reason::ResponseViolation, code);
    }
}

fn is_json(m: &MediaRange) -> bool {
    m.subtype() == "json" || m.subtype().ends_with("+json")
}

impl ResponseSession for Session {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        let Some(op) = tx.operation_id else {
            return Ok(false);
        };
        let policy = Arc::clone(&self.policy);
        let Some((index, entries)) = policy
            .models
            .iter()
            .enumerate()
            .find_map(|(i, m)| Some((i, m.operations.get(op)?)))
        else {
            return Ok(false);
        };
        let Some(entry) = documented(entries, head.status) else {
            report(
                out,
                policy.undocumented_status,
                None,
                "status",
                None,
                "response.status",
            );
            return Ok(false);
        };
        let Some(raw) = head.headers.first(b"content-type") else {
            return Ok(false);
        };
        if entry.content.is_empty() {
            return Ok(false);
        }
        let media = MediaType::parse(raw).ok().and_then(|m| m.as_range());
        let Some((media, schema)) = media.and_then(|m| {
            let s = select(&entry.content, &m)?;
            Some((m, s))
        }) else {
            report(
                out,
                policy.content_type,
                Some(ViolationClass::ContentType),
                "contentType",
                None,
                "response.contentType",
            );
            return Ok(false);
        };
        if !is_json(&media) {
            return Ok(false);
        }
        self.body = Some(Body {
            model: index,
            tokens: JsonTokenizer::new(JsonLimits {
                max_depth: 64,
                max_keys_per_object: 100_000,
                max_array_length: 1_000_000,
                max_string_bytes: 16 * 1024 * 1024,
                max_number_bytes: policy.max_number_bytes,
                max_total_bytes: u64::MAX,
            }),
            validator: ValidatorState::new(
                Some(schema),
                ValidatorConfig {
                    collect_free_text: false,
                    ..ValidatorConfig::default()
                },
            ),
        });
        Ok(true)
    }

    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        self.on_body_until(window, end, tx, &|| false, out)
    }

    fn on_body_until(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &TxView<'_>,
        stop: &dyn Fn() -> bool,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let policy = Arc::clone(&self.policy);
        let Some(mut body) = self.body.take() else {
            return Ok(());
        };
        let schemas = &policy.models[body.model].schemas;
        let mut sink = body.validator.sink(schemas).with_stop(stop);
        let mut fed = body.tokens.feed(window, &mut sink);
        if fed.is_ok() && end {
            fed = body.tokens.finish(&mut sink);
        }
        if body.validator.limit() == Some(ValidatorLimit::Time) {
            return Err(InspectError::BudgetExceeded);
        }
        let class = Some(ViolationClass::BodySchema);
        let code = "response.body";
        if let Err(e) = fed {
            // A document over a limit ends only this check; other inspections go on.
            let limit = e.kind.is_limit() || e.kind == JsonErrorKind::Stopped;
            let keyword = if limit { "limit" } else { "json" };
            report(out, policy.body, class, keyword, Some(String::new()), code);
            return Ok(());
        }
        if !end {
            self.body = Some(body);
            return Ok(());
        }
        if body.validator.result() == Some(false) {
            let all = body.validator.violations();
            if all.is_empty() {
                report(out, policy.body, class, "schema", Some(String::new()), code);
            }
            for v in all.iter().take(MAX_VIOLATIONS) {
                let at = Some(policy.models[body.model].shown(&v.pointer));
                report(out, policy.body, class, v.keyword, at, code);
            }
        }
        Ok(())
    }
}
