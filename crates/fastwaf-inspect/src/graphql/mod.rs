//! GraphQL inspection (`graphql`).
//!
//! Requests to the configured endpoints are parsed as the server parses them: `query`,
//! `variables` and `extensions` in the URL, a JSON body (one operation or a batch) or an
//! `application/graphql` document. Limits hold for the whole request with fragments expanded.
//! String literals and variables go through the policy's signatures.
//!
//! Work is bounded: a document has at most `maxTokens` tokens, nesting is cut at a fixed level,
//! and a fragment is measured once however often it is used.

mod measure;
mod request;
mod schema;

use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    BodySession, CompileError, CompiledDetector, Decoded, Detector, Diagnostic, Feature, FieldRef,
    Findings, HeadFacts, InspectError, PluginRegistry, Reason, TxView,
};
use fastwaf_ir::MediaRange;
use fastwaf_ir::plugins::{GraphQlIr, ids};

use crate::graphql::request::{Operation, Totals};
use crate::graphql::schema::Schema;

/// Registers the plugin.
pub fn register(registry: &mut PluginRegistry) {
    registry.detectors.push(Arc::new(GraphQl));
}

/// The `graphql` plugin.
pub struct GraphQl;

struct Config {
    ir: GraphQlIr,
    schema: Option<Schema>,
    paths: Vec<Vec<u8>>,
}

struct Compiled(Arc<Config>);

impl Detector for GraphQl {
    fn id(&self) -> &'static str {
        ids::GRAPHQL
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        let invalid =
            |m: String| CompileError::from_diagnostic(Diagnostic::error(codes::POLICY_INVALID, m));
        let ir: GraphQlIr =
            serde_json::from_value(config.clone()).map_err(|e| invalid(format!("graphql: {e}")))?;
        let schema = ir
            .schema
            .as_deref()
            .map(Schema::parse)
            .transpose()
            .map_err(|e| invalid(format!("graphql schema: {e}")))?;
        let paths = ir
            .paths
            .iter()
            .map(|p| trim(p.as_bytes()).to_vec())
            .collect();
        Ok(Box::new(Compiled(Arc::new(Config { ir, schema, paths }))))
    }
}

fn trim(mut path: &[u8]) -> &[u8] {
    while let [rest @ .., b'/'] = path {
        path = rest;
    }
    path
}

fn is_graphql(media: Option<&MediaRange>) -> bool {
    media.is_some_and(|m| m.main_type() == "application" && m.subtype() == "graphql")
}

impl Config {
    fn is_endpoint(&self, path: &[u8]) -> bool {
        let path = trim(path);
        self.paths.iter().any(|p| p == path)
    }
}

impl CompiledDetector for Compiled {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}

    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
        Ok(())
    }

    fn wants_head(&self) -> bool {
        true
    }

    fn inspect_head(&self, head: &HeadFacts<'_>, out: &mut Decoded) -> Result<(), InspectError> {
        if !self.0.is_endpoint(head.tx.path) {
            return Ok(());
        }
        if let Some(op) = Operation::from_query(head.query, out) {
            Totals::default().add(&self.0, &op, true, out);
        }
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
        let document = is_graphql(media);
        if !document && !self.0.is_endpoint(tx.path) {
            return None;
        }
        let kind = if document {
            Kind::Document
        } else if media.is_some_and(|m| m.subtype() == "json" || m.subtype().ends_with("+json")) {
            Kind::Json
        } else {
            Kind::Other
        };
        Some(Box::new(Session {
            config: Arc::clone(&self.0),
            kind,
            body: Vec::new(),
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Json,
    Document,
    Other,
}

/// Collects the body (the policy's body limit bounds it) and measures it at its end.
struct Session {
    config: Arc<Config>,
    kind: Kind,
    body: Vec<u8>,
}

impl BodySession for Session {
    fn feed(&mut self, data: &[u8], end: bool, out: &mut Decoded) -> Result<(), InspectError> {
        self.body.extend_from_slice(data);
        if self.body.is_empty() {
            return Ok(());
        }
        if self.kind == Kind::Other {
            out.deny(Reason::ContentPolicy, "graphql.contentType");
            return Ok(());
        }
        if !end {
            return Ok(());
        }
        let body = std::mem::take(&mut self.body);
        let mut totals = Totals::default();
        if self.kind == Kind::Document {
            match String::from_utf8(body) {
                Ok(query) => {
                    let op = Operation {
                        query: Some(query),
                        ..Operation::default()
                    };
                    totals.add(&self.config, &op, false, out);
                }
                Err(_) => out.deny(Reason::ParseError, "graphql.encoding"),
            }
            return Ok(());
        }
        match request::parse_json(&body, self.config.ir.max_batch) {
            Ok(ops) => {
                for op in &ops {
                    totals.add(&self.config, op, false, out);
                    if out.denial.is_some() {
                        break;
                    }
                }
            }
            Err((reason, code)) => out.deny(reason, code),
        }
        Ok(())
    }
}
