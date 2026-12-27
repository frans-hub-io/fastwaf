//! What a request to an MCP server says about itself in its headers, and who may call which tool.
//!
//! Since version 2026-07-28 of the protocol a request repeats its version, method and name in
//! headers, so that a gateway can route by them. A gateway and a server that read different
//! places would disagree about the request, so both must say the same.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::{Caller, HeaderList, Reason, TxView};
use fastwaf_ir::plugins::McpIr;

use super::ai::Refusal;
use crate::guard::access::any_of;
use crate::json::{Ambiguous, Json};

/// The first version without sessions and with mandatory headers.
const MODERN: &str = "2026-07-28";
/// The first version without batches.
const NO_BATCH: &str = "2025-06-18";
/// Where the body has the version.
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

const HEADERS: Refusal = (Reason::ProtocolViolation, "mcp.headers");
const VERSION: Refusal = (Reason::ProtocolViolation, "mcp.version");

/// What the request head says.
pub(super) struct Head {
    version: Option<String>,
    method: Option<String>,
    name: Option<String>,
    /// A header is there twice or cannot be read.
    unclear: bool,
    signed_in: bool,
    /// The caller satisfies the tool rule at this place.
    passes: Vec<bool>,
}

/// A header value; the outer `Err` is one that servers may read differently.
fn header(headers: &HeaderList, name: &str) -> Result<Option<String>, ()> {
    let mut all = headers.get_all(name.as_bytes());
    let Some(value) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err(());
    }
    let value = std::str::from_utf8(value.trim_ascii()).map_err(|_| ())?;
    Ok(Some(value.to_owned()))
}

/// `=?base64?...?=` holds a value that a header cannot carry.
fn decoded(value: String) -> Result<String, ()> {
    let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    else {
        return Ok(value);
    };
    let bytes = STANDARD.decode(inner).map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
}

impl Head {
    pub(super) fn new(ir: &McpIr, tx: &TxView<'_>) -> Self {
        let mut unclear = false;
        let mut read = |name| {
            header(tx.headers, name).unwrap_or_else(|()| {
                unclear = true;
                None
            })
        };
        let version = read("mcp-protocol-version");
        let method = read("mcp-method");
        let name = read("mcp-name");
        let name = name.map(decoded).transpose().unwrap_or_else(|()| {
            unclear = true;
            None
        });
        let caller = tx.caller.filter(|c| matches!(c, Caller::Verified(_)));
        Head {
            version,
            method,
            name,
            unclear,
            signed_in: caller.is_some(),
            passes: ir
                .tool_rules
                .iter()
                .map(|r| caller.is_some_and(|c| r.require.iter().all(|x| any_of(c, x))))
                .collect(),
        }
    }

    fn modern(&self) -> bool {
        self.version.as_deref().is_some_and(|v| v >= MODERN)
    }

    /// Checks what holds for every message of the body.
    pub(super) fn body(&self, ir: &McpIr, batch: bool) -> Result<(), Refusal> {
        if self.unclear {
            return Err(HEADERS);
        }
        let version = self.version.as_deref().unwrap_or_default();
        if version < ir.min_version.as_str() {
            return Err(VERSION);
        }
        if batch && (self.method.is_some() || self.name.is_some()) {
            return Err(HEADERS);
        }
        if batch && version >= NO_BATCH {
            return Err((Reason::ParseError, "mcp.batch"));
        }
        Ok(())
    }

    /// Compares the headers with a message that is no answer.
    pub(super) fn message(
        &self,
        method: &str,
        params: Option<&Json>,
        request: bool,
    ) -> Result<(), Refusal> {
        let bad = |Ambiguous| HEADERS;
        let member = |k: &str| match params {
            Some(p) => p.get(k).map_err(bad),
            None => Ok(None),
        };
        let version = match member("_meta")? {
            Some(meta) => meta.get(META_VERSION).map_err(bad)?,
            None => None,
        };
        let same = match version {
            Some(v) => v.text().is_some() && v.text() == self.version.as_deref(),
            None => !(self.modern() && request),
        };
        if !same {
            return Err(HEADERS);
        }
        match &self.method {
            Some(m) if m != method => return Err(HEADERS),
            None if self.modern() && request => return Err(HEADERS),
            _ => {}
        }
        let name = match method {
            "tools/call" | "prompts/get" => member("name")?,
            "resources/read" => member("uri")?,
            _ => return Ok(()),
        };
        match &self.name {
            Some(n) if name.and_then(Json::text) != Some(n) => Err(HEADERS),
            None if self.modern() && request => Err(HEADERS),
            _ => Ok(()),
        }
    }

    /// The headers describe a request, so an answer has none.
    pub(super) fn answer(&self) -> Result<(), Refusal> {
        if self.method.is_some() || self.name.is_some() {
            return Err(HEADERS);
        }
        Ok(())
    }

    /// The caller may call `tool`.
    pub(super) fn tool(&self, ir: &McpIr, tool: &str) -> Result<(), Refusal> {
        let tool = tool.trim();
        let covers = |entry: &String| {
            let (text, prefix) = match entry.strip_suffix('*') {
                Some(p) => (p, true),
                None => (entry.as_str(), false),
            };
            // A server may ignore the case, and a rule restricts.
            tool.get(..text.len())
                .is_some_and(|t| t.eq_ignore_ascii_case(text))
                && (prefix || tool.len() == text.len())
        };
        let refused = ir
            .tool_rules
            .iter()
            .zip(&self.passes)
            .any(|(r, pass)| !pass && r.tools.iter().any(covers));
        match (refused, self.signed_in) {
            (false, _) => Ok(()),
            (true, true) => Err((Reason::AccessDenied, "mcp.toolRule")),
            (true, false) => Err((Reason::Unauthenticated, "mcp.token")),
        }
    }
}
