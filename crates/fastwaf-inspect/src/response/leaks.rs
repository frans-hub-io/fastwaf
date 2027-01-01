//! Error details of the application: stack traces and database errors, and the generic bodies
//! that replace them.

use bytes::Bytes;
use fastwaf_core::MediaRange;
use fastwaf_engine::bounded::{BoundedRegex, StopFn, Stopped};
use fastwaf_ir::plugins::LeaksIr;
use regex_automata::{MatchKind, PatternSet, meta, nfa::thompson::WhichCaptures, util::syntax};

/// Bytes of the previous window looked at again: the longest match, about 920 bytes, and some
/// indentation.
const OVERLAP: usize = 1024;

/// Line ends as they are in text and in a JSON string.
const STACK: &[&str] = &[
    r"(?:[\r\n]|\\[nr])(?:\s|\\t)*at [\w.$/<>]{1,200}\([\w$]{1,100}\.(?:java|kt|scala|groovy):\d{1,7}\)",
    r"(?:[\r\n]|\\[nr])(?:\s|\\t)*at [^\r\n\\]{0,200}\(?(?:file://|node:|/)[^\r\n\s\\]{1,200}:\d{1,7}:\d{1,7}\)?",
    r"(?:[\r\n]|\\[nr])(?:\s|\\t)*at [\w.`<>\[\], ]{1,300}\([^)\r\n]{0,300}\) in [^\r\n]{1,300}:line \d{1,7}",
    r"Traceback \(most recent call last\):",
    r"PHP (?:Fatal error|Stack trace):|<b>(?:Fatal error|Warning|Parse error)</b>:.{1,300} on line <b>\d",
    r"\bgoroutine \d{1,9} \[[a-z ]{1,40}\]:",
    r"\bthread '[^'\r\n]{1,80}' (?:\(\d{1,9}\) )?panicked at ",
    r"\.rb:\d{1,7}:in [`']",
];

const DATABASE: &[&str] = &[
    r"You have an error in your SQL syntax",
    r"\bORA-\d{5}\b",
    r"\bSQLSTATE\[?[ :=]{0,2}[0-9A-Z]{5}\b",
    r"\b(?:PSQLException|SQLSyntaxErrorException|MySQLSyntaxErrorException|OperationalError|ProgrammingError):",
    r"(?:ERROR: {1,2})?(?:syntax error at or near \\?.|(?:relation|column) \\?.[\w.]{1,100}\\?. does not exist)",
    r"Unclosed quotation mark after the character string",
    r"\bSQLITE_(?:ERROR|CONSTRAINT|MISUSE)\b",
    r"\bpg_query\(\)|\bmysqli?_(?:query|fetch_\w{1,20})\(\)",
];

pub(super) struct Leaks {
    pub(super) ir: LeaksIr,
    set: BoundedRegex,
    count: usize,
    stack: usize,
}

impl Leaks {
    pub(super) fn new(ir: LeaksIr) -> Result<Self, Box<meta::BuildError>> {
        let mut all: Vec<&str> = Vec::new();
        if ir.stack_traces {
            all.extend(STACK);
        }
        let stack = all.len();
        if ir.database_errors {
            all.extend(DATABASE);
        }
        let set = BoundedRegex::new(
            &all,
            syntax::Config::new().unicode(false).utf8(false),
            meta::Config::new()
                .match_kind(MatchKind::All)
                .utf8_empty(false)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(32 << 20))
                .hybrid_cache_capacity(8 << 20),
        )?;
        Ok(Leaks {
            ir,
            set,
            count: all.len(),
            stack,
        })
    }

    /// The rule ids that match.
    pub(super) fn find(
        &self,
        window: &[u8],
        stop: StopFn<'_>,
    ) -> Result<Vec<&'static str>, Stopped> {
        let mut out = Vec::new();
        let mut set = PatternSet::new(self.count);
        self.set.which(window, &mut set, stop)?;
        for i in set.iter() {
            let id = if i.as_usize() < self.stack {
                "leak.stackTrace"
            } else {
                "leak.databaseError"
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// The end of a window to look at again in front of the next one.
    pub(super) fn overlap(window: &[u8]) -> Vec<u8> {
        window[window.len().saturating_sub(OVERLAP)..].to_vec()
    }
}

/// A body without details for a media type.
pub(super) fn generic_body(media: Option<&MediaRange>, request_id: &str) -> Bytes {
    let text = match media.map(|m| (m.main_type(), m.subtype())) {
        Some((_, s)) if s == "json" || s.ends_with("+json") => {
            format!("{{\"error\":\"internal error\",\"requestId\":\"{request_id}\"}}")
        }
        Some(("text", "html")) | Some((_, "xhtml+xml")) => format!(
            "<!doctype html><title>Error</title><p>Internal error.</p><p>Request ID: {request_id}</p>"
        ),
        Some((_, s)) if s == "xml" || s.ends_with("+xml") => {
            format!(
                "<error><message>internal error</message><requestId>{request_id}</requestId></error>"
            )
        }
        _ => format!("Internal error. Request ID: {request_id}\n"),
    };
    Bytes::from(text)
}
