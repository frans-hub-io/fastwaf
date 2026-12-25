//! WebSocket messages (`websocket`).
//!
//! JSON messages are scanned value by value, so that an escape cannot hide an attack; a short
//! prefix as Socket.IO puts in front of its JSON is skipped. Everything else is scanned as text.

use std::time::Instant;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledMessageInspector, Decoded, Diagnostic, Feature, InspectError, Message,
    MessageDirection, MessageInspector, MessageKind, MessageSession, PluginContext, Reason, TxView,
};
use fastwaf_ir::plugins::{WebSocketIr, ids};

use crate::traffic::json::{self, Unreadable};

/// Where the JSON of a prefixed message starts at most.
const MAX_JSON_PREFIX: usize = 128;

/// The `websocket` plugin.
pub struct WebSocket;

struct Compiled(WebSocketIr);

struct Session {
    ir: WebSocketIr,
    /// Messages the client may still send now.
    tokens: f64,
    last: Instant,
}

impl MessageInspector for WebSocket {
    fn id(&self) -> &'static str {
        ids::WEBSOCKET
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledMessageInspector>, CompileError> {
        serde_json::from_value(cx.config().clone())
            .map(|ir| Box::new(Compiled(ir)) as Box<dyn CompiledMessageInspector>)
            .map_err(|e| {
                CompileError::from_diagnostic(Diagnostic::error(
                    codes::POLICY_INVALID,
                    format!("websocket: {e}"),
                ))
            })
    }
}

impl CompiledMessageInspector for Compiled {
    fn max_message_bytes(&self) -> u64 {
        u64::from(self.0.max_message_bytes)
    }

    fn inspects(&self, direction: MessageDirection) -> bool {
        direction == MessageDirection::ToBackend || self.0.to_client
    }

    fn begin(&self, _: &TxView<'_>) -> Box<dyn MessageSession> {
        Box::new(Session {
            tokens: f64::from(self.0.max_messages_per_second),
            last: Instant::now(),
            ir: self.0.clone(),
        })
    }
}

impl Session {
    fn over_rate(&mut self) -> bool {
        let max = f64::from(self.ir.max_messages_per_second);
        if max == 0.0 {
            return false;
        }
        let now = Instant::now();
        let gained = now.saturating_duration_since(self.last).as_secs_f64() * max;
        self.last = now;
        self.tokens = (self.tokens + gained).min(max);
        if self.tokens < 1.0 {
            return true;
        }
        self.tokens -= 1.0;
        false
    }
}

impl MessageSession for Session {
    fn on_message(&mut self, m: &Message<'_>, out: &mut Decoded) -> Result<(), InspectError> {
        let client = m.direction == MessageDirection::ToBackend;
        if client && self.over_rate() {
            out.deny(Reason::RateLimited, "websocket.rate");
            return Ok(());
        }
        if !client && !self.ir.to_client {
            return Ok(());
        }
        if m.kind == MessageKind::Binary {
            if client && !self.ir.binary {
                out.deny(Reason::ContentPolicy, "websocket.binary");
            } else if !m.data.is_empty() {
                out.field("/message", m.data.to_vec());
            }
            return Ok(());
        }
        if std::str::from_utf8(m.data).is_err() {
            out.deny(Reason::ParseError, "websocket.utf8");
            return Ok(());
        }
        match json::parse(m.data) {
            Ok(v) => {
                v.fields(&mut "/message".to_owned(), out);
                return Ok(());
            }
            Err(Unreadable::TooMany) => {
                out.deny(Reason::LimitExceeded, "websocket.values");
                return Ok(());
            }
            Err(Unreadable::Syntax) if client && self.ir.require_json => {
                out.deny(Reason::ParseError, "websocket.json");
                return Ok(());
            }
            Err(Unreadable::Syntax) => {}
        }
        let start = m
            .data
            .iter()
            .take(MAX_JSON_PREFIX)
            .position(|b| matches!(b, b'[' | b'{'));
        if let Some(at) = start.filter(|at| *at > 0)
            && let Ok(v) = json::parse(&m.data[at..])
        {
            out.field("/message", m.data[..at].to_vec());
            v.fields(&mut "/message".to_owned(), out);
        } else if !m.data.is_empty() {
            out.field("/message", m.data.to_vec());
        }
        Ok(())
    }
}
