//! A plugin for responses and WebSocket messages.

use std::sync::Arc;

use fastwaf_core::PluginRegistry;

/// A response processor that masks `secret` and refuses `forbidden`.
pub struct Words;

impl fastwaf_core::ResponseProcessor for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<fastwaf_core::Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledResponseProcessor>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledResponseProcessor for Words {
    fn needs(&self) -> fastwaf_core::ResponseNeeds {
        fastwaf_core::ResponseNeeds {
            body: true,
            edits: true,
        }
    }
    fn begin(&self) -> Box<dyn fastwaf_core::ResponseSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::ResponseSession for Words {
    fn on_headers(
        &mut self,
        _head: &fastwaf_core::ResponseHead<'_>,
        _tx: &fastwaf_core::TxView<'_>,
        _out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<bool, fastwaf_core::InspectError> {
        Ok(true)
    }
    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &fastwaf_core::TxView<'_>,
        out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<(), fastwaf_core::InspectError> {
        let text = String::from_utf8_lossy(window);
        if text.contains("forbidden") {
            out.deny(fastwaf_core::Reason::ResponseViolation, "words.forbidden");
        }
        for (i, m) in text.match_indices("secret") {
            assert!(out.replace(i..i + m.len(), &b"******"[..]));
        }
        if !end {
            out.hold(8);
        }
        Ok(())
    }
}

impl fastwaf_core::MessageInspector for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<fastwaf_core::Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledMessageInspector>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledMessageInspector for Words {
    fn max_message_bytes(&self) -> u64 {
        64
    }
    fn begin(
        &self,
        _handshake: &fastwaf_core::TxView<'_>,
    ) -> Box<dyn fastwaf_core::MessageSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::MessageSession for Words {
    fn on_message(
        &mut self,
        message: &fastwaf_core::Message<'_>,
        out: &mut fastwaf_core::Decoded,
    ) -> Result<(), fastwaf_core::InspectError> {
        assert_ne!(message.data, b"panic");
        if message.data == b"forbidden" {
            out.deny(fastwaf_core::Reason::ContentPolicy, "words.forbidden");
        }
        out.field("/message", message.data.to_vec());
        Ok(())
    }
}

/// The built-in plugins and [`Words`].
#[allow(dead_code)]
pub fn registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.response_processors.push(Arc::new(Words));
    r.message_inspectors.push(Arc::new(Words));
    r
}
