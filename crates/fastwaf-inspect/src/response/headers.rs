//! Headers that tell the browser to protect the page (`security-headers`).

use fastwaf_core::{
    CompileError, CompiledResponseProcessor, Feature, HeaderPair, InspectError, PluginContext,
    ResponseHead, ResponseNeeds, ResponseOutput, ResponseProcessor, ResponseSession, TxView,
};
use fastwaf_ir::plugins::{SecurityHeadersIr, ids};

use super::invalid;

/// The `security-headers` plugin.
pub struct SecurityHeaders;

#[derive(Clone)]
struct Compiled(std::sync::Arc<SecurityHeadersIr>);

impl ResponseProcessor for SecurityHeaders {
    fn id(&self) -> &'static str {
        ids::SECURITY_HEADERS
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        let bad = |m: String| invalid(format!("{}: {m}", ids::SECURITY_HEADERS));
        let ir: SecurityHeadersIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        for (name, value) in &ir.set {
            let name_ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !name_ok || !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                return Err(bad(format!("not a valid header: {name}")));
            }
        }
        Ok(Box::new(Compiled(ir.into())))
    }
}

impl CompiledResponseProcessor for Compiled {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds::default()
    }

    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(self.clone())
    }
}

impl ResponseSession for Compiled {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        _tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        for (name, value) in &self.0.set {
            if self.0.replace || head.headers.first(name.as_bytes()).is_none() {
                out.set_headers
                    .push(HeaderPair::new(name.clone(), value.clone()));
            }
        }
        for name in &self.0.remove {
            if head.headers.first(name.as_bytes()).is_some() {
                out.remove_headers.push(name.clone());
            }
        }
        Ok(false)
    }

    fn on_body(
        &mut self,
        _window: &[u8],
        _end: bool,
        _tx: &TxView<'_>,
        _out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        Ok(())
    }
}
