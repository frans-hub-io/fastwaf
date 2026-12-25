//! Inspection of single messages of an upgraded connection (WebSocket): the hook behind the
//! engine's message entry. The caller reassembles frames, unmasks and decompresses them and
//! passes complete messages.

use crate::decode::{Decoded, PluginContext};
use crate::error::{CompileError, InspectError};
use crate::phase::TxView;
use crate::plugin::Feature;

/// Who sent a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageDirection {
    /// Client to backend.
    ToBackend,
    /// Backend to client.
    ToClient,
}

/// Message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// Text; the caller has not checked that it is UTF-8.
    Text,
    /// Binary.
    Binary,
}

/// One complete message.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    /// Direction.
    pub direction: MessageDirection,
    /// Type.
    pub kind: MessageKind,
    /// Payload.
    pub data: &'a [u8],
}

/// A message inspector plugin (Enterprise; Community registers none).
pub trait MessageInspector: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Compiles the inspector's object.
    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledMessageInspector>, CompileError>;
}

/// A compiled message inspector.
pub trait CompiledMessageInspector: Send + Sync {
    /// The longest message in either direction. The caller closes a connection whose message
    /// grows past it while it is still being reassembled.
    fn max_message_bytes(&self) -> u64;
    /// Whether messages of this direction are inspected; the caller may forward the others as
    /// they come.
    fn inspects(&self, direction: MessageDirection) -> bool {
        let _ = direction;
        true
    }
    /// Opens a session for one connection, from the head of its handshake request.
    fn begin(&self, handshake: &TxView<'_>) -> Box<dyn MessageSession>;
}

/// One connection under message inspection.
pub trait MessageSession: Send {
    /// A complete message. Fields added to `out` are scanned with the policy's signatures.
    fn on_message(&mut self, message: &Message<'_>, out: &mut Decoded) -> Result<(), InspectError>;
}
