//! Hooks for detectors that decode a protocol (GraphQL, gRPC, MCP) out of a request: the head
//! facts they see, the per-body session and what they hand back to the engine.
//!
//! A decoder turns a body into named fields ([`Decoded::field`]) that the engine scans with the
//! policy's signatures like any other free-text body field, reports findings, and refuses a
//! request with [`Decoded::deny`]. Nothing here carries a matched value into the audit log.

use bytes::Bytes;

use crate::decision::Reason;
use crate::error::InspectError;
use crate::finding::{Finding, Findings};
use crate::phase::TxView;

/// Another extension object attached to the same policy, or the plugin's own configuration.
#[derive(Clone, Copy, Debug)]
pub struct PluginObject<'a> {
    /// Plugin id of the object.
    pub plugin: &'a str,
    /// Digest of the object: equal digests are equal objects, so what is built from one can be
    /// shared between policies.
    pub digest: &'a crate::ids::Digest,
    /// Its configuration.
    pub config: &'a serde_json::Value,
}

/// What a plugin compiles from.
#[derive(Clone, Copy, Debug)]
pub struct PluginContext<'a> {
    /// The plugin's own object.
    pub object: PluginObject<'a>,
    /// Every extension object of the policy, the plugin's own included.
    pub objects: &'a [PluginObject<'a>],
    /// The policy that is most specific for the route: keeps equal names of different policies
    /// apart in counters.
    pub scope: &'a str,
    /// Counters that all pods share, when the data plane has them.
    pub usage: Option<&'a std::sync::Arc<dyn crate::usage::SharedUsage>>,
    /// Mounted Secrets. Without them a check that needs one refuses the request.
    pub secrets: Option<&'a std::sync::Arc<dyn crate::SecretValues>>,
}

impl<'a> PluginContext<'a> {
    /// The plugin's configuration.
    pub fn config(&self) -> &'a serde_json::Value {
        self.object.config
    }

    /// The first object of the policy with this plugin id.
    pub fn object(&self, plugin: &str) -> Option<&PluginObject<'a>> {
        self.objects.iter().find(|o| o.plugin == plugin)
    }
}

/// The request head as decoders, guards and limit keys see it.
#[derive(Clone, Copy, Debug)]
pub struct HeadFacts<'a> {
    /// Method, path, headers and client address. `operation_id` is not known yet at a guard or a
    /// limit key.
    pub tx: TxView<'a>,
    /// Decoded query arguments, in order.
    pub query: &'a [(&'a [u8], &'a [u8])],
    /// The binding the request resolved to; empty when unknown.
    pub route: &'a str,
}

/// Why a decoder refuses a request, response or message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    /// Reason.
    pub reason: Reason,
    /// Stable code for the audit log (`graphql.depth`), never request content.
    pub code: &'static str,
}

/// One decoded field for the signature scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedField {
    /// Field path (a JSON pointer).
    pub name: String,
    /// Value.
    pub value: Bytes,
}

/// What a decoder found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// Fields to scan with the policy's signatures.
    pub fields: Vec<DecodedField>,
    /// Findings of the decoder itself.
    pub findings: Findings,
    /// Set when the request must be refused; the first one stays.
    pub denial: Option<Denial>,
    /// Decoded bytes that may still be produced; `None`: any number.
    room: Option<usize>,
}

/// What a field costs besides its name and value.
const FIELD_BYTES: usize = 64;

impl Decoded {
    /// With room for `bytes` of decoded data; whatever needs more is refused.
    pub fn with_room(bytes: usize) -> Self {
        Decoded {
            room: Some(bytes),
            ..Decoded::default()
        }
    }

    /// The room that is left.
    pub fn room(&self) -> Option<usize> {
        self.room
    }

    /// Takes `bytes` of the room, for data that was decompressed or copied. False, and the
    /// request is refused, when they do not fit.
    pub fn spend(&mut self, bytes: usize) -> bool {
        let Some(room) = self.room else {
            return true;
        };
        if let Some(left) = room.checked_sub(bytes) {
            self.room = Some(left);
            return true;
        }
        self.room = Some(0);
        self.deny(Reason::LimitExceeded, "decoded.size");
        false
    }

    /// Adds a field for the signature scan.
    pub fn field(&mut self, name: impl Into<String>, value: impl Into<Bytes>) {
        let (name, value) = (name.into(), value.into());
        if self.spend(name.len() + value.len() + FIELD_BYTES) {
            self.fields.push(DecodedField { name, value });
        }
    }

    /// Adds a finding.
    pub fn finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Refuses the request.
    pub fn deny(&mut self, reason: Reason, code: &'static str) {
        self.denial.get_or_insert(Denial { reason, code });
    }
}

/// One request body on its way through a decoder.
pub trait BodySession: Send {
    /// The next decompressed bytes. `end` is set with the last ones, which may be empty. The
    /// session keeps what it needs across calls and bounds it itself.
    fn feed(&mut self, data: &[u8], end: bool, out: &mut Decoded) -> Result<(), InspectError>;

    /// [`BodySession::feed`] with a question: once `stop` is true the request is out of time, and
    /// the session ends with [`InspectError::BudgetExceeded`]. A session whose work on the bytes
    /// of one call can take longer than some milliseconds implements this and asks in between.
    /// The default runs `feed`.
    fn feed_until(
        &mut self,
        data: &[u8],
        end: bool,
        stop: &dyn Fn() -> bool,
        out: &mut Decoded,
    ) -> Result<(), InspectError> {
        let _ = stop;
        self.feed(data, end, out)
    }

    /// True when the session bounds its memory for a body of any length (a message stream): a
    /// policy that streams bodies then applies no total body limit, and every part gets its own
    /// CPU budget.
    fn unbounded_stream(&self) -> bool {
        false
    }

    /// True when the session decides who may do what: a body that it did not read whole must not
    /// pass, whatever the policy says about large or compressed bodies.
    fn must_read(&self) -> bool {
        false
    }

    /// Decoded bytes the session needs room for: per request, or per part of a message stream.
    /// The engine gives at least its own default.
    fn decoded_bytes(&self) -> usize {
        0
    }
}
