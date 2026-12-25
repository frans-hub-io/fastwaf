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
}

impl Decoded {
    /// Adds a field for the signature scan.
    pub fn field(&mut self, name: impl Into<String>, value: impl Into<Bytes>) {
        self.fields.push(DecodedField {
            name: name.into(),
            value: value.into(),
        });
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

    /// True when the session bounds its memory for a body of any length (a message stream): a
    /// policy that streams bodies then applies no total body limit, and every part gets its own
    /// CPU budget.
    fn unbounded_stream(&self) -> bool {
        false
    }
}
