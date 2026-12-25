//! gRPC inspection (`grpc`).
//!
//! The body is cut into its messages; each is decompressed and walked field by field with the
//! message type the descriptor set gives for the method. Strings and bytes go through the
//! policy's signatures. Covered are gRPC, gRPC-Web (binary and text) and the Connect protocol
//! with protobuf messages.
//!
//! The walk reads the wire format in place: nothing is built from a message, and nesting, size
//! and number of fields are limited. Only one message is held at a time, so a stream may be of
//! any length.

mod frames;
mod walk;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::diag::codes;
use fastwaf_core::{
    BodySession, CompileError, CompiledDetector, Decoded, Detector, Diagnostic, Feature, FieldRef,
    Finding, FindingKind, Findings, InspectError, Location, PluginRegistry, Reason, TxView,
};
use fastwaf_ir::MediaRange;
use fastwaf_ir::plugins::{CheckAction, GrpcIr, ids};
use prost_reflect::{DescriptorPool, MessageDescriptor};

use crate::grpc::frames::{Coding, Frames, Text};

/// Registers the plugin.
pub fn register(registry: &mut PluginRegistry) {
    registry.detectors.push(Arc::new(Grpc));
}

/// The `grpc` plugin.
pub struct Grpc;

pub(crate) struct Config {
    pub(crate) ir: GrpcIr,
    pub(crate) pool: DescriptorPool,
}

struct Compiled(Arc<Config>);

impl Detector for Grpc {
    fn id(&self) -> &'static str {
        ids::GRPC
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
        let mut ir: GrpcIr =
            serde_json::from_value(config.clone()).map_err(|e| invalid(format!("grpc: {e}")))?;
        let set = STANDARD
            .decode(std::mem::take(&mut ir.descriptor_set))
            .map_err(|_| invalid("grpc: the descriptor set is not base64".into()))?;
        let pool = DescriptorPool::decode(set.as_slice())
            .map_err(|e| invalid(format!("grpc: the descriptor set is not valid: {e}")))?;
        if pool.services().len() == 0 {
            return Err(invalid("grpc: the descriptor set has no service".into()));
        }
        Ok(Box::new(Compiled(Arc::new(Config { ir, pool }))))
    }
}

/// The request type of the method a path names.
fn input(pool: &DescriptorPool, path: &[u8]) -> Option<MessageDescriptor> {
    let (service, method) = std::str::from_utf8(path)
        .ok()?
        .strip_prefix('/')?
        .split_once('/')?;
    let service = pool.get_service_by_name(service)?;
    let method = service.methods().find(|m| m.name() == method)?;
    Some(method.input())
}

/// How a request carries its messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    /// Length-prefixed; the coding is named by this header.
    Frames(&'static str),
    /// gRPC-Web in base64.
    Text,
    /// The body is one message (Connect).
    Whole,
}

impl CompiledDetector for Compiled {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}

    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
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
        let media = media.filter(|m| m.main_type() == "application")?;
        let (base, codec) = media
            .subtype()
            .split_once('+')
            .unwrap_or((media.subtype(), "proto"));
        let ty = input(&self.0.pool, tx.path);
        let carrier = match base {
            "grpc" | "grpc-web" => Carrier::Frames("grpc-encoding"),
            "grpc-web-text" => Carrier::Text,
            "connect" => Carrier::Frames("connect-content-encoding"),
            "proto" | "protobuf" | "x-protobuf" if ty.is_some() => Carrier::Whole,
            _ => return None,
        };
        let coding = match carrier {
            Carrier::Whole => Coding::Identity,
            Carrier::Text => Coding::from_header(tx.headers, "grpc-encoding"),
            Carrier::Frames(h) => Coding::from_header(tx.headers, h),
        };
        Some(Box::new(Session {
            text: (carrier == Carrier::Text).then(Text::default),
            frames: Frames::new(
                self.0.ir.max_message_bytes,
                coding,
                carrier == Carrier::Whole,
            ),
            method: Method {
                known: ty.is_some(),
                ty: ty.filter(|_| codec == "proto"),
                reported: false,
            },
            config: Arc::clone(&self.0),
            messages: 0,
        }))
    }
}

struct Method {
    known: bool,
    /// `None`: messages are scanned as raw bytes.
    ty: Option<MessageDescriptor>,
    reported: bool,
}

struct Session {
    config: Arc<Config>,
    text: Option<Text>,
    frames: Frames,
    method: Method,
    messages: u32,
}

pub(crate) fn finding(rule: &str, field: Option<String>) -> Finding {
    let mut f = Finding::new(FindingKind::Detector, Location::Body, 0);
    f.rule = Some(rule.to_owned());
    f.family = Some("grpc".into());
    f.field = field;
    f
}

impl BodySession for Session {
    fn feed(&mut self, data: &[u8], end: bool, out: &mut Decoded) -> Result<(), InspectError> {
        if !self.method.known && !self.method.reported {
            self.method.reported = true;
            out.finding(finding("grpc.unknownMethod", None));
            if self.config.ir.unknown_method == CheckAction::Block {
                out.deny(Reason::ContentPolicy, "grpc.unknownMethod");
                return Ok(());
            }
        }
        let decoded;
        let data = match &mut self.text {
            Some(t) => match t.decode(data, end) {
                Some(d) => {
                    decoded = d;
                    &decoded[..]
                }
                None => {
                    out.deny(Reason::ParseError, "grpc.base64");
                    return Ok(());
                }
            },
            None => data,
        };
        let (config, ty) = (&self.config, self.method.ty.as_ref());
        let messages = &mut self.messages;
        let r = self.frames.feed(data, end, &mut |message| {
            *messages = messages.saturating_add(1);
            if config.ir.max_messages > 0 && *messages > config.ir.max_messages {
                return Err((Reason::LimitExceeded, "grpc.messages"));
            }
            match ty {
                Some(ty) => walk::message(config, ty, message, out),
                None => {
                    out.field("/message", message.to_vec());
                    Ok(())
                }
            }
        });
        if let Err((reason, code)) = r {
            out.deny(reason, code);
        }
        Ok(())
    }

    fn unbounded_stream(&self) -> bool {
        self.frames.framed()
    }
}
