//! Messages in the JSON codec: field names, nesting and number of fields against the descriptor.

use fastwaf_core::{Decoded, Reason};
use fastwaf_ir::plugins::CheckAction;
use prost_reflect::{Kind, MessageDescriptor};

use crate::grpc::frames::Refusal;
use crate::grpc::walk::MAX_FINDINGS;
use crate::grpc::{Config, finding};
use crate::json::{self, Json, Unreadable};

struct Walk<'a> {
    config: &'a Config,
    out: &'a mut Decoded,
    fields: u32,
    findings: u32,
    path: String,
}

/// Limits and fields of one message. `scan`: also add its strings and keys for the signature
/// scan (nothing else does that for a framed message).
pub(super) fn message(
    config: &Config,
    ty: Option<&MessageDescriptor>,
    data: &[u8],
    scan: bool,
    out: &mut Decoded,
) -> Result<(), Refusal> {
    if data.is_empty() {
        return Ok(());
    }
    let v = json::parse(data).map_err(|e| match e {
        Unreadable::Syntax => (Reason::ParseError, "grpc.message"),
        Unreadable::TooMany => (Reason::LimitExceeded, "grpc.fields"),
    })?;
    if scan {
        v.fields(&mut "/message".to_owned(), out);
    }
    let mut w = Walk {
        config,
        out,
        fields: 0,
        findings: 0,
        path: String::new(),
    };
    w.value(ty, &v, 1)
}

impl Walk<'_> {
    fn count(&mut self) -> Result<(), Refusal> {
        self.fields = self.fields.saturating_add(1);
        if self.fields > self.config.ir.max_fields {
            return Err((Reason::LimitExceeded, "grpc.fields"));
        }
        Ok(())
    }

    fn unknown(&mut self) -> Result<(), Refusal> {
        self.findings += 1;
        if self.findings <= MAX_FINDINGS {
            let at = format!("{}/*", self.path);
            self.out.finding(finding("grpc.unknownField", Some(at)));
        }
        if self.config.ir.unknown_field == CheckAction::Block {
            return Err((Reason::ContentPolicy, "grpc.unknownField"));
        }
        Ok(())
    }

    /// `None` as type: the names are not known.
    fn value(
        &mut self,
        ty: Option<&MessageDescriptor>,
        v: &Json,
        depth: u32,
    ) -> Result<(), Refusal> {
        if depth > self.config.ir.max_depth {
            return Err((Reason::LimitExceeded, "grpc.depth"));
        }
        // The well-known types have a JSON form of their own.
        let ty = ty.filter(|t| !t.full_name().starts_with("google.protobuf."));
        match v {
            Json::Object(all) => {
                let len = self.path.len();
                for (name, v) in all {
                    self.count()?;
                    let field = ty.and_then(|t| {
                        t.get_field_by_json_name(name)
                            .or_else(|| t.get_field_by_name(name))
                    });
                    if let Some(f) = &field {
                        self.path.push('/');
                        self.path.push_str(f.name());
                    } else if ty.is_some() && !name.starts_with('[') {
                        self.unknown()?;
                    }
                    self.field(field.map(|f| f.kind()).as_ref(), v, depth)?;
                    self.path.truncate(len);
                }
            }
            Json::List(all) => {
                for v in all {
                    self.count()?;
                    self.value(ty, v, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn field(&mut self, kind: Option<&Kind>, v: &Json, depth: u32) -> Result<(), Refusal> {
        match (kind, v) {
            (Some(Kind::Message(m)), Json::Object(all)) if m.is_map_entry() => {
                let value = m.map_entry_value_field().kind();
                for (_, v) in all {
                    self.count()?;
                    self.field(Some(&value), v, depth)?;
                }
                Ok(())
            }
            (Some(Kind::Message(m)), Json::List(all)) => {
                for v in all {
                    self.count()?;
                    self.value(Some(m), v, depth + 1)?;
                }
                Ok(())
            }
            (Some(Kind::Message(m)), v) => self.value(Some(m), v, depth + 1),
            (_, v @ (Json::List(_) | Json::Object(_))) => self.value(None, v, depth + 1),
            _ => Ok(()),
        }
    }
}
