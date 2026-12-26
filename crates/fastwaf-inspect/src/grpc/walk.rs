//! A walk over the protobuf wire format of one message, guided by its descriptor.

use fastwaf_core::{Decoded, Reason};
use fastwaf_ir::plugins::CheckAction;
use prost_reflect::{Kind, MessageDescriptor};

use crate::grpc::frames::Refusal;
use crate::grpc::{Config, finding};

const BAD: Refusal = (Reason::ParseError, "grpc.message");
const DEPTH: Refusal = (Reason::LimitExceeded, "grpc.depth");
/// Findings per message.
pub(super) const MAX_FINDINGS: u32 = 16;

struct Walk<'a> {
    config: &'a Config,
    out: &'a mut Decoded,
    fields: u32,
    findings: u32,
    path: String,
}

/// Fields and limits of one message.
pub(super) fn message(
    config: &Config,
    ty: &MessageDescriptor,
    data: &[u8],
    out: &mut Decoded,
) -> Result<(), Refusal> {
    let mut w = Walk {
        config,
        out,
        fields: 0,
        findings: 0,
        path: String::new(),
    };
    w.message(Some(ty), data, 1, None).map(|_| ())
}

fn varint(data: &mut &[u8]) -> Result<u64, Refusal> {
    let mut v = 0_u64;
    for i in 0..10 {
        let (b, rest) = data.split_first().ok_or(BAD)?;
        *data = rest;
        if i == 9 && *b > 1 {
            return Err(BAD);
        }
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(BAD)
}

fn take<'d>(data: &mut &'d [u8], n: u64) -> Result<&'d [u8], Refusal> {
    let n = usize::try_from(n).map_err(|_| BAD)?;
    let (a, b) = data.split_at_checked(n).ok_or(BAD)?;
    *data = b;
    Ok(a)
}

/// Elements of a packed field.
fn packed(kind: &Kind, data: &[u8]) -> usize {
    match kind {
        Kind::Fixed32 | Kind::Sfixed32 | Kind::Float => data.len() / 4,
        Kind::Fixed64 | Kind::Sfixed64 | Kind::Double => data.len() / 8,
        _ => data.iter().filter(|b| **b & 0x80 == 0).count(),
    }
}

impl Walk<'_> {
    fn count(&mut self, n: usize) -> Result<(), Refusal> {
        self.fields = self
            .fields
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        if self.fields > self.config.ir.max_fields {
            return Err((Reason::LimitExceeded, "grpc.fields"));
        }
        Ok(())
    }

    fn scan(&mut self, value: &[u8]) {
        if !value.is_empty() {
            self.out.field(self.path.clone(), value.to_vec());
        }
    }

    fn unknown(&mut self, number: u32) -> Result<(), Refusal> {
        self.findings += 1;
        if self.findings <= MAX_FINDINGS {
            let at = format!("{}/{number}", self.path);
            self.out.finding(finding("grpc.unknownField", Some(at)));
        }
        if self.config.ir.unknown_field == CheckAction::Block {
            return Err((Reason::ContentPolicy, "grpc.unknownField"));
        }
        Ok(())
    }

    /// Reads fields until the end of `data`, or of the group `group`. `None` as type: an
    /// unknown group.
    fn message<'d>(
        &mut self,
        ty: Option<&MessageDescriptor>,
        mut data: &'d [u8],
        depth: u32,
        group: Option<u32>,
    ) -> Result<&'d [u8], Refusal> {
        if depth > self.config.ir.max_depth {
            return Err(DEPTH);
        }
        let any = ty.is_some_and(|t| t.full_name() == "google.protobuf.Any");
        let mut packed_type: Option<MessageDescriptor> = None;
        let mut packed_value: Option<&[u8]> = None;
        let len = self.path.len();
        while !data.is_empty() {
            self.count(1)?;
            let key = varint(&mut data)?;
            let number = u32::try_from(key >> 3).map_err(|_| BAD)?;
            if number == 0 || number >= 1 << 29 {
                return Err(BAD);
            }
            let wire = key & 7;
            if wire == 4 {
                return if group == Some(number) {
                    Ok(data)
                } else {
                    Err(BAD)
                };
            }
            let field = ty.and_then(|t| {
                t.get_field(number)
                    .map(|f| (f.name().to_owned(), f.kind(), f.is_list()))
                    .or_else(|| {
                        t.get_extension(number)
                            .map(|f| (f.full_name().to_owned(), f.kind(), f.is_list()))
                    })
            });
            let known = field.is_some();
            if let Some((name, _, _)) = &field {
                self.path.push('/');
                self.path.push_str(name);
            }
            let kind = field.as_ref().map(|(_, k, _)| k);
            let list = field.as_ref().is_some_and(|(_, _, l)| *l);
            let fits = match wire {
                0 => {
                    varint(&mut data)?;
                    kind.is_some_and(|k| k.wire_type() as u64 == 0)
                }
                1 => {
                    take(&mut data, 8)?;
                    kind.is_some_and(|k| k.wire_type() as u64 == 1)
                }
                5 => {
                    take(&mut data, 4)?;
                    kind.is_some_and(|k| k.wire_type() as u64 == 5)
                }
                3 => {
                    let inner = match kind {
                        Some(Kind::Message(m)) => Some(m),
                        _ => None,
                    };
                    data = self.message(inner, data, depth + 1, Some(number))?;
                    inner.is_some()
                }
                2 => {
                    let n = varint(&mut data)?;
                    let value = take(&mut data, n)?;
                    match kind {
                        Some(Kind::Message(m)) => {
                            self.message(Some(m), value, depth + 1, None)?;
                            true
                        }
                        Some(Kind::String) if any && number == 1 => {
                            let name = std::str::from_utf8(value).unwrap_or("");
                            let name = name.rsplit('/').next().unwrap_or("");
                            packed_type = self.config.pool.get_message_by_name(name);
                            self.scan(value);
                            true
                        }
                        Some(Kind::Bytes) if any && number == 2 => {
                            packed_value = Some(value);
                            true
                        }
                        Some(Kind::String | Kind::Bytes) => {
                            self.scan(value);
                            true
                        }
                        Some(k) if list => {
                            self.count(packed(k, value))?;
                            true
                        }
                        _ => {
                            self.scan(value);
                            false
                        }
                    }
                }
                _ => return Err(BAD),
            };
            self.path.truncate(len);
            if (!known || !fits) && ty.is_some() {
                self.unknown(number)?;
            }
        }
        if group.is_some() {
            return Err(BAD);
        }
        if let Some(value) = packed_value {
            self.path.push_str("/value");
            match &packed_type {
                Some(m) => {
                    self.message(Some(m), value, depth + 1, None)?;
                }
                None => self.scan(value),
            }
            self.path.truncate(len);
        }
        Ok(data)
    }
}
