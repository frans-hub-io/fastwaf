//! Bounded reading and writing of the MQTT data representations (MQTT 3.1.1 §1.5,
//! MQTT 5 §1.5).
//!
//! Every read checks the bytes present before it slices; nothing read from the wire sizes an
//! allocation here (GW-8). Strings and binary data are zero-copy slices of the frame.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::MqttError;
use crate::types::{MAX_REMAINING_LENGTH, MqttStr};

/// What a Variable Byte Integer at the front of a slice is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VarInt {
    /// The slice ends inside the integer; `read` bytes were all continuation bytes.
    Incomplete {
        /// Bytes read.
        read: usize,
        /// Value of the bytes read so far.
        partial: u32,
    },
    /// A complete integer of `len` bytes.
    Value {
        /// The value.
        value: u32,
        /// Encoded length, 1 to 4.
        len: usize,
    },
}

/// Parses a Variable Byte Integer (v5 §1.5.5, v3.1.1 §2.2.3): at most four bytes, and the
/// minimum number of bytes [MQTT-1.5.5-1]. A fifth byte, or a final zero byte after a
/// continuation byte, is malformed.
pub(crate) fn parse_varint(b: &[u8]) -> Result<VarInt, MqttError> {
    let mut value: u32 = 0;
    let mut mult: u32 = 1;
    for i in 0..4 {
        let Some(&byte) = b.get(i) else {
            return Ok(VarInt::Incomplete {
                read: i,
                partial: value,
            });
        };
        value += u32::from(byte & 0x7f) * mult;
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(MqttError::Malformed("non-minimal variable byte integer"));
            }
            return Ok(VarInt::Value { value, len: i + 1 });
        }
        mult *= 128;
    }
    Err(MqttError::Malformed(
        "variable byte integer longer than 4 bytes",
    ))
}

/// A cursor over one frame's bytes.
#[derive(Clone, Debug)]
pub(crate) struct Reader {
    buf: Bytes,
    pos: usize,
}

const TRUNCATED: MqttError = MqttError::Malformed("packet shorter than its fields");

impl Reader {
    /// A reader over `buf`.
    pub(crate) fn new(buf: Bytes) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Bytes not read yet.
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when every byte was read.
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// One byte.
    pub(crate) fn u8(&mut self) -> Result<u8, MqttError> {
        let b = *self.buf.get(self.pos).ok_or(TRUNCATED)?;
        self.pos += 1;
        Ok(b)
    }

    /// A Two Byte Integer (§1.5.2).
    pub(crate) fn u16(&mut self) -> Result<u16, MqttError> {
        let hi = self.u8()?;
        let lo = self.u8()?;
        Ok(u16::from_be_bytes([hi, lo]))
    }

    /// A Four Byte Integer (v5 §1.5.3).
    pub(crate) fn u32(&mut self) -> Result<u32, MqttError> {
        let hi = self.u16()?;
        let lo = self.u16()?;
        Ok((u32::from(hi) << 16) | u32::from(lo))
    }

    /// A Variable Byte Integer (v5 §1.5.5).
    pub(crate) fn varint(&mut self) -> Result<u32, MqttError> {
        let rest = self.buf.get(self.pos..).unwrap_or_default();
        match parse_varint(rest)? {
            VarInt::Value { value, len } => {
                self.pos += len;
                Ok(value)
            }
            VarInt::Incomplete { .. } => Err(TRUNCATED),
        }
    }

    /// The next `n` bytes, checked against the bytes present.
    pub(crate) fn take(&mut self, n: usize) -> Result<Bytes, MqttError> {
        if n > self.remaining() {
            return Err(TRUNCATED);
        }
        let out = self.buf.slice(self.pos..self.pos + n);
        self.pos += n;
        Ok(out)
    }

    /// Binary Data (§1.5.6): a two-byte length, then the bytes.
    pub(crate) fn binary(&mut self) -> Result<Bytes, MqttError> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// A UTF-8 Encoded String (§1.5.4, [MQTT-1.5.4-1], [MQTT-1.5.4-2]).
    pub(crate) fn string(&mut self) -> Result<MqttStr, MqttError> {
        MqttStr::new(self.binary()?)
    }

    /// Every byte not read yet.
    pub(crate) fn rest(&mut self) -> Bytes {
        let out = self.buf.slice(self.pos..);
        self.pos = self.buf.len();
        out
    }

    /// A reader over the next `n` bytes, which this reader skips.
    pub(crate) fn sub(&mut self, n: usize) -> Result<Reader, MqttError> {
        Ok(Reader::new(self.take(n)?))
    }
}

/// Appends a Variable Byte Integer.
pub(crate) fn put_varint(out: &mut BytesMut, mut v: u32) -> Result<(), MqttError> {
    if v > MAX_REMAINING_LENGTH {
        return Err(MqttError::TooLarge {
            declared: v,
            limit: MAX_REMAINING_LENGTH,
        });
    }
    loop {
        let mut byte = (v % 128) as u8;
        v /= 128;
        if v > 0 {
            byte |= 0x80;
        }
        out.put_u8(byte);
        if v == 0 {
            return Ok(());
        }
    }
}

/// Encoded length of a Variable Byte Integer.
pub(crate) fn varint_len(v: usize) -> usize {
    match v {
        0..=127 => 1,
        128..=16_383 => 2,
        16_384..=2_097_151 => 3,
        _ => 4,
    }
}

/// Appends Binary Data.
pub(crate) fn put_binary(out: &mut BytesMut, b: &[u8]) -> Result<(), MqttError> {
    let n = u16::try_from(b.len())
        .map_err(|_| MqttError::Malformed("field longer than 65535 bytes"))?;
    out.put_u16(n);
    out.put_slice(b);
    Ok(())
}

/// Appends a UTF-8 Encoded String.
pub(crate) fn put_str(out: &mut BytesMut, s: &str) -> Result<(), MqttError> {
    put_binary(out, s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_examples_of_v5_1_5_5() {
        for (bytes, value) in [
            (&[0x00][..], 0u32),
            (&[0x7f], 127),
            (&[0x80, 0x01], 128),
            (&[0xff, 0x7f], 16_383),
            (&[0x80, 0x80, 0x01], 16_384),
            (&[0xff, 0xff, 0x7f], 2_097_151),
            (&[0x80, 0x80, 0x80, 0x01], 2_097_152),
            (&[0xff, 0xff, 0xff, 0x7f], 268_435_455),
        ] {
            assert_eq!(
                parse_varint(bytes).unwrap(),
                VarInt::Value {
                    value,
                    len: bytes.len()
                }
            );
            let mut out = BytesMut::new();
            put_varint(&mut out, value).unwrap();
            assert_eq!(&out[..], bytes);
            assert_eq!(varint_len(value as usize), bytes.len());
        }
    }

    #[test]
    fn varint_mqtt_1_5_5_1_non_minimal_and_five_bytes_are_malformed() {
        assert!(parse_varint(&[0x80, 0x00]).is_err());
        assert!(parse_varint(&[0xff, 0x80, 0x00]).is_err());
        assert!(parse_varint(&[0x80, 0x80, 0x80, 0x80, 0x01]).is_err());
        assert_eq!(
            parse_varint(&[0x80, 0x80]).unwrap(),
            VarInt::Incomplete {
                read: 2,
                partial: 0
            }
        );
        assert!(put_varint(&mut BytesMut::new(), MAX_REMAINING_LENGTH + 1).is_err());
    }

    #[test]
    fn reader_checks_the_bytes_present() {
        let mut r = Reader::new(Bytes::from_static(&[0x00, 0x05, b'a']));
        assert!(r.clone().binary().is_err());
        assert_eq!(r.u16().unwrap(), 5);
        assert!(r.take(2).is_err());
        assert_eq!(r.rest(), Bytes::from_static(b"a"));
        assert!(r.u8().is_err());
    }
}
