//! The ClientHello parser of the Passthrough SNI peek: reads the `server_name` of one complete
//! ClientHello message. It uses only `core` and `std`, so the fuzz target
//! (`crates/fastwaf-gw-proxy/fuzz`) builds it on its own.

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BadHello> {
        if self.b.len() < n {
            return Err(BadHello);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    fn u8(&mut self) -> Result<usize, BadHello> {
        Ok(usize::from(self.take(1)?[0]))
    }

    fn u16(&mut self) -> Result<usize, BadHello> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn vec8(&mut self) -> Result<&'a [u8], BadHello> {
        let n = self.u8()?;
        self.take(n)
    }

    fn vec16(&mut self) -> Result<&'a [u8], BadHello> {
        let n = self.u16()?;
        self.take(n)
    }
}

/// A ClientHello that is not one complete, well-formed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadHello;

/// Parses a ClientHello handshake message (the payload of one record) and returns its
/// `server_name` host name. The message must be complete within `payload`.
pub fn parse_client_hello_sni(payload: &[u8]) -> Result<Option<String>, BadHello> {
    let mut r = Reader { b: payload };
    if r.u8()? != 1 {
        return Err(BadHello);
    }
    let len_bytes = r.take(3)?;
    let len = (usize::from(len_bytes[0]) << 16)
        | (usize::from(len_bytes[1]) << 8)
        | usize::from(len_bytes[2]);
    let body = r.take(len)?;
    let mut r = Reader { b: body };
    r.take(2)?;
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    if r.b.is_empty() {
        return Ok(None);
    }
    let mut ext = Reader { b: r.vec16()? };
    while !ext.b.is_empty() {
        let kind = ext.u16()?;
        let data = ext.vec16()?;
        if kind != 0 {
            continue;
        }
        let mut list = Reader { b: data };
        let mut names = Reader { b: list.vec16()? };
        while !names.b.is_empty() {
            let name_type = names.u8()?;
            let name = names.vec16()?;
            if name_type == 0 {
                let s = std::str::from_utf8(name).map_err(|_| BadHello)?;
                if s.is_empty()
                    || s.len() > 253
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
                {
                    return Err(BadHello);
                }
                return Ok(Some(s.to_ascii_lowercase()));
            }
        }
        return Ok(None);
    }
    Ok(None)
}
