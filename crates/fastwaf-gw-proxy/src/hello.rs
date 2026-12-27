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

/// What a TLS fingerprint is made of. GREASE values are left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelloFacts {
    /// The highest version offered.
    pub version: u16,
    /// Cipher suites in the order sent.
    pub ciphers: Vec<u16>,
    /// Extension types in the order sent.
    pub extensions: Vec<u16>,
    /// Signature algorithms in the order sent.
    pub signatures: Vec<u16>,
    /// The first application protocol offered.
    pub alpn: Option<Vec<u8>>,
}

/// Values reserved by RFC 8701, which clients send at random.
fn is_grease(v: u16) -> bool {
    let [a, b] = v.to_be_bytes();
    a == b && a & 0x0f == 0x0a
}

fn values(list: &[u8]) -> Result<Vec<u16>, BadHello> {
    if !list.len().is_multiple_of(2) {
        return Err(BadHello);
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .filter(|v| !is_grease(*v))
        .collect())
}

/// Joins the handshake messages of the TLS records at the start of `records`. It stops at the
/// first byte that is not part of a complete handshake record.
pub fn handshake_bytes(records: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(records.len());
    let mut r = Reader { b: records };
    while let Ok(22) = r.u8() {
        let Ok(part) = r.take(2).and_then(|_| r.vec16()) else {
            break;
        };
        out.extend_from_slice(part);
    }
    out
}

/// Reads what a fingerprint needs from the ClientHello at the start of `payload`.
pub fn parse_client_hello_facts(payload: &[u8]) -> Result<HelloFacts, BadHello> {
    let mut r = Reader { b: payload };
    if r.u8()? != 1 {
        return Err(BadHello);
    }
    let high = r.u8()?;
    let len = (high << 16) | r.u16()?;
    let mut r = Reader { b: r.take(len)? };
    let legacy = r.take(2)?;
    let mut facts = HelloFacts {
        version: u16::from_be_bytes([legacy[0], legacy[1]]),
        ..HelloFacts::default()
    };
    r.take(32)?;
    r.vec8()?;
    facts.ciphers = values(r.vec16()?)?;
    r.vec8()?;
    if r.b.is_empty() {
        return Ok(facts);
    }
    let mut ext = Reader { b: r.vec16()? };
    while !ext.b.is_empty() {
        let kind = ext.take(2)?;
        let kind = u16::from_be_bytes([kind[0], kind[1]]);
        let mut data = Reader { b: ext.vec16()? };
        if is_grease(kind) {
            continue;
        }
        facts.extensions.push(kind);
        match kind {
            0x000d => facts.signatures = values(data.vec16()?)?,
            0x0010 => {
                let mut names = Reader { b: data.vec16()? };
                facts.alpn = Some(names.vec8()?.to_vec());
            }
            0x002b => {
                if let Some(v) = values(data.vec8()?)?.into_iter().max() {
                    facts.version = v;
                }
            }
            _ => {}
        }
    }
    Ok(facts)
}
