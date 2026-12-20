//! TLS listeners (GW-13, GW-14): the Terminate handshake and the Passthrough SNI peek.
//!
//! Every TLS listener: the first byte must be a TLS handshake record (`0x16`) and arrive
//! within `firstByteMs`; the handshake slots of the listener (`maxHandshakes`,
//! `maxHandshakesPerSource`, IPv6 per /64) bound concurrent handshakes, and a full listener
//! evicts its oldest connection that has sent no byte.
//!
//! Terminate: rustls (aws-lc-rs) with the listener's compiled `ServerConfig`, bounded by
//! `handshakeMs`; then `clientSans` is checked on the verified leaf.
//!
//! Passthrough: the first record is read (at most 16 KiB of payload, within `firstByteMs`),
//! the ClientHello must be complete inside it, and its SNI selects the route. The bytes read
//! are forwarded to the backend unchanged before the streams are spliced.
//!
//! A port shared by several TLS listeners (distinct hostnames, contract amendment A2) always
//! peeks the first record the same way; its SNI selects the listener, and a Terminate listener
//! then runs its handshake over a [`Prefixed`] stream that replays the peeked bytes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// TLS record type of a handshake.
pub const TLS_HANDSHAKE_RECORD: u8 = 0x16;
/// Largest TLS record payload.
pub const MAX_RECORD: usize = 16 * 1024;
/// Bytes reserved from the pod budget for the rustls state of a Terminate connection, on top
/// of `connReserveBytes`, from the start of its handshake until it closes (GW-9, contract
/// amendment A17-P). Measured with the counting allocator (`tests/tls_memory.rs`): 8.4 KiB
/// (14.2 KiB with a client certificate) while the server flight is built, 6.2 KiB established,
/// and 34.8 KiB once a full-size record has been received, because rustls keeps its receive
/// buffer; 40 KiB covers that and the aws-lc key state outside the Rust heap.
pub const TLS_CONN_RESERVE: u64 = 40 * 1024;

/// Outcome of a TLS accept (`fastwaf_gw_tls_handshakes_total{result}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeResult {
    /// Completed (Terminate) or ClientHello read (Passthrough).
    Ok,
    /// The first byte was not a TLS record.
    Plaintext,
    /// A client certificate is required and none was presented.
    NoClientCert,
    /// The client certificate does not chain to the client CA.
    UnknownCa,
    /// The client certificate is expired or not yet valid.
    Expired,
    /// Another client certificate error.
    BadClientCert,
    /// The client certificate carries none of `clientSans`.
    SanMismatch,
    /// The client sent an alert.
    PeerAlert,
    /// First byte or handshake too slow.
    Timeout,
    /// No handshake slot.
    Limited,
    /// Evicted before its first byte.
    Evicted,
    /// The ClientHello is not one well-formed record (Passthrough).
    BadHello,
    /// Another TLS protocol error.
    Protocol,
    /// The connection failed or closed early.
    Io,
}

impl HandshakeResult {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            HandshakeResult::Ok => "ok",
            HandshakeResult::Plaintext => "plaintext",
            HandshakeResult::NoClientCert => "no_client_cert",
            HandshakeResult::UnknownCa => "unknown_ca",
            HandshakeResult::Expired => "expired",
            HandshakeResult::BadClientCert => "bad_client_cert",
            HandshakeResult::SanMismatch => "san_mismatch",
            HandshakeResult::PeerAlert => "peer_alert",
            HandshakeResult::Timeout => "timeout",
            HandshakeResult::Limited => "limited",
            HandshakeResult::Evicted => "evicted",
            HandshakeResult::BadHello => "bad_hello",
            HandshakeResult::Protocol => "protocol",
            HandshakeResult::Io => "io",
        }
    }

    /// Classifies a failed rustls accept.
    pub fn from_error(e: &io::Error) -> Self {
        let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) else {
            return HandshakeResult::Io;
        };
        use rustls::CertificateError as C;
        match tls {
            rustls::Error::NoCertificatesPresented => HandshakeResult::NoClientCert,
            rustls::Error::InvalidCertificate(c) => match c {
                C::UnknownIssuer | C::BadSignature | C::UnhandledCriticalExtension => {
                    HandshakeResult::UnknownCa
                }
                C::Expired
                | C::ExpiredContext { .. }
                | C::NotValidYet
                | C::NotValidYetContext { .. } => HandshakeResult::Expired,
                _ => HandshakeResult::BadClientCert,
            },
            rustls::Error::AlertReceived(_) => HandshakeResult::PeerAlert,
            _ => HandshakeResult::Protocol,
        }
    }
}

/// Waits for the first byte and checks that it opens a TLS handshake record.
pub async fn first_byte(stream: &TcpStream, timeout: Duration) -> Result<(), HandshakeResult> {
    let mut first = [0_u8; 1];
    match tokio::time::timeout(timeout, stream.peek(&mut first)).await {
        Err(_) => Err(HandshakeResult::Timeout),
        Ok(Ok(0) | Err(_)) => Err(HandshakeResult::Io),
        Ok(Ok(_)) if first[0] != TLS_HANDSHAKE_RECORD => Err(HandshakeResult::Plaintext),
        Ok(Ok(_)) => Ok(()),
    }
}

/// A stream that first returns bytes already read from it (a peeked ClientHello), then reads
/// on. The replayed bytes are freed once they have been read.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    /// `inner`, replaying `prefix` first.
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Prefixed {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// The underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Bytes not replayed yet.
    pub fn pending(&self) -> usize {
        self.prefix.len() - self.pos
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.pos < me.prefix.len() {
            let n = (me.prefix.len() - me.pos).min(buf.remaining());
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            if me.pos == me.prefix.len() {
                me.prefix = Vec::new();
                me.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Terminates TLS within `timeout`.
pub async fn terminate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: Arc<ServerConfig>,
    timeout: Duration,
) -> Result<TlsStream<S>, HandshakeResult> {
    tokio::time::timeout(timeout, TlsAcceptor::from(config).accept(stream))
        .await
        .map_err(|_| HandshakeResult::Timeout)?
        .map_err(|e| HandshakeResult::from_error(&e))
}

/// `true` when the verified client leaf carries one of `allowed` (case-insensitive), or no
/// SANs are required; `false` when a list is set and the leaf matches none. No certificate
/// passes (`clientAuth: OPTIONAL`).
pub fn client_san_allowed<S>(stream: &TlsStream<S>, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let (_, conn) = stream.get_ref();
    let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
        return true;
    };
    let sans = fastwaf_snapshot::tls::dns_sans(leaf);
    sans.iter()
        .any(|s| allowed.iter().any(|a| a.eq_ignore_ascii_case(s)))
}

/// Verified client certificate DNS SANs (for the policy's `tls_peer_sans`).
pub fn peer_sans<S>(stream: &TlsStream<S>) -> Vec<String> {
    let (_, conn) = stream.get_ref();
    conn.peer_certificates()
        .and_then(|c| c.first())
        .map(|leaf| fastwaf_snapshot::tls::dns_sans(leaf))
        .unwrap_or_default()
}

/// Reads the first TLS record within `timeout` and returns the bytes read with the SNI of
/// the ClientHello it holds.
pub async fn read_client_hello(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(Vec<u8>, Option<String>), HandshakeResult> {
    let read = async {
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0_u8; 2048];
        loop {
            if buf.len() >= 5 {
                if buf[0] != TLS_HANDSHAKE_RECORD {
                    return Err(HandshakeResult::Plaintext);
                }
                let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                if len == 0 || len > MAX_RECORD {
                    return Err(HandshakeResult::BadHello);
                }
                if buf.len() >= 5 + len {
                    let sni = parse_client_hello_sni(&buf[5..5 + len])
                        .map_err(|_| HandshakeResult::BadHello)?;
                    return Ok((buf, sni));
                }
            }
            let want = if buf.len() >= 5 {
                5 + usize::from(u16::from_be_bytes([buf[3], buf[4]])) - buf.len()
            } else {
                5 - buf.len()
            };
            let n = stream
                .read(&mut chunk[..want.min(2048)])
                .await
                .map_err(|_| HandshakeResult::Io)?;
            if n == 0 {
                return Err(HandshakeResult::Io);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| HandshakeResult::Timeout)?
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut list = vec![0];
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name.as_bytes());
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&list);
            exts.extend_from_slice(&[0, 0]);
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
        exts.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg = vec![1];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn sni_is_read() {
        assert_eq!(
            parse_client_hello_sni(&hello(Some("A.Example.com")))
                .unwrap()
                .as_deref(),
            Some("a.example.com")
        );
        assert_eq!(parse_client_hello_sni(&hello(None)).unwrap(), None);
    }

    #[test]
    fn truncated_or_bad_hellos_fail() {
        let h = hello(Some("a.example.com"));
        for cut in 0..h.len() {
            assert!(parse_client_hello_sni(&h[..cut]).is_err(), "cut at {cut}");
        }
        let mut bad = h.clone();
        bad[0] = 2;
        assert!(parse_client_hello_sni(&bad).is_err());
        assert!(parse_client_hello_sni(&hello(Some("a b.example.com"))).is_err());
    }
}
