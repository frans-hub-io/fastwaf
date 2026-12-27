//! TLS listeners (GW-13, GW-14): the Terminate handshake and the Passthrough SNI peek.
//!
//! Every TLS listener: the first byte must be a TLS handshake record (`0x16`) and arrive
//! within `firstByteMs`; the handshake slots of the listener (`maxHandshakes`,
//! `maxHandshakesPerSource`, IPv6 per /64) bound concurrent handshakes. A source at its own cap
//! makes room by closing its own oldest connection that has sent no byte, never one of another
//! source; when the listener's cap is reached, the listener's oldest such connection is closed.
//!
//! Terminate: rustls (aws-lc-rs) with the listener's compiled `ServerConfig`, bounded by
//! `handshakeMs`; then `clientSans` is checked on the verified leaf. A client certificate chain
//! over 16 KiB or 8 certificates fails the handshake; the size of an accepted one is reserved
//! from the pod budget ([`client_chain_reserve`]).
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

use fastwaf_gw_model::client_chain::is_chain_too_large;
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

pub use crate::hello::{BadHello, parse_client_hello_sni};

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
/// Bytes reserved on top of [`TLS_CONN_RESERVE`] while the handshake of a listener with client
/// authentication runs: rustls buffers a certificate message of up to 64 KiB before the
/// verifier sees it.
pub const CLIENT_AUTH_HANDSHAKE_RESERVE: u64 = 64 * 1024;

/// Part of a client chain's two copies and of the names read from it that [`TLS_CONN_RESERVE`] already has room for, so a
/// connection with a short chain (an ECDSA certificate and one intermediate) reserves no more
/// than one without.
pub const CLIENT_CHAIN_INCLUDED: u64 = 3 * 1024;

/// Bytes reserved on top of [`TLS_CONN_RESERVE`] for a verified client chain until the
/// connection closes: rustls keeps one copy, and the proxy keeps one to verify it again when
/// the listener's client authentication changes, and `names` bytes of names
/// ([`crate::certid::names_kept`]). The first [`CLIENT_CHAIN_INCLUDED`] bytes are not counted.
pub fn client_chain_reserve(chain: &[CertificateDer<'_>], names: u64) -> u64 {
    let one: usize = chain
        .iter()
        .map(|c| c.len() + std::mem::size_of::<CertificateDer<'_>>())
        .sum();
    (2 * one as u64 + names).saturating_sub(CLIENT_CHAIN_INCLUDED)
}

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
    /// The client certificate chain is over the size or count limit.
    CertChainTooLarge,
    /// The client certificate has more names than the proxy keeps.
    CertNamesTooMany,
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
            HandshakeResult::CertChainTooLarge => "cert_chain_too_large",
            HandshakeResult::CertNamesTooMany => "cert_names_too_many",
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
                c if is_chain_too_large(c) => HandshakeResult::CertChainTooLarge,
                _ => HandshakeResult::BadClientCert,
            },
            rustls::Error::AlertReceived(_) => HandshakeResult::PeerAlert,
            _ => HandshakeResult::Protocol,
        }
    }
}

/// Waits for the first byte and checks that it opens a TLS handshake record.
pub async fn first_byte(
    stream: &crate::memguard::Socket,
    timeout: Duration,
) -> Result<(), HandshakeResult> {
    let mut first = [0_u8; 1];
    match tokio::time::timeout(timeout, stream.peek(&mut first)).await {
        Err(_) => Err(HandshakeResult::Timeout),
        Ok(Ok(0) | Err(_)) => Err(HandshakeResult::Io),
        Ok(Ok(_)) if first[0] != TLS_HANDSHAKE_RECORD => Err(HandshakeResult::Plaintext),
        Ok(Ok(_)) => Ok(()),
    }
}

/// Bytes of a handshake kept for the fingerprint of the client: more than the longest message
/// rustls accepts (64 KiB) with its record headers.
pub const MAX_SEEN: usize = 72 * 1024;

/// A stream that first returns bytes already read from it (a peeked ClientHello), then reads
/// on. The replayed bytes are freed once they have been read.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    seen: Option<Vec<u8>>,
    inner: S,
}

impl<S> Prefixed<S> {
    /// `inner`, replaying `prefix` first.
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Prefixed {
            prefix,
            pos: 0,
            seen: None,
            inner,
        }
    }

    /// Keeps a copy of the first bytes read, at most [`MAX_SEEN`], until
    /// [`Prefixed::take_seen`].
    pub fn recording(mut self) -> Self {
        self.seen = Some(Vec::new());
        self
    }

    /// The first bytes read; nothing is kept from now on.
    pub fn take_seen(&mut self) -> Vec<u8> {
        self.seen.take().unwrap_or_default()
    }

    fn record(&mut self, read: &[u8]) {
        if let Some(seen) = &mut self.seen {
            let room = MAX_SEEN.saturating_sub(seen.len()).min(read.len());
            seen.extend_from_slice(&read[..room]);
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
        let before = buf.filled().len();
        if me.pos < me.prefix.len() {
            let n = (me.prefix.len() - me.pos).min(buf.remaining());
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            if me.pos == me.prefix.len() {
                me.prefix = Vec::new();
                me.pos = 0;
            }
            me.record(&buf.filled()[before..]);
            return Poll::Ready(Ok(()));
        }
        let read = Pin::new(&mut me.inner).poll_read(cx, buf);
        me.record(&buf.filled()[before..]);
        read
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
pub async fn read_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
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
