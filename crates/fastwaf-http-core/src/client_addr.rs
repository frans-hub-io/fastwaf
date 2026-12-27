//! The client's address: PROXY protocol and forwarding headers, from trusted peers only.
//!
//! Every doubt ends with the address of the connection itself: an untrusted peer, too few
//! entries, an entry that is not an address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use http::{HeaderMap, HeaderName};
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
const V1_MAX: usize = 107;
const V2_MAX_BODY: usize = 4096;

/// The header a trusted peer names the client in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ClientAddressSource {
    /// `X-Forwarded-For`.
    #[default]
    XForwardedFor,
    /// The `for` parameters of `Forwarded` (RFC 7239).
    Forwarded,
    /// A header with exactly one address, such as `X-Real-IP`. It is read when the peer is
    /// trusted.
    Single(HeaderName),
}

/// Whose forwarded address is believed.
///
/// The chain of a request is every entry of the header, then the peer. The walk starts at the
/// peer and moves left while the current hop is trusted; the first hop that is not is the
/// client. An entry that is not an address stops it at the hop to its right. A hop is trusted
/// when it is in `trusted_peers`, or by its position when only `trusted_hops` is set; with both
/// it must satisfy both. The default trusts nobody, and the client is the peer.
#[derive(Clone, Debug, Default)]
pub struct ClientAddrOptions {
    /// Networks of the proxies in front.
    pub trusted_peers: Vec<IpNet>,
    /// Hops trusted by position, the peer being the first.
    pub trusted_hops: u32,
    /// The header that is read. The backend always gets an `X-Forwarded-For`; when another
    /// header is read, it holds only the client found there and the peer.
    pub header: ClientAddressSource,
}

impl ClientAddrOptions {
    /// Whether the hop `ip` is trusted; the peer has position 1.
    pub(crate) fn trusts(&self, ip: IpAddr, position: usize) -> bool {
        let near = position <= self.trusted_hops as usize;
        match (self.trusted_peers.is_empty(), self.trusted_hops) {
            (true, _) => near,
            (false, 0) => is_trusted(&self.trusted_peers, ip),
            (false, _) => near && is_trusted(&self.trusted_peers, ip),
        }
    }
}

/// Where the address of a client was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientSource {
    /// The peer of the connection.
    Peer,
    /// `X-Forwarded-For`, this many hops left of the peer (at least 1).
    XForwardedFor(u8),
    /// `Forwarded`, this many hops left of the peer (at least 1).
    Forwarded(u8),
    /// A header with one address.
    Header(HeaderName),
}

/// The most chain entries that are read, from the right.
const MAX_CHAIN: usize = 32;

/// Whether `ip` is in one of `nets`; an IPv4-mapped IPv6 address counts as IPv4.
pub fn is_trusted(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(&ip))
}

pub(crate) struct Resolved {
    pub(crate) client: IpAddr,
    pub(crate) source: ClientSource,
    /// The peer's forwarding headers may be passed on.
    pub(crate) trusted: bool,
}

pub(crate) fn resolve(options: &ClientAddrOptions, peer: IpAddr, headers: &HeaderMap) -> Resolved {
    let peer = peer.to_canonical();
    let trusted = options.trusts(peer, 1);
    let found = trusted.then(|| match &options.header {
        ClientAddressSource::XForwardedFor => {
            let entries = lines(headers, "x-forwarded-for").flat_map(|v| v.split(|b| *b == b','));
            let entries = entries.filter(|e| !e.trim_ascii().is_empty());
            walk(options, peer, entries.map(parse_entry).collect())
                .map(|(ip, n)| (ip, ClientSource::XForwardedFor(n)))
        }
        ClientAddressSource::Forwarded => walk(options, peer, forwarded_entries(headers))
            .map(|(ip, n)| (ip, ClientSource::Forwarded(n))),
        ClientAddressSource::Single(name) => {
            let mut values = lines(headers, name.as_str());
            let one = values.next().filter(|_| values.next().is_none());
            one.and_then(parse_entry)
                .map(|ip| (ip, ClientSource::Header(name.clone())))
        }
    });
    let (client, source) = found.flatten().unwrap_or((peer, ClientSource::Peer));
    Resolved {
        client,
        source,
        trusted,
    }
}

fn lines<'a>(headers: &'a HeaderMap, name: &str) -> impl Iterator<Item = &'a [u8]> {
    headers.get_all(name).into_iter().map(|v| v.as_bytes())
}

/// The first hop from the right that is not trusted, and its distance from the peer; `None`
/// when the walk ends at the peer.
fn walk(
    options: &ClientAddrOptions,
    peer: IpAddr,
    mut entries: Vec<Option<IpAddr>>,
) -> Option<(IpAddr, u8)> {
    if entries.last() == Some(&Some(peer)) {
        entries.pop();
    }
    let mut current = peer;
    let mut moved = 0;
    for entry in entries.iter().rev().take(MAX_CHAIN) {
        let Some(next) = entry.filter(|_| options.trusts(current, moved + 1)) else {
            break;
        };
        current = next;
        moved += 1;
    }
    let hops = u8::try_from(moved).unwrap_or(u8::MAX);
    (moved > 0).then_some((current, hops))
}

/// Splits on `separator` outside quoted strings. A value with an open quote is split at every
/// separator, so that the elements behind the broken one keep their boundaries.
fn split_unquoted(value: &[u8], separator: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let (mut quoted, mut escaped) = (false, false);
    let mut start = 0;
    for (i, b) in value.iter().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ if *b == separator && !quoted => {
                out.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return value.split(|b| *b == separator).collect();
    }
    out.push(&value[start..]);
    out
}

/// The `for` address of every `Forwarded` element; `None` for an element without one.
fn forwarded_entries(headers: &HeaderMap) -> Vec<Option<IpAddr>> {
    lines(headers, "forwarded")
        .flat_map(|v| split_unquoted(v, b','))
        .filter(|e| !e.trim_ascii().is_empty())
        .map(|element| {
            let mut pairs = split_unquoted(element, b';').into_iter();
            pairs.find_map(|pair| {
                let (name, value) = pair.split_at(pair.iter().position(|b| *b == b'=')?);
                let is_for = name.trim_ascii().eq_ignore_ascii_case(b"for");
                is_for.then(|| parse_entry(&value[1..])).flatten()
            })
        })
        .collect()
}

/// An address, with or without a port, brackets or quotes.
fn parse_entry(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?.trim();
    let inner = entry.strip_prefix('"').and_then(|e| e.strip_suffix('"'));
    let entry = inner.unwrap_or(entry);
    entry
        .parse::<IpAddr>()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| {
            let inner = entry.strip_prefix('[')?.strip_suffix(']')?;
            inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        })
        .map(|ip| ip.to_canonical())
}

/// Reads the PROXY protocol header (v1 or v2) of a connection and returns the client's
/// address. Call it on the raw connection, before TLS.
///
/// A peer outside `trusted` keeps its own address and nothing is read, so a header it sends
/// anyway is refused later as malformed HTTP or TLS. A trusted peer must send a header within
/// `timeout`; `LOCAL` and `UNKNOWN` give the peer's address. Not a byte behind the header is
/// read.
pub async fn read_proxy_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    trusted: &[IpNet],
    timeout: Duration,
) -> io::Result<SocketAddr> {
    if !is_trusted(trusted, peer.ip()) {
        return Ok(peer);
    }
    tokio::time::timeout(timeout, read_header(stream, peer))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

async fn read_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
) -> io::Result<SocketAddr> {
    let mut start = [0_u8; 12];
    stream.read_exact(&mut start).await?;
    if start == V2_SIGNATURE {
        return read_v2(stream, peer).await;
    }
    if !start.starts_with(b"PROXY ") {
        return Err(invalid("PROXY header expected"));
    }
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= V1_MAX {
            return Err(invalid("PROXY v1 header too long"));
        }
        line.push(stream.read_u8().await?);
    }
    parse_v1(&line[..line.len() - 2], peer).ok_or_else(|| invalid("malformed PROXY v1 header"))
}

fn parse_v1(line: &[u8], peer: SocketAddr) -> Option<SocketAddr> {
    let text = std::str::from_utf8(line).ok()?;
    let mut parts = text.split(' ');
    parts.next().filter(|p| *p == "PROXY")?;
    let family = parts.next()?;
    if family == "UNKNOWN" {
        return Some(peer);
    }
    let (src, dst) = (parts.next()?, parts.next()?);
    let (src, dst): (IpAddr, IpAddr) = (src.parse().ok()?, dst.parse().ok()?);
    let matches = match family {
        "TCP4" => src.is_ipv4() && dst.is_ipv4(),
        "TCP6" => src.is_ipv6() && dst.is_ipv6(),
        _ => false,
    };
    let port = parse_port(parts.next()?)?;
    parse_port(parts.next()?)?;
    (matches && parts.next().is_none()).then(|| SocketAddr::new(src, port))
}

fn parse_port(text: &str) -> Option<u16> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())?
}

async fn read_v2<S: AsyncRead + Unpin>(stream: &mut S, peer: SocketAddr) -> io::Result<SocketAddr> {
    let mut fixed = [0_u8; 4];
    stream.read_exact(&mut fixed).await?;
    let len = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
    if len > V2_MAX_BODY {
        return Err(invalid("PROXY v2 header too long"));
    }
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await?;
    match fixed[0] {
        0x20 => return Ok(peer),
        0x21 => {}
        _ => return Err(invalid("unsupported PROXY v2 command")),
    }
    let short = || invalid("short PROXY v2 address");
    match fixed[1] {
        0x11 => {
            let b: [u8; 12] = body
                .get(..12)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(short)?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Ok(SocketAddr::new(ip.into(), u16::from_be_bytes([b[8], b[9]])))
        }
        0x21 => {
            let b = body.get(..36).ok_or_else(short)?;
            let ip: [u8; 16] = b[..16].try_into().map_err(|_| short())?;
            Ok(SocketAddr::new(
                Ipv6Addr::from(ip).into(),
                u16::from_be_bytes([b[32], b[33]]),
            ))
        }
        _ => Ok(peer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    /// The client and its source for `trusted` networks, `hops` and the lines of one header.
    fn find(
        header: ClientAddressSource,
        trusted: &[&str],
        hops: u32,
        peer: &str,
        lines: &[(&str, &str)],
    ) -> (String, ClientSource) {
        let o = ClientAddrOptions {
            trusted_peers: trusted.iter().map(|n| n.parse().unwrap()).collect(),
            trusted_hops: hops,
            header,
        };
        let mut h = HeaderMap::new();
        for (n, v) in lines {
            let n = HeaderName::from_bytes(n.as_bytes()).unwrap();
            h.append(n, HeaderValue::from_str(v).unwrap());
        }
        let r = resolve(&o, peer.parse().unwrap(), &h);
        (r.client.to_string(), r.source)
    }

    const LB: &str = "198.51.100.10";
    const LBS: &[&str] = &["198.51.100.0/24"];

    #[test]
    fn x_forwarded_for_is_walked_from_the_right() {
        use ClientSource::{Peer, XForwardedFor};
        let both = "203.0.113.250, 203.0.113.7, 198.51.100.10";
        for (nets, hops, peer, lines, want, source) in [
            // The examples of docs/concepts/client-ip.md.
            (
                &[][..],
                0,
                LB,
                &["203.0.113.250, 198.51.100.10"][..],
                LB,
                Peer,
            ),
            (LBS, 0, LB, &[both], "203.0.113.7", XForwardedFor(1)),
            (
                LBS,
                0,
                "203.0.113.9",
                &["203.0.113.250, 203.0.113.9"],
                "203.0.113.9",
                Peer,
            ),
            (&[], 1, LB, &[both], "203.0.113.7", XForwardedFor(1)),
            (
                LBS,
                0,
                LB,
                &["203.0.113.7, unknown, 198.51.100.10"],
                LB,
                Peer,
            ),
            // The peer need not be in the header, and lines are joined.
            (
                LBS,
                0,
                LB,
                &["203.0.113.250", "203.0.113.7"],
                "203.0.113.7",
                XForwardedFor(1),
            ),
            (
                LBS,
                0,
                LB,
                &["203.0.113.7:80, 198.51.100.8"],
                "203.0.113.7",
                XForwardedFor(2),
            ),
            (
                LBS,
                0,
                "::ffff:198.51.100.10",
                &["[2001:db8::1]"],
                "2001:db8::1",
                XForwardedFor(1),
            ),
            (
                &[],
                2,
                LB,
                &["203.0.113.7, 192.0.2.8"],
                "203.0.113.7",
                XForwardedFor(2),
            ),
            // With both rules a hop must satisfy both.
            (
                LBS,
                1,
                LB,
                &["203.0.113.7, 198.51.100.8"],
                "198.51.100.8",
                XForwardedFor(1),
            ),
            (
                LBS,
                5,
                LB,
                &["203.0.113.7, 192.0.2.8"],
                "192.0.2.8",
                XForwardedFor(1),
            ),
            (LBS, 5, "192.0.2.1", &["203.0.113.7"], "192.0.2.1", Peer),
            // A chain of trusted hops only ends at its left end.
            (
                LBS,
                0,
                LB,
                &["198.51.100.7, 198.51.100.8"],
                "198.51.100.7",
                XForwardedFor(2),
            ),
            (
                LBS,
                0,
                LB,
                &["203.0.113.7,"],
                "203.0.113.7",
                XForwardedFor(1),
            ),
            (LBS, 0, LB, &[], LB, Peer),
        ] {
            let lines: Vec<_> = lines.iter().map(|l| ("x-forwarded-for", *l)).collect();
            let got = find(ClientAddressSource::XForwardedFor, nets, hops, peer, &lines);
            assert_eq!(
                got,
                (want.to_owned(), source),
                "{nets:?} {hops} {peer} {lines:?}"
            );
        }
        let long = vec!["198.51.100.8"; 100].join(",");
        let lines = [("x-forwarded-for", long.as_str())];
        let got = find(ClientAddressSource::XForwardedFor, LBS, 0, LB, &lines);
        assert_eq!(got.1, XForwardedFor(32));
    }

    #[test]
    fn other_headers_follow_the_same_trust_rules() {
        use ClientSource::{Forwarded, Header, Peer};
        for (value, want, source) in [
            ("for=203.0.113.7", "203.0.113.7", Forwarded(1)),
            (
                "For=\"203.0.113.7:80\";proto=https;by=_x",
                "203.0.113.7",
                Forwarded(1),
            ),
            ("for=\"[2001:db8::1]:80\"", "2001:db8::1", Forwarded(1)),
            (
                "for=192.0.2.1, for=203.0.113.7 , for=198.51.100.8",
                "203.0.113.7",
                Forwarded(2),
            ),
            (
                "host=\"x\\\"y,for=192.0.2.1\";for=203.0.113.7",
                "203.0.113.7",
                Forwarded(1),
            ),
            ("for=203.0.113.7, for=unknown", LB, Peer),
            ("for=203.0.113.7, proto=https", LB, Peer),
            ("for=_hidden", LB, Peer),
        ] {
            let lines = [("forwarded", value), ("x-forwarded-for", "192.0.2.66")];
            let got = find(ClientAddressSource::Forwarded, LBS, 0, LB, &lines);
            assert_eq!(got, (want.to_owned(), source), "{value}");
        }
        let name = HeaderName::from_static("cf-connecting-ip");
        let single = |peer, lines: &[(&str, &str)]| {
            find(
                ClientAddressSource::Single(name.clone()),
                LBS,
                0,
                peer,
                lines,
            )
        };
        let one = ("cf-connecting-ip", "203.0.113.7");
        assert_eq!(
            single(LB, &[one]),
            ("203.0.113.7".into(), Header(name.clone()))
        );
        assert_eq!(single("192.0.2.1", &[one]), ("192.0.2.1".into(), Peer));
        assert_eq!(single(LB, &[one, one]), (LB.into(), Peer));
        let two = ("cf-connecting-ip", "203.0.113.7, 192.0.2.1");
        assert_eq!(single(LB, &[two]), (LB.into(), Peer));
    }

    async fn proxy(input: &[u8], trusted: bool) -> (Option<String>, usize) {
        let nets = ["192.0.2.0/24".parse().unwrap()];
        let peer = if trusted {
            "192.0.2.1:5"
        } else {
            "198.51.100.1:5"
        };
        let mut s = input;
        let r = read_proxy_header(&mut s, peer.parse().unwrap(), &nets, Duration::from_secs(1));
        let r = r.await.ok().map(|a| a.to_string());
        (r, s.len())
    }

    #[tokio::test]
    async fn proxy_protocol_headers() {
        let v1 = b"PROXY TCP4 203.0.113.7 192.0.2.9 4711 443\r\nGET";
        assert_eq!(proxy(v1, true).await, (Some("203.0.113.7:4711".into()), 3));
        assert_eq!(
            proxy(v1, false).await,
            (Some("198.51.100.1:5".into()), v1.len())
        );
        assert_eq!(
            proxy(b"PROXY UNKNOWN\r\nGET", true).await,
            (Some("192.0.2.1:5".into()), 3)
        );
        for bad in [
            &b"PROXY TCP4 203.0.113.7 192.0.2.9 +1 443\r\n"[..],
            b"PROXY TCP6 203.0.113.7 192.0.2.9 1 443\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.9 1\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            &[b'P'; 200],
        ] {
            assert_eq!(proxy(bad, true).await.0, None);
        }
        let mut v2 = V2_SIGNATURE.to_vec();
        v2.extend([
            0x21, 0x11, 0, 15, 203, 0, 113, 7, 192, 0, 2, 9, 0x12, 0x67, 1, 187, 4, 0, 0,
        ]);
        v2.extend(b"GET");
        assert_eq!(proxy(&v2, true).await, (Some("203.0.113.7:4711".into()), 3));
        v2[12] = 0x20;
        assert_eq!(proxy(&v2, true).await, (Some("192.0.2.1:5".into()), 3));
        v2[12] = 0x31;
        assert_eq!(proxy(&v2, true).await.0, None);
    }
}
