//! The client's address: PROXY protocol and `X-Forwarded-For`, from trusted peers only.
//!
//! Every doubt ends with the address of the connection itself: an untrusted peer, too few
//! entries, an entry that is not an address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use http::HeaderMap;
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
const V1_MAX: usize = 107;
const V2_MAX_BODY: usize = 4096;

/// Whose forwarded address is believed.
#[derive(Clone, Debug, Default)]
pub struct ClientAddrOptions {
    /// Peers whose `X-Forwarded-For` is read.
    pub trusted_peers: Vec<IpNet>,
    /// Number of trusted proxies in front, the peer included. With 1 the client is the last
    /// `X-Forwarded-For` entry; 0 never reads the header.
    pub trusted_hops: u32,
}

/// Whether `ip` is in one of `nets`; an IPv4-mapped IPv6 address counts as IPv4.
pub fn is_trusted(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(&ip))
}

pub(crate) struct Resolved {
    pub(crate) client: IpAddr,
    /// The peer's forwarding headers may be passed on.
    pub(crate) trusted: bool,
}

pub(crate) fn resolve(options: &ClientAddrOptions, peer: IpAddr, headers: &HeaderMap) -> Resolved {
    let peer = peer.to_canonical();
    let untrusted = Resolved {
        client: peer,
        trusted: false,
    };
    let hops = options.trusted_hops as usize;
    if hops == 0 || !is_trusted(&options.trusted_peers, peer) {
        return untrusted;
    }
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return untrusted;
        };
        entries.extend(value.split(',').map(str::trim));
    }
    let Some(first) = entries.len().checked_sub(hops) else {
        return untrusted;
    };
    let trusted: Option<Vec<IpAddr>> = entries[first..].iter().map(|e| parse_entry(e)).collect();
    match trusted.as_deref() {
        Some([client, ..]) => Resolved {
            client: *client,
            trusted: true,
        },
        _ => untrusted,
    }
}

fn parse_entry(entry: &str) -> Option<IpAddr> {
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

    fn xff(options: &ClientAddrOptions, peer: &str, lines: &[&str]) -> (String, bool) {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append("x-forwarded-for", HeaderValue::from_str(l).unwrap());
        }
        let r = resolve(options, peer.parse().unwrap(), &h);
        (r.client.to_string(), r.trusted)
    }

    #[test]
    fn forwarded_for_counts_from_the_trusted_side() {
        let o = |trusted_hops| ClientAddrOptions {
            trusted_peers: vec!["203.0.113.0/24".parse().unwrap()],
            trusted_hops,
        };
        let peer = "203.0.113.9";
        let own = |p: &str| (p.to_owned(), false);
        assert_eq!(
            xff(&o(1), peer, &["192.0.2.77, 198.51.100.7"]).0,
            "198.51.100.7"
        );
        assert_eq!(
            xff(&o(2), peer, &["192.0.2.77", "198.51.100.7:80, 203.0.113.8"]).0,
            "198.51.100.7"
        );
        assert_eq!(
            xff(&o(1), "::ffff:203.0.113.9", &["[2001:db8::1]"]).0,
            "2001:db8::1"
        );
        assert_eq!(xff(&o(1), "192.0.2.1", &["198.51.100.7"]), own("192.0.2.1"));
        assert_eq!(xff(&o(0), peer, &["198.51.100.7"]), own(peer));
        assert_eq!(xff(&o(3), peer, &["198.51.100.7, 203.0.113.8"]), own(peer));
        assert_eq!(xff(&o(2), peer, &["198.51.100.7, unknown"]), own(peer));
        assert_eq!(xff(&o(1), peer, &["198.51.100.7,"]), own(peer));
        assert_eq!(xff(&o(1), peer, &[]), own(peer));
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
