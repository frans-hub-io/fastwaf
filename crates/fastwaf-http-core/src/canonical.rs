//! The canonical request: the one form that routing, inspection and the backend use.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Version};

use crate::client_addr::{self, ClientAddrOptions};
use crate::framing::{Reject, te_trailers};
use crate::headers::{is_reserved, strip_hop_by_hop};
use crate::path::{PathOptions, clean_query, normalize_path};

/// What the caller knows about an accepted connection.
#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    /// The peer, or the address its PROXY header gave
    /// ([`read_proxy_header`](crate::read_proxy_header)).
    pub peer: SocketAddr,
    /// The port of the listener.
    pub local_port: u16,
    /// TLS was terminated on this connection.
    pub tls: bool,
}

impl ConnectionInfo {
    /// `https` or `http`.
    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }
}

/// The route rule a request matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRoute {
    /// The route's identifier from [`RouteSpec::id`](crate::RouteSpec::id).
    pub route: Arc<str>,
    /// The index of the rule in the route.
    pub rule: usize,
}

/// The canonical head of a request.
///
/// `headers` has no hop-by-hop, framing, `Host` or `Expect` header; `X-Forwarded-For`,
/// `-Proto` and `-Host` are already those the backend gets.
#[derive(Clone, Debug)]
pub struct RequestHead {
    /// The method.
    pub method: Method,
    /// `http` or `https`.
    pub scheme: &'static str,
    /// The host in lower case, without port and trailing dot.
    pub host: String,
    /// The host with the port the client sent.
    pub authority: String,
    /// The normalised path ([`normalize_path`]).
    pub path: String,
    /// The query without `?`.
    pub query: Option<String>,
    /// The client's HTTP version.
    pub version: Version,
    /// The headers.
    pub headers: HeaderMap,
    /// The declared body length.
    pub content_length: Option<u64>,
    /// The request has a body.
    pub has_body: bool,
    /// The request has a body and its rule lets the inspection see it
    /// ([`BodyMode`](crate::BodyMode)).
    pub body_inspectable: bool,
    /// A WebSocket handshake.
    pub websocket: bool,
    /// The client's address.
    pub client: IpAddr,
    /// The peer of the connection.
    pub peer: SocketAddr,
    /// The rule the request matched; `None` until it is routed.
    pub matched: Option<MatchedRoute>,
    pub(crate) te_trailers: bool,
}

impl RequestHead {
    /// Path and query as the backend gets them, before a rewrite.
    pub fn target(&self) -> String {
        join_target(&self.path, self.query.as_deref())
    }

    /// The first value of a header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub(crate) fn is_grpc(&self) -> bool {
        self.header("content-type")
            .is_some_and(|t| t.starts_with("application/grpc"))
    }
}

pub(crate) fn join_target(path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    }
}

/// A request as one of the HTTP versions delivered it.
pub(crate) struct RawRequest {
    pub(crate) method: Method,
    /// Origin form or absolute form.
    pub(crate) target: String,
    /// HTTP/2 `:authority`.
    pub(crate) authority: Option<String>,
    pub(crate) version: Version,
    pub(crate) headers: HeaderMap,
    pub(crate) content_length: Option<u64>,
    pub(crate) has_body: bool,
    pub(crate) websocket: bool,
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

pub(crate) fn canonicalize(
    raw: RawRequest,
    conn: &ConnectionInfo,
    path: PathOptions,
    addr: &ClientAddrOptions,
) -> Result<RequestHead, Reject> {
    let RawRequest {
        method,
        target,
        authority,
        version,
        mut headers,
        content_length,
        has_body,
        websocket,
    } = raw;
    if method == Method::CONNECT {
        return Err(Reject::Connect);
    }
    let mut named = Vec::new();
    for value in headers.get_all(header::HOST) {
        named.push(value.to_str().map_err(|_| Reject::Host)?.to_owned());
    }
    if named.len() > 1 {
        return Err(Reject::Host);
    }
    named.extend(authority);
    let mut target = target.as_str();
    if !target.starts_with('/') {
        let (scheme, rest) = target.split_once("://").ok_or(Reject::Target)?;
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(Reject::Target);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        named.push(rest[..end].to_owned());
        target = match &rest[end..] {
            "" => "/",
            t if t.starts_with('/') => t,
            _ => return Err(Reject::Target),
        };
    }
    let mut authorities = named.iter().map(|a| parse_authority(a));
    let (host, authority) = authorities.next().ok_or(Reject::Host)??;
    for other in authorities {
        if other?.1 != authority {
            return Err(Reject::Host);
        }
    }

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let path = normalize_path(raw_path, path)?;
    let query = raw_query.map(clean_query).transpose()?;

    let te_trailers = te_trailers(&headers);
    strip_hop_by_hop(&mut headers)?;
    headers.remove(header::HOST);
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::EXPECT);
    drop_lookalikes(&mut headers);

    let peer = conn.peer.ip().to_canonical();
    let resolved = client_addr::resolve(addr, peer, &headers);
    let mut chain = peer.to_string();
    if resolved.trusted {
        let earlier: Vec<&str> = headers
            .get_all(&X_FORWARDED_FOR)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        chain = format!("{}, {peer}", earlier.join(", "));
    } else {
        headers.remove(header::FORWARDED);
        headers.remove("x-real-ip");
        let forwarded: Vec<HeaderName> = headers
            .keys()
            .filter(|n| n.as_str().starts_with("x-forwarded-"))
            .cloned()
            .collect();
        for name in forwarded {
            headers.remove(name);
        }
    }
    let value = |v: &str| HeaderValue::from_str(v).map_err(|_| Reject::Header);
    headers.insert(X_FORWARDED_FOR, value(&chain)?);
    if !headers.contains_key(&X_FORWARDED_PROTO) {
        headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(conn.scheme()));
    }
    if !headers.contains_key(&X_FORWARDED_HOST) {
        headers.insert(X_FORWARDED_HOST, value(&authority)?);
    }

    Ok(RequestHead {
        method,
        scheme: conn.scheme(),
        host,
        authority,
        path,
        query,
        version,
        headers,
        content_length,
        has_body,
        body_inspectable: false,
        websocket,
        client: resolved.client,
        peer: conn.peer,
        matched: None,
        te_trailers,
    })
}

/// Removes headers that a backend which reads `_` as `-` (CGI, WSGI) would take for one that
/// the proxy writes or removes.
fn drop_lookalikes(headers: &mut HeaderMap) {
    let lookalikes: Vec<HeaderName> = headers
        .keys()
        .filter(|n| {
            n.as_str().contains('_') && {
                let name = n.as_str().replace('_', "-");
                name.starts_with("x-forwarded-")
                    || name.starts_with("x-fastwaf-")
                    || matches!(name.as_str(), "x-real-ip" | "x-request-id")
                    || HeaderName::from_bytes(name.as_bytes()).is_ok_and(|n| is_reserved(&n))
            }
        })
        .cloned()
        .collect();
    for name in lookalikes {
        headers.remove(name);
    }
}

/// Host and authority in canonical form: lower case, no trailing dot.
pub(crate) fn parse_authority(text: &str) -> Result<(String, String), Reject> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or(Reject::Host)?;
        let ip: Ipv6Addr = inner.parse().map_err(|_| Reject::Host)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(Reject::Host)?),
        };
        (format!("[{ip}]"), port)
    } else {
        let (name, port) = match text.split_once(':') {
            Some((n, p)) => (n, Some(p)),
            None => (text, None),
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        let label = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if name.len() > 253 || !name.split('.').all(label) {
            return Err(Reject::Host);
        }
        (name.to_ascii_lowercase(), port)
    };
    let authority = match port {
        None => host.clone(),
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Reject::Host);
            }
            let port: u16 = p.parse().map_err(|_| Reject::Host)?;
            format!("{host}:{port}")
        }
    };
    Ok((host, authority))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(
        target: &str,
        authority: Option<&str>,
        headers: &[(&str, &str)],
    ) -> Result<RequestHead, Reject> {
        let mut map = HeaderMap::new();
        for (n, v) in headers {
            map.append(
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        let raw = RawRequest {
            method: Method::GET,
            target: target.into(),
            authority: authority.map(Into::into),
            version: Version::HTTP_11,
            headers: map,
            content_length: None,
            has_body: false,
            websocket: false,
        };
        let conn = ConnectionInfo {
            peer: "198.51.100.1:9".parse().unwrap(),
            local_port: 443,
            tls: true,
        };
        canonicalize(
            raw,
            &conn,
            PathOptions::default(),
            &ClientAddrOptions::default(),
        )
    }

    #[test]
    fn hosts_must_agree() {
        let h = canon("/a//b?x=%zz", None, &[("host", "Shop.Example.com.:8443")]).unwrap();
        assert_eq!(h.host, "shop.example.com");
        assert_eq!(h.authority, "shop.example.com:8443");
        assert_eq!(h.target(), "/a/b?x=%zz");
        assert!(canon("/", Some("a.example"), &[("host", "A.example")]).is_ok());
        assert!(canon("http://a.example/x", None, &[("host", "a.example")]).is_ok());
        for r in [
            canon("/", Some("a.example"), &[("host", "b.example")]),
            canon("http://b.example/", None, &[("host", "a.example")]),
            canon("/", None, &[]),
            canon("/", None, &[("host", "a"), ("host", "a")]),
        ] {
            assert_eq!(r.err(), Some(Reject::Host));
        }
        for bad in [
            "", "a b", "a/b", "u@a", "a:", "a:x", "a:99999", "[::1", "a..b", "a,b",
        ] {
            assert_eq!(parse_authority(bad).err(), Some(Reject::Host), "{bad}");
        }
        assert_eq!(
            parse_authority("[2001:DB8::1]:80").unwrap().1,
            "[2001:db8::1]:80"
        );
        assert_eq!(
            canon("*", None, &[("host", "a")]).err(),
            Some(Reject::Target)
        );
    }

    #[test]
    fn forwarding_headers_of_strangers_are_replaced() {
        let h = canon(
            "/",
            None,
            &[
                ("host", "a.example"),
                ("x-forwarded-for", "203.0.113.50"),
                ("x-forwarded-proto", "http"),
                ("x-forwarded-user", "admin"),
                ("forwarded", "for=203.0.113.50"),
                ("x-real-ip", "203.0.113.50"),
                ("x_forwarded_for", "203.0.113.50"),
                ("x-forwarded_user", "admin"),
                ("content_length", "9"),
                ("x_request_id", "forged"),
            ],
        )
        .unwrap();
        assert_eq!(h.client.to_string(), "198.51.100.1");
        assert_eq!(h.header("x-forwarded-for"), Some("198.51.100.1"));
        assert_eq!(h.header("x-forwarded-proto"), Some("https"));
        assert_eq!(h.header("x-forwarded-host"), Some("a.example"));
        assert_eq!(h.headers.len(), 3);
    }
}
