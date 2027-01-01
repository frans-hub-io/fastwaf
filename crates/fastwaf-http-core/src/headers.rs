//! Header rules shared by both directions: hop-by-hop headers and configured changes.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::framing::{Reject, tokens};

/// Headers that belong to one connection and never pass the proxy.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
];

/// Headers in which a proxy in front tells the original path, method or host, or the prefix it
/// removed, and which some frameworks prefer to the request line. Only a trusted peer may send
/// them, like `X-Forwarded-*`. The adapters have the same list in `fastwaf_core::names`.
pub(crate) const ORIGINAL_REQUEST: [&str; 10] = [
    "x-original-url",
    "x-original-uri",
    "x-original-method",
    "x-original-host",
    "x-rewrite-url",
    "x-http-host-override",
    "x-host",
    "x-script-name",
    "script-name",
    "path-info",
];

/// Whether only the proxy may write this header.
pub(crate) fn is_reserved(name: &HeaderName) -> bool {
    HOP_BY_HOP.contains(&name.as_str())
        || *name == header::HOST
        || *name == header::CONTENT_LENGTH
        || *name == header::EXPECT
        || *name == header::TRAILER
}

/// Removes hop-by-hop headers and those `Connection` names. A `Connection` that names a
/// header the message depends on is refused.
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) -> Result<(), Reject> {
    let mut named = Vec::new();
    for token in tokens(headers, &header::CONNECTION) {
        if token.is_empty() {
            continue;
        }
        let name = HeaderName::from_bytes(token.as_bytes()).map_err(|_| Reject::Connection)?;
        if name == header::HOST
            || name == header::CONTENT_LENGTH
            || name == header::TRANSFER_ENCODING
            || name == header::CONTENT_TYPE
            || name == header::AUTHORIZATION
            || name == header::COOKIE
            || name == header::EXPECT
            || name == header::FORWARDED
            || name == "x-real-ip"
            || name.as_str().starts_with("x-forwarded-")
        {
            return Err(Reject::Connection);
        }
        named.push(name);
    }
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    Ok(())
}

/// About the memory a head takes: the text and the entries of the header map.
pub(crate) fn head_size(headers: &HeaderMap, target: usize) -> usize {
    const FIELD: usize = 128;
    let fields = headers.iter();
    let fields = fields.map(|(n, v)| n.as_str().len() + v.len() + FIELD);
    fields.sum::<usize>() + target
}

/// Headers to remove, set and add, in this order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderChanges {
    /// Headers to remove.
    pub remove: Vec<HeaderName>,
    /// Headers to replace with one value.
    pub set: Vec<(HeaderName, HeaderValue)>,
    /// Values to append.
    pub add: Vec<(HeaderName, HeaderValue)>,
}

impl HeaderChanges {
    /// The first header that only the proxy may write (framing, hop-by-hop, `Host`).
    pub fn reserved_header(&self) -> Option<&HeaderName> {
        self.remove
            .iter()
            .chain(self.set.iter().map(|(n, _)| n))
            .chain(self.add.iter().map(|(n, _)| n))
            .find(|n| is_reserved(n))
    }

    /// Whether nothing changes.
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.set.is_empty() && self.add.is_empty()
    }

    pub(crate) fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
        for (name, value) in &self.add {
            headers.append(name.clone(), value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_and_named_headers_go() {
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("close, X-Hop"));
        h.insert("x-hop", HeaderValue::from_static("1"));
        h.insert("te", HeaderValue::from_static("trailers"));
        h.insert("x-end", HeaderValue::from_static("1"));
        strip_hop_by_hop(&mut h).unwrap();
        assert_eq!(h.len(), 1);
        for name in ["Host", "content-length", "Cookie", "X-Forwarded-For", "a b"] {
            h.insert("connection", HeaderValue::from_str(name).unwrap());
            assert_eq!(strip_hop_by_hop(&mut h), Err(Reject::Connection), "{name}");
        }
    }
}
