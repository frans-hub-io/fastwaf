//! Sessions that stay with one endpoint, by a cookie.
//!
//! The cookie holds a MAC of the endpoint's address: it does not show the address, a client can
//! only name an endpoint the rule has, and every proxy with the same key reads it the same way.
//! When the endpoint is gone or cannot be reached, another one takes over with a new cookie.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::hmac;
use http::header::{HeaderMap, HeaderValue};

use crate::jwt::{cookies, remove_cookies};
use crate::routes::{BackendTarget, WeightedBackend};

/// When a browser sends the cookie with requests from other sites.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SameSite {
    /// With top-level navigation only.
    #[default]
    Lax,
    /// Never.
    Strict,
    /// Always; browsers want `https` for it.
    None,
}

/// Keeps the requests of a client on one endpoint.
#[derive(Clone)]
pub struct SessionAffinity {
    cookie: String,
    key: Arc<hmac::Key>,
    max_age: Option<Duration>,
    same_site: SameSite,
}

impl fmt::Debug for SessionAffinity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SessionAffinity")
            .field(&self.cookie)
            .finish()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl SessionAffinity {
    /// Affinity by `cookie`. All proxies of a rule need the same `key`. Without `max_age` the
    /// cookie ends with the browser.
    pub fn new(
        cookie: &str,
        key: &[u8],
        max_age: Option<Duration>,
        same_site: SameSite,
    ) -> Result<Self, String> {
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if cookie.is_empty() || cookie.len() > 128 || !cookie.bytes().all(token) {
            return Err(format!("cookie name {cookie:?}"));
        }
        Ok(SessionAffinity {
            cookie: cookie.to_owned(),
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, key)),
            max_age,
            same_site,
        })
    }

    fn tag(&self, addr: SocketAddr) -> String {
        let tag = hmac::sign(&self.key, addr.to_string().as_bytes());
        hex(&tag.as_ref()[..16])
    }

    /// The backend and the endpoint the cookie names, unless they are not there any more.
    pub(crate) fn find<'a>(
        &self,
        headers: &HeaderMap,
        backends: &'a [WeightedBackend],
    ) -> Option<(&'a WeightedBackend, SocketAddr)> {
        let (_, value) = cookies(headers).find(|(n, v)| *n == self.cookie && v.len() == 32)?;
        backends.iter().filter(|b| b.weight > 0).find_map(|b| {
            let BackendTarget::Backend(backend) = &b.target else {
                return None;
            };
            let endpoints = backend.endpoints();
            let addr = endpoints.iter().find(|a| self.tag(**a) == value)?;
            Some((b, *addr))
        })
    }

    /// The cookie for `addr`.
    pub(crate) fn cookie(&self, addr: SocketAddr, secure: bool) -> Option<HeaderValue> {
        let mut out = format!("{}={}; Path=/; HttpOnly", self.cookie, self.tag(addr));
        if let Some(age) = self.max_age {
            out.push_str(&format!("; Max-Age={}", age.as_secs()));
        }
        out.push_str(match self.same_site {
            SameSite::Lax => "; SameSite=Lax",
            SameSite::Strict => "; SameSite=Strict",
            SameSite::None => "; SameSite=None",
        });
        if secure {
            out.push_str("; Secure");
        }
        HeaderValue::from_str(&out).ok()
    }

    /// Removes the cookie from a request; it is no business of the backend.
    pub(crate) fn hide(&self, headers: &mut HeaderMap) {
        if cookies(headers).any(|(n, _)| n == self.cookie) {
            remove_cookies(headers, |n| n == self.cookie);
        }
    }
}
