//! Sessions that stay with one endpoint, by a cookie.
//!
//! The cookie holds a MAC of the endpoint's address: it does not show the address, a client can
//! only name an endpoint the rule has, and every proxy with the same key reads it the same way.
//! When the endpoint is gone or cannot be reached, another one takes over with a new cookie.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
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
    known: Arc<ArcSwap<Vec<Known>>>,
}

/// The endpoints of a backend by what the cookie says for them.
#[derive(Clone)]
struct Known {
    endpoints: Arc<Vec<SocketAddr>>,
    by_tag: Arc<HashMap<String, SocketAddr>>,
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
            known: Arc::default(),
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
        let known = self.known(backends);
        let mut known = known.iter();
        backends.iter().filter(|b| b.weight > 0).find_map(|b| {
            let BackendTarget::Backend(_) = &b.target else {
                return None;
            };
            Some((b, *known.next()?.by_tag.get(value)?))
        })
    }

    /// The endpoints of the backends in use, in their order. The tags are made once per list of
    /// endpoints.
    fn known(&self, backends: &[WeightedBackend]) -> Arc<Vec<Known>> {
        let of = |b: &WeightedBackend| match &b.target {
            BackendTarget::Backend(backend) if b.weight > 0 => Some(backend.endpoints()),
            _ => None,
        };
        let now: Vec<_> = backends.iter().filter_map(of).collect();
        let old = self.known.load_full();
        let same = |(e, k): (&Arc<Vec<SocketAddr>>, &Known)| Arc::ptr_eq(e, &k.endpoints);
        if now.len() == old.len() && now.iter().zip(old.iter()).all(same) {
            return old;
        }
        let new = now.into_iter().map(|endpoints| {
            let made = old.iter().find(|k| Arc::ptr_eq(&k.endpoints, &endpoints));
            made.cloned().unwrap_or_else(|| Known {
                by_tag: Arc::new(endpoints.iter().map(|a| (self.tag(*a), *a)).collect()),
                endpoints,
            })
        });
        let new = Arc::new(new.collect::<Vec<_>>());
        self.known.store(Arc::clone(&new));
        new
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
