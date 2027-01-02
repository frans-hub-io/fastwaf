//! Outbound connections: scheme, address and redirect rules, timeouts, TLS roots and body size
//! caps.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use fastwaf_controller::config::RemoteSourceSettings;
use fastwaf_controller::plugin::SourceError;
use ipnet::IpNet;
use url::Url;

/// Most redirects followed per request.
pub const MAX_REDIRECTS: usize = 5;

/// Rules for every outbound connection.
#[derive(Clone, Debug)]
pub struct NetPolicy {
    allow_http: bool,
    allowed: Arc<Vec<IpNet>>,
    connect_timeout: Duration,
    timeout: Duration,
    user_agent: &'static str,
    explain: bool,
}

/// True for addresses on the public internet: not loopback, private, link-local, shared
/// (CGNAT), multicast, documentation, benchmarking, reserved or unspecified; IPv4-mapped and
/// NAT64 IPv6 addresses are judged by their IPv4 part.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            let o = v6.octets();
            let embedded = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            if (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
                || (s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0)
            {
                return is_public_v4(embedded);
            }
            if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
                return false;
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0100 && s[1..4] == [0, 0, 0])
                || (s[0] == 0x2001 && s[1] < 0x0200)
                || s[0] == 0x2002
                || (s[0..6] == [0, 0, 0, 0, 0, 0]))
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240)
}

fn ip_permitted(allowed: &[IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    is_public(ip) || allowed.iter().any(|n| n.contains(&ip))
}

/// The URL without credentials, query or fragment (for status and logs).
pub fn shown(u: &Url) -> String {
    let mut c = u.clone();
    let _ = c.set_username("");
    let _ = c.set_password(None);
    c.set_query(None);
    c.set_fragment(None);
    c.to_string()
}

struct GuardResolver {
    allowed: Arc<Vec<IpNet>>,
}

impl reqwest::dns::Resolve for GuardResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allowed = Arc::clone(&self.allowed);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let permitted: Vec<SocketAddr> = addrs
                .iter()
                .copied()
                .filter(|a| ip_permitted(&allowed, a.ip()))
                .collect();
            if permitted.is_empty() {
                let e: Box<dyn std::error::Error + Send + Sync> = if addrs.is_empty() {
                    format!("{host} does not resolve").into()
                } else {
                    format!(
                        "{host} resolves only to addresses that are not allowed (private or reserved; see allowedCIDRs)"
                    )
                    .into()
                };
                return Err(e);
            }
            let it: reqwest::dns::Addrs = Box::new(permitted.into_iter());
            Ok(it)
        })
    }
}

impl NetPolicy {
    /// From `sources.remote`.
    pub fn new(s: &RemoteSourceSettings) -> Result<Self, String> {
        let mut allowed = Vec::new();
        for c in &s.allowed_cidrs {
            let net = match c.parse::<IpNet>() {
                Ok(n) => n,
                Err(_) => IpNet::from(
                    c.parse::<IpAddr>()
                        .map_err(|_| format!("allowedCIDRs: {c:?} is not a CIDR"))?,
                ),
            };
            allowed.push(net);
        }
        Ok(NetPolicy {
            allow_http: s.allow_http,
            allowed: Arc::new(allowed),
            connect_timeout: Duration::from_secs(s.connect_timeout_seconds.max(1)),
            timeout: Duration::from_secs(s.timeout_seconds.max(1)),
            user_agent: concat!("fastwaf-controller/", env!("CARGO_PKG_VERSION")),
            explain: false,
        })
    }

    /// Sends `name` as `User-Agent`.
    #[must_use]
    pub fn user_agent(mut self, name: &'static str) -> Self {
        self.user_agent = name;
        self
    }

    /// Errors say why a connection failed. Only for addresses that the administrator set: an
    /// author of policies would learn from the reason what is reachable from here.
    #[must_use]
    pub fn explain_errors(mut self) -> Self {
        self.explain = true;
        self
    }

    /// True when `http` is allowed.
    pub fn allows_http(&self) -> bool {
        self.allow_http
    }

    /// Checks a URL before any connection: `https` (or `http` when allowed), no user info, a
    /// host, and an IP literal host must be permitted.
    pub fn check_url(&self, u: &Url) -> Result<(), SourceError> {
        match u.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            "http" => {
                return Err(SourceError::NotPermitted(format!(
                    "{}: plain http is not allowed (allowHttp)",
                    shown(u)
                )));
            }
            s => {
                return Err(SourceError::Invalid(format!(
                    "{}: scheme {s} is not supported",
                    shown(u)
                )));
            }
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(SourceError::Invalid(format!(
                "{}: credentials in the URL are not allowed; use secretRef",
                shown(u)
            )));
        }
        match u.host() {
            None => Err(SourceError::Invalid(format!("{}: no host", shown(u)))),
            Some(url::Host::Ipv4(ip)) => self.check_ip(u, IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => self.check_ip(u, IpAddr::V6(ip)),
            Some(url::Host::Domain(_)) => Ok(()),
        }
    }

    fn check_ip(&self, u: &Url, ip: IpAddr) -> Result<(), SourceError> {
        if ip_permitted(&self.allowed, ip) {
            Ok(())
        } else {
            Err(SourceError::NotPermitted(format!(
                "{}: address {ip} is not allowed (private or reserved; see allowedCIDRs)",
                shown(u)
            )))
        }
    }

    /// An HTTP client: the guard resolver, same-scheme redirects to permitted hosts only, no
    /// proxy, timeouts, and `ca` (PEM) as the only trusted roots when given.
    pub fn client(&self, ca: Option<&[u8]>) -> Result<reqwest::Client, SourceError> {
        let guard = self.clone();
        let redirect = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            let first = attempt.previous().first().map(|u| u.scheme().to_owned());
            if first
                .as_deref()
                .is_some_and(|s| s != attempt.url().scheme())
            {
                return attempt.error("redirect to another scheme");
            }
            if let Err(e) = guard.check_url(attempt.url()) {
                return attempt.error(e.to_string());
            }
            attempt.follow()
        });
        let mut b = reqwest::Client::builder()
            .dns_resolver(Arc::new(GuardResolver {
                allowed: Arc::clone(&self.allowed),
            }))
            .redirect(redirect)
            .no_proxy()
            .connect_timeout(self.connect_timeout)
            .timeout(self.timeout)
            .user_agent(self.user_agent);
        if !self.allow_http {
            b = b.https_only(true);
        }
        if let Some(pem) = ca {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| SourceError::Invalid("caConfigMapRef: not a PEM bundle".into()))?;
            if certs.is_empty() {
                return Err(SourceError::Invalid(
                    "caConfigMapRef: no certificate in the bundle".into(),
                ));
            }
            b = b.tls_certs_only(certs);
        }
        b.build()
            .map_err(|e| SourceError::Fetch(format!("HTTP client: {}", e.without_url())))
    }
}

impl NetPolicy {
    /// A transport error for a status: one generic message, so policy authors cannot tell a name
    /// that does not resolve from a refused address, a closed port or a timeout. The detail (cause
    /// chain, without the URL) goes to the log. Refused redirects (a decision on the `Location`
    /// the server sent, made before any connection) keep their reason, and so does every error
    /// with [`NetPolicy::explain_errors`].
    pub fn transport_error(&self, what: &str, e: reqwest::Error) -> SourceError {
        let redirect = e.is_redirect();
        let detail = transport_detail(e);
        if redirect || self.explain {
            return SourceError::Fetch(format!("{what}: {detail}"));
        }
        tracing::warn!(source = %what, error = %detail, "remote source connection failed");
        SourceError::Fetch(format!(
            "{what}: connection failed (not permitted, not resolvable or unreachable; the controller log has the details)"
        ))
    }

    /// Reads a response body up to `max` bytes (refuses a larger `Content-Length` before
    /// reading).
    pub async fn read_capped(
        &self,
        what: &str,
        mut resp: reqwest::Response,
        max: u64,
    ) -> Result<Vec<u8>, SourceError> {
        let too_large = || SourceError::Invalid(format!("{what}: larger than {max} bytes"));
        if resp.content_length().is_some_and(|n| n > max) {
            return Err(too_large());
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| self.transport_error(what, e))?
        {
            if out.len() as u64 + chunk.len() as u64 > max {
                return Err(too_large());
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

/// The cause chain of a transport error, without the URL (it may carry a query).
fn transport_detail(e: reqwest::Error) -> String {
    let timeout = e.is_timeout();
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut cur: Option<&dyn std::error::Error> = std::error::Error::source(&e);
    let mut depth = 0;
    while let Some(c) = cur {
        let t = c.to_string();
        if !msg.contains(&t) {
            msg.push_str(": ");
            msg.push_str(&t);
        }
        cur = c.source();
        depth += 1;
        if depth > 6 {
            break;
        }
    }
    if timeout {
        msg.push_str(" (timeout)");
    }
    msg
}

/// Maps a non-success status to an error (`404` = not found).
pub fn status_error(what: &str, status: reqwest::StatusCode) -> SourceError {
    if status == reqwest::StatusCode::NOT_FOUND {
        SourceError::NotFound(format!("{what}: HTTP 404"))
    } else {
        SourceError::Fetch(format!("{what}: HTTP {}", status.as_u16()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    fn policy(allow_http: bool, cidrs: &[&str]) -> NetPolicy {
        NetPolicy::new(&RemoteSourceSettings {
            allow_http,
            allowed_cidrs: cidrs.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "198.51.100.7",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn urls_are_checked_before_connecting() {
        let p = policy(false, &[]);
        let ok = |s: &str| p.check_url(&Url::parse(s).unwrap());
        assert!(ok("https://specs.example.com/a.json").is_ok());
        assert!(matches!(
            ok("http://specs.example.com/a.json"),
            Err(SourceError::NotPermitted(_))
        ));
        assert!(matches!(
            ok("ftp://specs.example.com/a.json"),
            Err(SourceError::Invalid(_))
        ));
        assert!(matches!(
            ok("https://u:p@specs.example.com/a"),
            Err(SourceError::Invalid(_))
        ));
        assert!(matches!(
            ok("https://127.0.0.1/a"),
            Err(SourceError::NotPermitted(_))
        ));
        assert!(matches!(
            ok("https://[::1]/a"),
            Err(SourceError::NotPermitted(_))
        ));
        assert!(matches!(
            ok("https://169.254.169.254/latest"),
            Err(SourceError::NotPermitted(_))
        ));
        let p = policy(true, &["127.0.0.0/8", "fd00::/8"]);
        assert!(
            p.check_url(&Url::parse("http://127.0.0.1:8080/a").unwrap())
                .is_ok()
        );
        assert!(
            p.check_url(&Url::parse("https://[fd00::5]/a").unwrap())
                .is_ok()
        );
        assert!(
            p.check_url(&Url::parse("https://10.0.0.1/a").unwrap())
                .is_err()
        );
        assert!(ip_permitted(&p.allowed, v6("::ffff:127.0.0.1")));
    }

    #[test]
    fn shown_urls_drop_queries() {
        let u = Url::parse("https://specs.example.com/a.json?sig=secret#x").unwrap();
        assert_eq!(shown(&u), "https://specs.example.com/a.json");
    }
}
