//! The `CORS` filter of `HTTPRoute`.
//!
//! The proxy answers a preflight itself, with 204, after the inspector allowed it like any other
//! request; the backend never sees it. The rule that answers is the one the announced request
//! would match by host, path, method, headers and query as far as the preflight carries them.
//! A rule that needs a header the preflight does not have is therefore not found, and an answer
//! tells nothing that the announced request itself would not.
//!
//! On every other response of a rule with this filter the proxy alone decides: `Access-Control-*`
//! headers of the backend are removed. An origin that is not allowed gets none, and its request
//! is served all the same, because enforcing CORS is up to the browser.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};

use crate::canonical::RequestHead;

/// `cors` of an `HTTPRoute` filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cors {
    /// `scheme://host[:port]` with an optional `*` at the start of the host, or a single `*`.
    /// None allows no origin.
    pub allow_origins: Vec<String>,
    /// Allows credentials. A `*` in another list is then answered with what the request asked
    /// for, and one in `expose_headers` is left out.
    pub allow_credentials: bool,
    /// Methods, or a single `*`.
    pub allow_methods: Vec<String>,
    /// Request headers, or a single `*`.
    pub allow_headers: Vec<String>,
    /// Response headers, or a single `*`.
    pub expose_headers: Vec<String>,
    /// How long a browser may keep the answer to a preflight, in seconds.
    pub max_age: u32,
}

impl Default for Cors {
    fn default() -> Self {
        Cors {
            allow_origins: Vec::new(),
            allow_credentials: false,
            allow_methods: Vec::new(),
            allow_headers: Vec::new(),
            expose_headers: Vec::new(),
            max_age: 5,
        }
    }
}

/// A scheme, a host and a port.
#[derive(Debug, PartialEq, Eq)]
struct Origin {
    https: bool,
    host: String,
    port: u16,
}

impl Origin {
    fn parse(text: &str) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => {
                let digits = port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
                (host, digits.then_some(port)?.parse().ok()?)
            }
            _ => (rest, if https { 443 } else { 80 }),
        };
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._*[]:".contains(&b);
        if host.is_empty() || port == 0 || !host.bytes().all(allowed) {
            return None;
        }
        Some(Origin {
            https,
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    fn covers(&self, origin: &Origin) -> bool {
        self.https == origin.https
            && self.port == origin.port
            && match self.host.strip_prefix('*') {
                Some(end) => origin.host.len() > end.len() && origin.host.ends_with(end),
                None => self.host == origin.host,
            }
    }
}

#[derive(Debug)]
enum List {
    None,
    All,
    These(HeaderValue),
}

impl List {
    fn compile(what: &str, names: &[String]) -> Result<Self, String> {
        match names {
            [] => Ok(List::None),
            [one] if one == "*" => Ok(List::All),
            _ => {
                if let Some(bad) = names.iter().find(|n| *n == "*" || !is_token(n)) {
                    return Err(format!("CORS {what} {bad:?}"));
                }
                let joined = HeaderValue::from_str(&names.join(", "));
                Ok(List::These(joined.map_err(|e| e.to_string())?))
            }
        }
    }
}

fn is_token(text: &str) -> bool {
    HeaderName::from_bytes(text.as_bytes()).is_ok()
}

/// A checked [`Cors`].
#[derive(Debug)]
pub(crate) struct CorsRule {
    any_origin: bool,
    origins: Vec<Origin>,
    credentials: bool,
    methods: List,
    headers: List,
    expose: List,
    max_age: HeaderValue,
}

const ANY: HeaderValue = HeaderValue::from_static("*");

/// Whether a request is a preflight: the method it announces.
pub(crate) fn preflight(head: &RequestHead) -> Option<Method> {
    if head.method != Method::OPTIONS || !head.headers.contains_key(header::ORIGIN) {
        return None;
    }
    let wanted = one(&head.headers, &header::ACCESS_CONTROL_REQUEST_METHOD)?;
    Method::from_bytes(wanted.as_bytes()).ok()
}

fn one<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    values.next().filter(|_| values.next().is_none())
}

impl CorsRule {
    pub(crate) fn compile(spec: &Cors) -> Result<Self, String> {
        let any_origin = matches!(&spec.allow_origins[..], [one] if one == "*");
        let mut origins = Vec::new();
        if !any_origin {
            for text in &spec.allow_origins {
                let origin = Origin::parse(text).filter(|o| !o.host[1..].contains('*'));
                origins.push(origin.ok_or_else(|| format!("CORS origin {text:?}"))?);
            }
        }
        Ok(CorsRule {
            any_origin,
            origins,
            credentials: spec.allow_credentials,
            methods: List::compile("method", &spec.allow_methods)?,
            headers: List::compile("header", &spec.allow_headers)?,
            expose: List::compile("exposed header", &spec.expose_headers)?,
            max_age: spec.max_age.into(),
        })
    }

    /// The value of `Access-Control-Allow-Origin` for a request.
    fn allowed(&self, request: &HeaderMap) -> Option<HeaderValue> {
        let sent = one(request, &header::ORIGIN)?;
        if self.any_origin && !self.credentials {
            return Some(ANY);
        }
        // `null` is what every sandboxed page sends, so it never gets credentials.
        let origin = Origin::parse(sent.to_str().ok()?).filter(|o| !o.host.contains('*'))?;
        let known = self.any_origin || self.origins.iter().any(|o| o.covers(&origin));
        known.then(|| sent.clone())
    }

    /// Writes the headers of a response that is not the answer to a preflight.
    pub(crate) fn apply(&self, request: &HeaderMap, response: &mut HeaderMap) {
        let foreign: Vec<HeaderName> = response
            .keys()
            .filter(|n| n.as_str().starts_with("access-control-"))
            .cloned()
            .collect();
        for name in foreign {
            response.remove(name);
        }
        if !self.any_origin || self.credentials {
            add_vary(response, "Origin");
        }
        let Some(origin) = self.allowed(request) else {
            return;
        };
        response.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        if self.credentials {
            let yes = HeaderValue::from_static("true");
            response.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, yes);
        }
        let expose = match &self.expose {
            List::These(names) => names.clone(),
            List::All if !self.credentials => ANY,
            List::All | List::None => return,
        };
        response.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, expose);
    }

    /// The answer to a preflight. An origin that is not allowed gets the same status without
    /// any of the headers.
    pub(crate) fn answer(&self, request: &HeaderMap) -> (StatusCode, HeaderMap) {
        let mut out = HeaderMap::new();
        self.apply(request, &mut out);
        for name in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            add_vary(&mut out, name);
        }
        if out.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
            let asked = one(request, &header::ACCESS_CONTROL_REQUEST_METHOD);
            let methods = match &self.methods {
                List::These(names) => Some(names),
                List::All => asked,
                List::None => None,
            };
            if let Some(v) = methods {
                out.insert(header::ACCESS_CONTROL_ALLOW_METHODS, v.clone());
            }
            let asked = one(request, &header::ACCESS_CONTROL_REQUEST_HEADERS).filter(|v| {
                let mut names = v.to_str().unwrap_or("").split(',');
                names.all(|n| is_token(n.trim()))
            });
            let headers = match &self.headers {
                List::These(names) => Some(names),
                List::All => asked,
                List::None => None,
            };
            if let Some(v) = headers {
                out.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v.clone());
            }
            out.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        }
        (StatusCode::NO_CONTENT, out)
    }
}

/// Adds a name to `Vary` unless it or `*` is there.
pub(crate) fn add_vary(headers: &mut HeaderMap, name: &'static str) {
    let present = crate::framing::tokens(headers, &header::VARY)
        .any(|t| t == "*" || t.eq_ignore_ascii_case(name));
    if !present {
        headers.append(header::VARY, HeaderValue::from_static(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn request(origin: &str, headers: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_str(origin).unwrap());
        h.insert(
            "access-control-request-method",
            HeaderValue::from_static("PUT"),
        );
        if let Some(v) = headers {
            h.insert(
                "access-control-request-headers",
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn get<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
        h.get(format!("access-control-{name}"))
            .map_or("-", |v| v.to_str().unwrap())
    }

    #[test]
    fn origins() {
        let cors = |origins: &[&str], allow_credentials| {
            CorsRule::compile(&Cors {
                allow_origins: list(origins),
                allow_credentials,
                ..Cors::default()
            })
        };
        let some = cors(
            &["https://www.foo.com", "https://*.bar.com", "http://*:81"],
            false,
        );
        let some = some.unwrap();
        for (origin, allowed) in [
            ("https://www.foo.com", true),
            ("https://WWW.foo.com:443", true),
            ("http://www.foo.com", false),
            ("https://www.foo.com:444", false),
            ("https://a.b.bar.com", true),
            ("https://bar.com", false),
            ("https://.bar.com", false),
            ("https://foobar.com", false),
            ("https://x/.bar.com", false),
            ("https://a@b.bar.com", false),
            ("https://*.bar.com", false),
            ("http://any.example:81", true),
            ("null", false),
        ] {
            let got = some.allowed(&request(origin, None));
            assert_eq!(got.is_some(), allowed, "{origin}");
            assert!(got.is_none_or(|v| v == origin));
        }
        let open = cors(&["*"], false).unwrap();
        assert_eq!(open.allowed(&request("null", None)), Some(ANY));
        let credentials = cors(&["*"], true).unwrap();
        assert_eq!(credentials.allowed(&request("null", None)), None);
        let own = credentials.allowed(&request("https://a.example", None));
        assert_eq!(own.unwrap(), "https://a.example");
        for bad in [
            &["*", "https://a"][..],
            &["a.example"],
            &["ftp://a"],
            &["https://a/x"],
            &["https://a.*.b"],
            &["https://a:0"],
            &["https://"],
        ] {
            assert!(cors(bad, false).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn wildcards_are_answered_with_what_was_asked_for() {
        let all = list(&["*"]);
        let mut spec = Cors {
            allow_origins: all.clone(),
            allow_credentials: true,
            allow_methods: all.clone(),
            allow_headers: all.clone(),
            expose_headers: all.clone(),
            max_age: 9,
        };
        let (_, h) = CorsRule::compile(&spec)
            .unwrap()
            .answer(&request("https://a.example", Some("X-A, x-b")));
        assert_eq!(get(&h, "allow-methods"), "PUT");
        assert_eq!(get(&h, "allow-headers"), "X-A, x-b");
        assert_eq!(get(&h, "expose-headers"), "-");
        assert_eq!(get(&h, "allow-credentials"), "true");
        assert_eq!(get(&h, "max-age"), "9");
        assert_eq!(h.get_all("vary").iter().count(), 3);
        spec.allow_credentials = false;
        let cors = CorsRule::compile(&spec).unwrap();
        let (_, h) = cors.answer(&request("https://a.example", Some("x a")));
        assert_eq!(get(&h, "allow-headers"), "-");
        assert_eq!(get(&h, "expose-headers"), "*");
        assert_eq!(get(&h, "allow-credentials"), "-");
        spec.allow_methods = list(&["GET", "*"]);
        assert!(CorsRule::compile(&spec).is_err());
    }
}
